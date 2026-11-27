"""SQLite + FTS5 knowledge graph store with atomic validated mutations and audit rollback."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .schema import (
    SCHEMA_VERSION,
    GraphValidationError,
    ensure_valid_domain_graph,
    normalize_alias,
    scan_reason_for_secrets,
    validate_domain_name,
)

SEMANTICS_TAG = "compiled_world_model_not_live_state"


def _utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _role_key_of(qualifiers: dict[str, Any]) -> str:
    role = qualifiers.get("role")
    return role.strip().casefold() if isinstance(role, str) and role.strip() else ""


def _canonical_aliases(name: str, aliases: list[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for raw in aliases:
        cleaned = raw.strip()
        norm = normalize_alias(cleaned)
        if cleaned and norm not in seen:
            seen.add(norm)
            result.append(cleaned)
    return result


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class KnowledgeStore:
    """Thread-safe SQLite + FTS5 semantic knowledge graph store with audit log."""

    def __init__(self, data_dir: str | Path | None = None):
        self._lock = threading.RLock()
        if data_dir is None:
            self.data_dir: Path | None = None
            self.db_path = ":memory:"
            self.audit_path: Path | None = None
            self._memory_audit: list[dict[str, Any]] = []
        else:
            self.data_dir = Path(data_dir)
            self.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.db_path = str(self.data_dir / "knowledge.sqlite3")
            self.audit_path = self.data_dir / "mutations.jsonl"
            self._memory_audit = []

        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS store_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS domains (
                    name TEXT PRIMARY KEY,
                    description TEXT NOT NULL DEFAULT '',
                    source_of_truth TEXT NOT NULL DEFAULT '',
                    schema_version TEXT NOT NULL DEFAULT '0.2',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS entities (
                    domain TEXT NOT NULL,
                    id TEXT NOT NULL,
                    type TEXT NOT NULL,
                    name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    props_json TEXT NOT NULL DEFAULT '{}',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (domain, id),
                    FOREIGN KEY (domain) REFERENCES domains(name) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS entity_aliases (
                    domain TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    alias TEXT NOT NULL,
                    alias_norm TEXT NOT NULL,
                    PRIMARY KEY (domain, entity_id, alias_norm),
                    FOREIGN KEY (domain, entity_id)
                        REFERENCES entities(domain, id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_aliases_lookup
                    ON entity_aliases(domain, alias_norm);
                CREATE INDEX IF NOT EXISTS idx_aliases_global
                    ON entity_aliases(alias_norm);

                CREATE TABLE IF NOT EXISTS triples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL,
                    s TEXT NOT NULL,
                    p TEXT NOT NULL,
                    o TEXT NOT NULL,
                    role_key TEXT NOT NULL DEFAULT '',
                    qualifiers_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'active',
                    source TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL,
                    UNIQUE (domain, s, p, o, role_key),
                    FOREIGN KEY (domain, s) REFERENCES entities(domain, id) ON DELETE CASCADE,
                    FOREIGN KEY (domain, o) REFERENCES entities(domain, id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_triples_s ON triples(domain, s, p);
                CREATE INDEX IF NOT EXISTS idx_triples_o ON triples(domain, o, p);
                CREATE INDEX IF NOT EXISTS idx_triples_p ON triples(domain, p, status);

                CREATE VIRTUAL TABLE IF NOT EXISTS entities_fts USING fts5(
                    domain UNINDEXED,
                    entity_id UNINDEXED,
                    name,
                    aliases_text,
                    summary,
                    tokenize='unicode61'
                );
                """
            )
            self._conn.execute("INSERT OR IGNORE INTO store_meta(key, value) VALUES ('mutation_seq', '0')")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _next_seq(self) -> int:
        row = self._conn.execute("SELECT value FROM store_meta WHERE key = 'mutation_seq'").fetchone()
        next_val = int(row["value"]) + 1 if row else 1
        self._conn.execute(
            "INSERT OR REPLACE INTO store_meta(key, value) VALUES ('mutation_seq', ?)",
            (str(next_val),),
        )
        return next_val

    def _append_audit(self, record: dict[str, Any]) -> None:
        if self.audit_path is None:
            self._memory_audit.append(record)
            return
        line = json.dumps(record, ensure_ascii=False) + "\n"
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        fd = os.open(self.audit_path, flags, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)

    def _read_all_audit(self) -> list[dict[str, Any]]:
        if self.audit_path is None:
            return list(self._memory_audit)
        if not self.audit_path.exists():
            return []
        records: list[dict[str, Any]] = []
        with self.audit_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
        return records

    # ==================== INTERNAL DOMAIN SNAPSHOT HELPERS ====================

    def _load_domain_state(
        self, domain: str
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]], list[dict[str, Any]]]:
        dom_row = self._conn.execute(
            "SELECT name, description, source_of_truth, schema_version, updated_at "
            "FROM domains WHERE name = ?",
            (domain,),
        ).fetchone()
        if dom_row is None:
            return None, [], []
        dom_meta = dict(dom_row)

        alias_rows = self._conn.execute(
            "SELECT entity_id, alias FROM entity_aliases WHERE domain = ? ORDER BY alias",
            (domain,),
        ).fetchall()
        aliases_by_eid: dict[str, list[str]] = {}
        for r in alias_rows:
            aliases_by_eid.setdefault(r["entity_id"], []).append(r["alias"])

        ent_rows = self._conn.execute(
            "SELECT id, type, name, status, summary, props_json, updated_at "
            "FROM entities WHERE domain = ? ORDER BY type, id",
            (domain,),
        ).fetchall()
        entities: list[dict[str, Any]] = []
        for r in ent_rows:
            entities.append(
                {
                    "id": r["id"],
                    "type": r["type"],
                    "name": r["name"],
                    "aliases": aliases_by_eid.get(r["id"], []),
                    "status": r["status"],
                    "summary": r["summary"],
                    "props": json.loads(r["props_json"]),
                }
            )

        triple_rows = self._conn.execute(
            "SELECT s, p, o, qualifiers_json, status, source "
            "FROM triples WHERE domain = ? ORDER BY s, p, o, role_key",
            (domain,),
        ).fetchall()
        triples: list[dict[str, Any]] = []
        for r in triple_rows:
            triples.append(
                {
                    "s": r["s"],
                    "p": r["p"],
                    "o": r["o"],
                    "qualifiers": json.loads(r["qualifiers_json"]),
                    "status": r["status"],
                    "source": r["source"],
                }
            )
        return dom_meta, entities, triples

    def _write_domain_state(
        self,
        domain: str,
        dom_meta: dict[str, Any],
        entities: list[dict[str, Any]],
        triples: list[dict[str, Any]],
        now: str,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO domains(name, description, source_of_truth, schema_version, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                description = excluded.description,
                source_of_truth = excluded.source_of_truth,
                schema_version = excluded.schema_version,
                updated_at = excluded.updated_at
            """,
            (
                domain,
                dom_meta.get("description", ""),
                dom_meta.get("source_of_truth", ""),
                dom_meta.get("schema_version", SCHEMA_VERSION),
                now,
            ),
        )
        # Replace domain entities, aliases, triples, and FTS cleanly within the transaction.
        self._conn.execute("DELETE FROM triples WHERE domain = ?", (domain,))
        self._conn.execute("DELETE FROM entity_aliases WHERE domain = ?", (domain,))
        self._conn.execute("DELETE FROM entities WHERE domain = ?", (domain,))
        self._conn.execute("DELETE FROM entities_fts WHERE domain = ?", (domain,))

        for ent in entities:
            aliases = _canonical_aliases(ent["name"], ent.get("aliases", []))
            props = ent.get("props", {})
            self._conn.execute(
                """
                INSERT INTO entities(domain, id, type, name, status, summary, props_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    domain,
                    ent["id"],
                    ent["type"],
                    ent["name"].strip(),
                    ent.get("status", "active"),
                    ent["summary"].strip(),
                    json.dumps(props, ensure_ascii=False, sort_keys=True),
                    now,
                ),
            )
            for alias in aliases:
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO entity_aliases(domain, entity_id, alias, alias_norm)
                    VALUES (?, ?, ?, ?)
                    """,
                    (domain, ent["id"], alias, normalize_alias(alias)),
                )
            self._conn.execute(
                """
                INSERT INTO entities_fts(domain, entity_id, name, aliases_text, summary)
                VALUES (?, ?, ?, ?, ?)
                """,
                (domain, ent["id"], ent["name"].strip(), " | ".join(aliases), ent["summary"].strip()),
            )

        for t in triples:
            quals = t.get("qualifiers", {})
            rk = _role_key_of(quals)
            self._conn.execute(
                """
                INSERT INTO triples(domain, s, p, o, role_key, qualifiers_json, status, source, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    domain,
                    t["s"],
                    t["p"],
                    t["o"],
                    rk,
                    json.dumps(quals, ensure_ascii=False, sort_keys=True),
                    t.get("status", "active"),
                    t.get("source", ""),
                    now,
                ),
            )

    # ==================== WRITE OPERATIONS ====================

    def seed_domain(
        self,
        seed: dict[str, Any],
        *,
        replace: bool = False,
        reason: str = "bootstrap seed",
        source_ref: str = "seed",
    ) -> dict[str, Any]:
        domain = validate_domain_name(seed.get("domain", ""))
        scan_reason_for_secrets(reason, "reason")
        scan_reason_for_secrets(source_ref, "source_ref")
        entities = seed.get("entities", [])
        triples = seed.get("triples", [])
        if not isinstance(entities, list) or not isinstance(triples, list):
            raise GraphValidationError(["seed must contain lists for 'entities' and 'triples'"])
        ensure_valid_domain_graph(domain, entities, triples)

        with self._lock:
            before_meta, before_entities, before_triples = self._load_domain_state(domain)
            if before_meta is not None and not replace:
                raise GraphValidationError(
                    [f"domain {domain!r} already exists; pass replace=True to overwrite"]
                )
            now = _utc_now()
            dom_meta = {
                "description": str(seed.get("description", f"{domain} world model")),
                "source_of_truth": str(seed.get("source_of_truth", "")),
                "schema_version": str(seed.get("schema_version", SCHEMA_VERSION)),
            }
            with self._conn:
                self._write_domain_state(domain, dom_meta, entities, triples, now)
                seq = self._next_seq()
            self._append_audit(
                {
                    "seq": seq,
                    "timestamp": now,
                    "action": "seed_domain",
                    "domain": domain,
                    "source_ref": source_ref,
                    "reason": reason,
                    "summary": f"seeded {len(entities)} entities and {len(triples)} triples",
                    "before_snapshot": None
                    if before_meta is None
                    else {
                        "meta": before_meta,
                        "entities": before_entities,
                        "triples": before_triples,
                    },
                }
            )
            return {
                "seq": seq,
                "domain": domain,
                "entities_count": len(entities),
                "triples_count": len(triples),
                "updated_at": now,
            }

    def mutate(
        self,
        domain: str,
        ops: list[dict[str, Any]],
        reason: str,
        *,
        source_ref: str = "",
    ) -> dict[str, Any]:
        validate_domain_name(domain)
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
            raise GraphValidationError(["reason must be a non-empty string <= 500 chars"])
        scan_reason_for_secrets(reason, "reason")
        if source_ref:
            scan_reason_for_secrets(source_ref, "source_ref")
        if not isinstance(ops, list) or not ops:
            raise GraphValidationError(["ops must be a non-empty list of mutation operations"])
        if len(ops) > 64:
            raise GraphValidationError(["ops batch size exceeds limit 64"])

        with self._lock:
            before_meta, before_entities, before_triples = self._load_domain_state(domain)
            dom_meta = (
                dict(before_meta)
                if before_meta is not None
                else {
                    "description": f"{domain} world model",
                    "source_of_truth": "",
                    "schema_version": SCHEMA_VERSION,
                }
            )
            entity_map: dict[str, dict[str, Any]] = {
                e["id"]: json.loads(json.dumps(e)) for e in before_entities
            }
            triples: list[dict[str, Any]] = [json.loads(json.dumps(t)) for t in before_triples]
            applied = 0

            for idx, op_obj in enumerate(ops):
                if not isinstance(op_obj, dict):
                    raise GraphValidationError([f"ops[{idx}]: must be an object"])
                op = op_obj.get("op")
                if op == "upsert_domain":
                    if "description" in op_obj:
                        desc = str(op_obj["description"]).strip()
                        scan_reason_for_secrets(desc, f"ops[{idx}].description")
                        dom_meta["description"] = desc[:200]
                    if "source_of_truth" in op_obj:
                        sot = str(op_obj["source_of_truth"]).strip()
                        scan_reason_for_secrets(sot, f"ops[{idx}].source_of_truth")
                        dom_meta["source_of_truth"] = sot[:120]
                    applied += 1

                elif op == "upsert_entity":
                    eid = op_obj.get("id")
                    if not isinstance(eid, str) or not eid:
                        raise GraphValidationError([f"ops[{idx}]: upsert_entity requires 'id'"])
                    existing = entity_map.get(eid)
                    if existing is None:
                        ent = {
                            "id": eid,
                            "type": op_obj.get("type"),
                            "name": op_obj.get("name"),
                            "aliases": op_obj.get("aliases", []),
                            "status": op_obj.get("status", "active"),
                            "summary": op_obj.get("summary"),
                            "props": op_obj.get("props", {}),
                        }
                    else:
                        ent = dict(existing)
                        for field in ("type", "name", "status", "summary"):
                            if field in op_obj:
                                ent[field] = op_obj[field]
                        if "aliases" in op_obj:
                            ent["aliases"] = op_obj["aliases"]
                        if "props" in op_obj:
                            if op_obj.get("merge_props", True) and isinstance(op_obj["props"], dict):
                                merged = dict(existing.get("props", {}))
                                for k, v in op_obj["props"].items():
                                    if v is None:
                                        merged.pop(k, None)
                                    else:
                                        merged[k] = v
                                ent["props"] = merged
                            else:
                                ent["props"] = op_obj["props"]
                    entity_map[eid] = ent
                    applied += 1

                elif op == "retire_entity":
                    eid = op_obj.get("id")
                    if not isinstance(eid, str) or eid not in entity_map:
                        raise GraphValidationError([f"ops[{idx}]: retire_entity target {eid!r} not found"])
                    ent = entity_map[eid]
                    ent["status"] = "retired"
                    if "summary" in op_obj:
                        ent["summary"] = op_obj["summary"]
                    if "retired_date" in op_obj:
                        props = dict(ent.get("props", {}))
                        props["retired_date"] = op_obj["retired_date"]
                        ent["props"] = props
                    # Strip all active runtime edges touching the retired entity.
                    triples = [
                        t
                        for t in triples
                        if not (t.get("status", "active") == "active" and (t["s"] == eid or t["o"] == eid))
                    ]
                    replaced_by = op_obj.get("replaced_by")
                    if isinstance(replaced_by, str) and replaced_by:
                        triples.append(
                            {
                                "s": eid,
                                "p": "replaced_by",
                                "o": replaced_by,
                                "qualifiers": (
                                    {"retired_date": op_obj["retired_date"]}
                                    if "retired_date" in op_obj
                                    else {}
                                ),
                                "status": "retired",
                                "source": source_ref or op_obj.get("source", ""),
                            }
                        )
                    retired_with = op_obj.get("retired_with")
                    if isinstance(retired_with, str) and retired_with:
                        triples.append(
                            {
                                "s": eid,
                                "p": "retired_with",
                                "o": retired_with,
                                "qualifiers": (
                                    {"retired_date": op_obj["retired_date"]}
                                    if "retired_date" in op_obj
                                    else {}
                                ),
                                "status": "retired",
                                "source": source_ref or op_obj.get("source", ""),
                            }
                        )
                    applied += 1

                elif op == "delete_entity":
                    eid = op_obj.get("id")
                    if not isinstance(eid, str) or eid not in entity_map:
                        raise GraphValidationError([f"ops[{idx}]: delete_entity target {eid!r} not found"])
                    del entity_map[eid]
                    triples = [t for t in triples if t["s"] != eid and t["o"] != eid]
                    applied += 1

                elif op == "upsert_triple":
                    s = op_obj.get("s")
                    p = op_obj.get("p")
                    o = op_obj.get("o")
                    quals = op_obj.get("qualifiers", {})
                    if not isinstance(quals, dict):
                        raise GraphValidationError([f"ops[{idx}]: qualifiers must be an object"])
                    status = op_obj.get("status", "active")
                    source = op_obj.get("source", source_ref)
                    rk = _role_key_of(quals)
                    replace_role = bool(op_obj.get("replace_role", True))

                    # When replace_role is true on an active triple, replace prior active holder.
                    if status == "active" and rk and replace_role:
                        triples = [
                            t
                            for t in triples
                            if not (
                                t["s"] == s
                                and t["p"] == p
                                and t.get("status", "active") == "active"
                                and _role_key_of(t.get("qualifiers", {})) == rk
                            )
                        ]
                    # Remove exact existing match before inserting updated triple.
                    triples = [
                        t
                        for t in triples
                        if not (
                            t["s"] == s
                            and t["p"] == p
                            and t["o"] == o
                            and _role_key_of(t.get("qualifiers", {})) == rk
                        )
                    ]
                    triples.append(
                        {
                            "s": s,
                            "p": p,
                            "o": o,
                            "qualifiers": quals,
                            "status": status,
                            "source": source,
                        }
                    )
                    applied += 1

                elif op == "delete_triple":
                    s = op_obj.get("s")
                    p = op_obj.get("p")
                    o = op_obj.get("o")
                    role_filter = op_obj.get("role")
                    rk_filter = (
                        role_filter.strip().casefold()
                        if isinstance(role_filter, str) and role_filter.strip()
                        else None
                    )
                    before_len = len(triples)
                    triples = [
                        t
                        for t in triples
                        if not (
                            t["s"] == s
                            and t["p"] == p
                            and t["o"] == o
                            and (rk_filter is None or _role_key_of(t.get("qualifiers", {})) == rk_filter)
                        )
                    ]
                    if len(triples) == before_len and not op_obj.get("ignore_missing", True):
                        raise GraphValidationError(
                            [f"ops[{idx}]: delete_triple did not match ({s}, {p}, {o})"]
                        )
                    applied += 1
                else:
                    raise GraphValidationError([f"ops[{idx}]: unknown op {op!r}"])

            new_entities = list(entity_map.values())
            ensure_valid_domain_graph(domain, new_entities, triples)

            now = _utc_now()
            with self._conn:
                self._write_domain_state(domain, dom_meta, new_entities, triples, now)
                seq = self._next_seq()
            self._append_audit(
                {
                    "seq": seq,
                    "timestamp": now,
                    "action": "mutate",
                    "domain": domain,
                    "source_ref": source_ref,
                    "reason": reason,
                    "ops": ops,
                    "before_snapshot": None
                    if before_meta is None
                    else {
                        "meta": before_meta,
                        "entities": before_entities,
                        "triples": before_triples,
                    },
                }
            )
            return {
                "seq": seq,
                "domain": domain,
                "applied_ops": applied,
                "entities_count": len(new_entities),
                "triples_count": len(triples),
                "updated_at": now,
                "meta": {"domain": domain, "updated_at": now, "semantics": SEMANTICS_TAG},
            }

    def merge_entities(
        self,
        domain: str,
        source_id: str,
        target_id: str,
        reason: str,
        *,
        source_ref: str = "",
    ) -> dict[str, Any]:
        validate_domain_name(domain)
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
            raise GraphValidationError(["reason must be a non-empty string <= 500 chars"])
        scan_reason_for_secrets(reason, "reason")
        if source_id == target_id:
            raise GraphValidationError(["source_id and target_id must be different"])

        with self._lock:
            before_meta, before_entities, before_triples = self._load_domain_state(domain)
            if before_meta is None:
                raise GraphValidationError([f"domain {domain!r} not found"])
            entity_map = {e["id"]: json.loads(json.dumps(e)) for e in before_entities}
            if source_id not in entity_map:
                raise GraphValidationError([f"source_id {source_id!r} not found in {domain!r}"])
            if target_id not in entity_map:
                raise GraphValidationError([f"target_id {target_id!r} not found in {domain!r}"])

            src = entity_map.pop(source_id)
            dst = entity_map[target_id]
            combined_aliases = list(dst.get("aliases", [])) + [src["name"]] + list(src.get("aliases", []))
            dst["aliases"] = _canonical_aliases(dst["name"], combined_aliases)[:12]

            rewired: list[dict[str, Any]] = []
            seen: set[tuple[str, str, str, str]] = set()
            for t in before_triples:
                nt = json.loads(json.dumps(t))
                if nt["s"] == source_id:
                    nt["s"] = target_id
                if nt["o"] == source_id:
                    nt["o"] = target_id
                if nt["s"] == nt["o"]:
                    continue
                key = (nt["s"], nt["p"], nt["o"], _role_key_of(nt.get("qualifiers", {})))
                if key in seen:
                    continue
                seen.add(key)
                rewired.append(nt)

            new_entities = list(entity_map.values())
            ensure_valid_domain_graph(domain, new_entities, rewired)

            now = _utc_now()
            with self._conn:
                self._write_domain_state(domain, before_meta, new_entities, rewired, now)
                seq = self._next_seq()
            self._append_audit(
                {
                    "seq": seq,
                    "timestamp": now,
                    "action": "merge_entities",
                    "domain": domain,
                    "source_ref": source_ref,
                    "reason": reason,
                    "source_id": source_id,
                    "target_id": target_id,
                    "before_snapshot": {
                        "meta": before_meta,
                        "entities": before_entities,
                        "triples": before_triples,
                    },
                }
            )
            return {
                "seq": seq,
                "domain": domain,
                "merged_from": source_id,
                "merged_into": target_id,
                "aliases_count": len(dst["aliases"]),
                "triples_count": len(rewired),
                "updated_at": now,
                "meta": {"domain": domain, "updated_at": now, "semantics": SEMANTICS_TAG},
            }

    def rollback(self, domain: str, to_seq: int, reason: str = "operator rollback") -> dict[str, Any]:
        """Restore domain state to the snapshot immediately before mutation `to_seq`."""
        validate_domain_name(domain)
        scan_reason_for_secrets(reason, "reason")
        with self._lock:
            records = [
                r for r in self._read_all_audit() if r.get("domain") == domain and r.get("seq") == to_seq
            ]
            if not records:
                raise GraphValidationError([f"no audit record found for domain {domain!r} at seq {to_seq}"])
            target_record = records[-1]
            snapshot = target_record.get("before_snapshot")
            if snapshot is None:
                raise GraphValidationError(
                    [f"mutation seq {to_seq} has no prior snapshot (domain did not exist before it)"]
                )

            before_meta, before_entities, before_triples = self._load_domain_state(domain)
            restored_meta = snapshot["meta"]
            restored_entities = snapshot["entities"]
            restored_triples = snapshot["triples"]
            ensure_valid_domain_graph(domain, restored_entities, restored_triples)

            now = _utc_now()
            with self._conn:
                self._write_domain_state(domain, restored_meta, restored_entities, restored_triples, now)
                seq = self._next_seq()
            self._append_audit(
                {
                    "seq": seq,
                    "timestamp": now,
                    "action": "rollback",
                    "domain": domain,
                    "rolled_back_to_before_seq": to_seq,
                    "reason": reason,
                    "before_snapshot": None
                    if before_meta is None
                    else {
                        "meta": before_meta,
                        "entities": before_entities,
                        "triples": before_triples,
                    },
                }
            )
            return {
                "seq": seq,
                "domain": domain,
                "restored_to_before_seq": to_seq,
                "entities_count": len(restored_entities),
                "triples_count": len(restored_triples),
                "updated_at": now,
            }

    # ==================== READ OPERATIONS ====================

    def dump_domain(self, domain: str) -> dict[str, Any]:
        validate_domain_name(domain)
        with self._lock:
            meta, entities, triples = self._load_domain_state(domain)
            if meta is None:
                raise GraphValidationError([f"domain {domain!r} not found"])
            return {
                "domain": domain,
                "schema_version": meta["schema_version"],
                "description": meta["description"],
                "source_of_truth": meta["source_of_truth"],
                "updated_at": meta["updated_at"],
                "entities": entities,
                "triples": triples,
            }

    def list_audit(self, *, domain: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            records = self._read_all_audit()
            if domain:
                records = [r for r in records if r.get("domain") == domain]
            trimmed: list[dict[str, Any]] = []
            for rec in records[-limit:]:
                entry = {k: v for k, v in rec.items() if k != "before_snapshot"}
                trimmed.append(entry)
            return trimmed

    def health(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT name, updated_at FROM domains ORDER BY name").fetchall()
            seq_row = self._conn.execute("SELECT value FROM store_meta WHERE key = 'mutation_seq'").fetchone()
            return {
                "domains": {r["name"]: {"updated_at": r["updated_at"]} for r in rows},
                "mutation_seq": int(seq_row["value"]) if seq_row else 0,
            }

    def overview(self, domain: str | None = None) -> dict[str, Any]:
        with self._lock:
            if domain is None:
                rows = self._conn.execute(
                    "SELECT name, description, source_of_truth, schema_version, updated_at "
                    "FROM domains ORDER BY name"
                ).fetchall()
                domains_out: list[dict[str, Any]] = []
                for r in rows:
                    ec = self._conn.execute(
                        "SELECT COUNT(*) AS c FROM entities WHERE domain = ?", (r["name"],)
                    ).fetchone()["c"]
                    tc = self._conn.execute(
                        "SELECT COUNT(*) AS c FROM triples WHERE domain = ?", (r["name"],)
                    ).fetchone()["c"]
                    domains_out.append(
                        {
                            "domain": r["name"],
                            "description": r["description"],
                            "source_of_truth": r["source_of_truth"],
                            "entities_count": ec,
                            "triples_count": tc,
                            "updated_at": r["updated_at"],
                        }
                    )
                return {
                    "domains": domains_out,
                    "meta": {"semantics": SEMANTICS_TAG},
                }

            validate_domain_name(domain)
            dom_row = self._conn.execute(
                "SELECT name, description, source_of_truth, schema_version, updated_at "
                "FROM domains WHERE name = ?",
                (domain,),
            ).fetchone()
            if dom_row is None:
                return {
                    "error": f"domain {domain!r} not found",
                    "meta": {"domain": domain, "semantics": SEMANTICS_TAG},
                }

            type_counts = {
                r["type"]: r["c"]
                for r in self._conn.execute(
                    "SELECT type, COUNT(*) AS c FROM entities WHERE domain = ? GROUP BY type",
                    (domain,),
                ).fetchall()
            }
            status_counts = {
                r["status"]: r["c"]
                for r in self._conn.execute(
                    "SELECT status, COUNT(*) AS c FROM entities WHERE domain = ? GROUP BY status",
                    (domain,),
                ).fetchall()
            }
            triple_count = self._conn.execute(
                "SELECT COUNT(*) AS c FROM triples WHERE domain = ?", (domain,)
            ).fetchone()["c"]

            landmarks = [
                {"id": r["id"], "type": r["type"], "name": r["name"], "summary": r["summary"]}
                for r in self._conn.execute(
                    """
                    SELECT id, type, name, summary FROM entities
                    WHERE domain = ? AND status != 'retired'
                      AND type IN ('host', 'tool_surface', 'storage', 'person', 'project')
                    ORDER BY type, id LIMIT 30
                    """,
                    (domain,),
                ).fetchall()
            ]
            return {
                "domain": domain,
                "description": dom_row["description"],
                "source_of_truth": dom_row["source_of_truth"],
                "entities_by_type": type_counts,
                "entities_by_status": status_counts,
                "triples_count": triple_count,
                "landmarks": landmarks,
                "meta": {
                    "domain": domain,
                    "updated_at": dom_row["updated_at"],
                    "semantics": SEMANTICS_TAG,
                },
            }

    def _hydrate_entity(self, domain: str, row: sqlite3.Row) -> dict[str, Any]:
        aliases = [
            r["alias"]
            for r in self._conn.execute(
                "SELECT alias FROM entity_aliases WHERE domain = ? AND entity_id = ? ORDER BY alias",
                (domain, row["id"]),
            ).fetchall()
        ]
        return {
            "domain": domain,
            "id": row["id"],
            "type": row["type"],
            "name": row["name"],
            "aliases": aliases,
            "status": row["status"],
            "summary": row["summary"],
            "props": json.loads(row["props_json"]),
        }

    def _entity_edges(
        self, domain: str, entity_id: str, *, include_retired: bool
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        status_clause = "" if include_retired else "AND t.status != 'retired'"
        outgoing = [
            {
                "s": r["s"],
                "p": r["p"],
                "o": r["o"],
                "o_name": r["o_name"],
                "o_status": r["o_status"],
                "qualifiers": json.loads(r["qualifiers_json"]),
                "status": r["status"],
            }
            for r in self._conn.execute(
                f"""
                SELECT t.s, t.p, t.o, e.name AS o_name, e.status AS o_status,
                       t.qualifiers_json, t.status
                FROM triples t
                JOIN entities e ON e.domain = t.domain AND e.id = t.o
                WHERE t.domain = ? AND t.s = ? {status_clause}
                ORDER BY t.p, t.o
                """,
                (domain, entity_id),
            ).fetchall()
        ]
        incoming = [
            {
                "s": r["s"],
                "s_name": r["s_name"],
                "s_status": r["s_status"],
                "p": r["p"],
                "o": r["o"],
                "qualifiers": json.loads(r["qualifiers_json"]),
                "status": r["status"],
            }
            for r in self._conn.execute(
                f"""
                SELECT t.s, e.name AS s_name, e.status AS s_status,
                       t.p, t.o, t.qualifiers_json, t.status
                FROM triples t
                JOIN entities e ON e.domain = t.domain AND e.id = t.s
                WHERE t.domain = ? AND t.o = ? {status_clause}
                ORDER BY t.p, t.s
                """,
                (domain, entity_id),
            ).fetchall()
        ]
        return outgoing, incoming

    def resolve(
        self,
        query: str,
        *,
        domain: str | None = None,
        include_retired: bool = False,
        limit: int = 5,
    ) -> dict[str, Any]:
        if domain is not None:
            validate_domain_name(domain)
        q = query.strip()
        if not q:
            return {"matches": [], "meta": {"domain": domain, "semantics": SEMANTICS_TAG}}
        q_norm = normalize_alias(q)
        limit = max(1, min(15, int(limit)))

        with self._lock:
            scored: dict[tuple[str, str], tuple[int, sqlite3.Row]] = {}

            def _add(rows: list[sqlite3.Row], score: int, *, force_retired: bool = False) -> None:
                for row in rows:
                    if not include_retired and not force_retired and row["status"] == "retired":
                        continue
                    key = (row["domain"], row["id"])
                    prev = scored.get(key)
                    if prev is None or score > prev[0]:
                        scored[key] = (score, row)

            dom_filter = "AND e.domain = ?" if domain else ""
            dom_params: tuple[Any, ...] = (domain,) if domain else ()

            # 1. Exact ID match (always surface retired exact hits to prevent hallucination).
            _add(
                self._conn.execute(
                    f"SELECT e.* FROM entities e WHERE LOWER(e.id) = ? {dom_filter}",
                    (q_norm, *dom_params),
                ).fetchall(),
                100,
                force_retired=True,
            )
            # 2. Exact name or alias match (always surface retired exact hits).
            _add(
                self._conn.execute(
                    f"SELECT e.* FROM entities e WHERE LOWER(e.name) = ? {dom_filter}",
                    (q_norm, *dom_params),
                ).fetchall(),
                95,
                force_retired=True,
            )
            _add(
                self._conn.execute(
                    f"""
                    SELECT DISTINCT e.* FROM entities e
                    JOIN entity_aliases a ON a.domain = e.domain AND a.entity_id = e.id
                    WHERE a.alias_norm = ? {dom_filter}
                    """,
                    (q_norm, *dom_params),
                ).fetchall(),
                90,
                force_retired=True,
            )

            # 3. Substring LIKE match on alias/name/summary (great for short CJK/English terms).
            like_pat = f"%{_escape_like(q)}%"
            _add(
                self._conn.execute(
                    f"""
                    SELECT DISTINCT e.* FROM entities e
                    LEFT JOIN entity_aliases a ON a.domain = e.domain AND a.entity_id = e.id
                    WHERE (e.name LIKE ? ESCAPE '\\' OR e.id LIKE ? ESCAPE '\\'
                           OR a.alias LIKE ? ESCAPE '\\')
                    {dom_filter}
                    LIMIT 25
                    """,
                    (like_pat, like_pat, like_pat, *dom_params),
                ).fetchall(),
                60,
            )
            _add(
                self._conn.execute(
                    f"""
                    SELECT e.* FROM entities e
                    WHERE e.summary LIKE ? ESCAPE '\\' {dom_filter}
                    LIMIT 25
                    """,
                    (like_pat, *dom_params),
                ).fetchall(),
                30,
            )

            # 4. Tokenized FTS5 match for multi-word queries.
            tokens = [t for t in q.replace('"', " ").split() if len(t) >= 2][:6]
            if tokens:
                fts_query = " AND ".join(f'"{t}"' for t in tokens)
                try:
                    fts_rows = self._conn.execute(
                        f"""
                        SELECT e.* FROM entities_fts f
                        JOIN entities e ON e.domain = f.domain AND e.id = f.entity_id
                        WHERE entities_fts MATCH ? {dom_filter}
                        LIMIT 20
                        """,
                        (fts_query, *dom_params),
                    ).fetchall()
                    _add(fts_rows, 50)
                except sqlite3.OperationalError:
                    pass

            ranked = sorted(
                scored.values(),
                key=lambda item: (-item[0], item[1]["status"] == "retired", item[1]["id"]),
            )[:limit]

            matches: list[dict[str, Any]] = []
            updated_at: str | None = None
            for score, row in ranked:
                dom = row["domain"]
                if updated_at is None:
                    drow = self._conn.execute(
                        "SELECT updated_at FROM domains WHERE name = ?", (dom,)
                    ).fetchone()
                    updated_at = drow["updated_at"] if drow else None
                ent = self._hydrate_entity(dom, row)
                show_retired_edges = include_retired or ent["status"] == "retired"
                outgoing, incoming = self._entity_edges(dom, ent["id"], include_retired=show_retired_edges)
                matches.append(
                    {
                        "match_score": score,
                        "entity": ent,
                        "outgoing": outgoing,
                        "incoming": incoming,
                    }
                )

            return {
                "query": q,
                "matches": matches,
                "meta": {
                    "domain": domain,
                    "updated_at": updated_at,
                    "semantics": SEMANTICS_TAG,
                },
            }

    def traverse(
        self,
        domain: str,
        entity_id: str,
        *,
        direction: str = "both",
        predicates: list[str] | None = None,
        depth: int = 2,
        include_retired: bool = False,
    ) -> dict[str, Any]:
        validate_domain_name(domain)
        if direction not in {"in", "out", "both"}:
            raise GraphValidationError(["direction must be one of 'in', 'out', 'both'"])
        depth = max(1, min(3, int(depth)))
        pred_set = set(predicates) if predicates else None

        with self._lock:
            dom_row = self._conn.execute(
                "SELECT updated_at FROM domains WHERE name = ?", (domain,)
            ).fetchone()
            root_row = self._conn.execute(
                "SELECT * FROM entities WHERE domain = ? AND id = ?", (domain, entity_id)
            ).fetchone()
            if root_row is None:
                return {
                    "error": f"entity {entity_id!r} not found in domain {domain!r}",
                    "meta": {"domain": domain, "semantics": SEMANTICS_TAG},
                }

            visited: dict[str, int] = {entity_id: 0}
            queue: deque[tuple[str, int]] = deque([(entity_id, 0)])
            collected_edges: list[dict[str, Any]] = []
            seen_edges: set[tuple[str, str, str, str]] = set()
            status_clause = "" if include_retired else "AND status != 'retired'"

            while queue:
                curr, dist = queue.popleft()
                if dist >= depth:
                    continue

                queries: list[tuple[str, str]] = []
                if direction in {"out", "both"}:
                    queries.append(
                        ("out", f"SELECT * FROM triples WHERE domain = ? AND s = ? {status_clause}")
                    )
                if direction in {"in", "both"}:
                    queries.append(
                        ("in", f"SELECT * FROM triples WHERE domain = ? AND o = ? {status_clause}")
                    )

                for dir_tag, sql in queries:
                    for r in self._conn.execute(sql, (domain, curr)).fetchall():
                        if pred_set is not None and r["p"] not in pred_set:
                            continue
                        neighbor = r["o"] if dir_tag == "out" else r["s"]
                        if not include_retired:
                            n_row = self._conn.execute(
                                "SELECT status FROM entities WHERE domain = ? AND id = ?",
                                (domain, neighbor),
                            ).fetchone()
                            if n_row is None or n_row["status"] == "retired":
                                continue
                        ekey = (r["s"], r["p"], r["o"], r["role_key"])
                        if ekey not in seen_edges:
                            seen_edges.add(ekey)
                            collected_edges.append(
                                {
                                    "hop": dist + 1,
                                    "s": r["s"],
                                    "p": r["p"],
                                    "o": r["o"],
                                    "qualifiers": json.loads(r["qualifiers_json"]),
                                    "status": r["status"],
                                }
                            )
                        if neighbor not in visited:
                            visited[neighbor] = dist + 1
                            queue.append((neighbor, dist + 1))

            nodes: list[dict[str, Any]] = []
            for eid, hop in sorted(visited.items(), key=lambda x: (x[1], x[0])):
                row = self._conn.execute(
                    "SELECT * FROM entities WHERE domain = ? AND id = ?", (domain, eid)
                ).fetchone()
                if row is not None:
                    ent = self._hydrate_entity(domain, row)
                    ent["hop"] = hop
                    nodes.append(ent)

            return {
                "root": entity_id,
                "direction": direction,
                "depth": depth,
                "nodes": nodes,
                "edges": collected_edges,
                "meta": {
                    "domain": domain,
                    "updated_at": dom_row["updated_at"] if dom_row else None,
                    "semantics": SEMANTICS_TAG,
                },
            }

    def query(
        self,
        *,
        domain: str | None = None,
        entity_type: str | None = None,
        status: str | None = None,
        predicate: str | None = None,
        prop_filter: dict[str, Any] | None = None,
        expiring_before: str | None = None,
        has_known_gap: bool | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        if domain is not None:
            validate_domain_name(domain)
        limit = max(1, min(100, int(limit)))

        with self._lock:
            updated_at: str | None = None
            if domain:
                drow = self._conn.execute(
                    "SELECT updated_at FROM domains WHERE name = ?", (domain,)
                ).fetchone()
                updated_at = drow["updated_at"] if drow else None

            if predicate is not None:
                clauses = ["t.p = ?"]
                params: list[Any] = [predicate]
                if domain:
                    clauses.append("t.domain = ?")
                    params.append(domain)
                if status:
                    clauses.append("t.status = ?")
                    params.append(status)
                else:
                    clauses.append("t.status != 'retired'")
                where = " AND ".join(clauses)
                rows = self._conn.execute(
                    f"""
                    SELECT t.domain, t.s, es.name AS s_name, t.p, t.o, eo.name AS o_name,
                           t.qualifiers_json, t.status, t.source
                    FROM triples t
                    JOIN entities es ON es.domain = t.domain AND es.id = t.s
                    JOIN entities eo ON eo.domain = t.domain AND eo.id = t.o
                    WHERE {where}
                    ORDER BY t.domain, t.s, t.o
                    LIMIT ?
                    """,
                    (*params, limit),
                ).fetchall()
                triples_out = [
                    {
                        "domain": r["domain"],
                        "s": r["s"],
                        "s_name": r["s_name"],
                        "p": r["p"],
                        "o": r["o"],
                        "o_name": r["o_name"],
                        "qualifiers": json.loads(r["qualifiers_json"]),
                        "status": r["status"],
                        "source": r["source"],
                    }
                    for r in rows
                ]
                return {
                    "triples": triples_out,
                    "count": len(triples_out),
                    "meta": {
                        "domain": domain,
                        "updated_at": updated_at,
                        "semantics": SEMANTICS_TAG,
                    },
                }

            clauses = ["1=1"]
            params = []
            if domain:
                clauses.append("domain = ?")
                params.append(domain)
            if entity_type:
                clauses.append("type = ?")
                params.append(entity_type)
            if status:
                clauses.append("status = ?")
                params.append(status)
            else:
                clauses.append("status != 'retired'")

            rows = self._conn.execute(
                f"SELECT * FROM entities WHERE {' AND '.join(clauses)} ORDER BY domain, type, id",
                tuple(params),
            ).fetchall()

            results: list[dict[str, Any]] = []
            for r in rows:
                ent = self._hydrate_entity(r["domain"], r)
                props = ent["props"]
                if prop_filter:
                    matched = True
                    for fk, fv in prop_filter.items():
                        actual = props.get(fk)
                        if isinstance(actual, list):
                            if fv not in actual:
                                matched = False
                                break
                        elif actual != fv:
                            matched = False
                            break
                    if not matched:
                        continue
                if expiring_before is not None:
                    exp = props.get("expires_at")
                    if not isinstance(exp, str) or exp[: len(expiring_before)] > expiring_before:
                        continue
                if has_known_gap is not None:
                    gaps = props.get("known_gaps")
                    entity_has_gap = isinstance(gaps, list) and len(gaps) > 0
                    if entity_has_gap != has_known_gap:
                        continue
                results.append(ent)

            if expiring_before is not None:
                results.sort(key=lambda e: str(e["props"].get("expires_at", "")))

            results = results[:limit]
            return {
                "entities": results,
                "count": len(results),
                "meta": {
                    "domain": domain,
                    "updated_at": updated_at,
                    "semantics": SEMANTICS_TAG,
                },
            }
