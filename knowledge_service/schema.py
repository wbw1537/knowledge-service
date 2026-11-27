"""Controlled schema, granularity rules, and security validation guards."""

from __future__ import annotations

import json
import re
from typing import Any

SCHEMA_VERSION = "0.2"

ENTITY_TYPES: frozenset[str] = frozenset(
    {
        # Infrastructure / Homelab domain types
        "host",
        "service",
        "external_service",
        "storage",
        "domain_route",
        "schedule",
        "tool_surface",
        "hardware",
        "credential_lifecycle",
        # General personal-domain types
        "person",
        "organization",
        "project",
        "device",
        "place",
        "concept",
        "asset",
    }
)

PREDICATES: frozenset[str] = frozenset(
    {
        # Topology & routing
        "runs_on",
        "routes_to",
        "proxied_by",
        "forwarded_from",
        "manages",
        # Dependencies & runtime
        "depends_on",
        "stores_data_on",
        "uses_provider",
        "fallback_to",
        "sends_mail_via",
        "receives_mail_via",
        "connects_to",
        # Agent & automation
        "exposes_tools_to",
        "can_inspect",
        "can_control",
        "triggers",
        "delegates_to",
        "serves_client",
        # Ops & lifecycle
        "backed_up_by",
        "monitored_by",
        "renews_cert_for",
        "updates_dns_for",
        "has_expiry",
        "replaced_by",
        "retired_with",
        # General personal-domain relations
        "belongs_to",
        "works_at",
        "owns",
        "located_in",
        "collaborates_with",
        "related_to",
    }
)

ENTITY_STATUSES: frozenset[str] = frozenset({"active", "on_demand", "retired"})
TRIPLE_STATUSES: frozenset[str] = frozenset({"active", "retired"})
RETIRED_LINEAGE_PREDICATES: frozenset[str] = frozenset({"replaced_by", "retired_with"})

DOMAIN_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
ENTITY_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,23}:[a-z0-9][a-z0-9_.-]{0,79}$")

MAX_SUMMARY_CHARS = 160
MAX_PROPS_KEYS = 6
MAX_PROP_VALUE_JSON_CHARS = 240
MAX_PROP_LIST_ITEMS = 12
MAX_ALIASES = 12
MAX_ALIAS_CHARS = 80
MAX_QUALIFIER_KEYS = 6
MAX_QUALIFIER_JSON_CHARS = 240
MAX_SOURCE_CHARS = 160

FORBIDDEN_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "secret",
        "secret_key",
        "client_secret",
        "api_key",
        "apikey",
        "private_key",
        "access_token",
        "refresh_token",
        "bearer_token",
        "auth_token",
        "token_value",
        "authorization",
    }
)

SECRET_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("openai_or_deepseek_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("bearer_header", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
)


class GraphValidationError(ValueError):
    """Raised when a domain graph or mutation violates schema or hygiene guards."""

    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("; ".join(errors))


def normalize_alias(value: str) -> str:
    return value.strip().casefold()


def validate_domain_name(domain: str) -> str:
    if not isinstance(domain, str) or not DOMAIN_RE.match(domain):
        raise GraphValidationError([f"invalid domain name {domain!r}; must match {DOMAIN_RE.pattern}"])
    return domain


def _scan_text_for_secrets(text: str, location: str, errors: list[str]) -> None:
    for label, pattern in SECRET_VALUE_PATTERNS:
        if pattern.search(text):
            errors.append(f"{location}: rejected potential secret material ({label})")


def _scan_mapping_for_secrets(mapping: dict[str, Any], location: str, errors: list[str]) -> None:
    for key, value in mapping.items():
        if isinstance(key, str) and key.strip().casefold() in FORBIDDEN_SECRET_KEYS:
            errors.append(f"{location}.{key}: forbidden secret property key")
        if isinstance(value, str):
            _scan_text_for_secrets(value, f"{location}.{key}", errors)
        elif isinstance(value, list):
            for idx, item in enumerate(value):
                if isinstance(item, str):
                    _scan_text_for_secrets(item, f"{location}.{key}[{idx}]", errors)


def scan_reason_for_secrets(text: str, location: str = "reason") -> None:
    errors: list[str] = []
    _scan_text_for_secrets(text, location, errors)
    if errors:
        raise GraphValidationError(errors)


def _validate_scalar_or_short_list(value: Any, location: str, errors: list[str]) -> None:
    if value is None or isinstance(value, (bool, int, float)):
        return
    if isinstance(value, str):
        if "\n" in value or "\r" in value or "```" in value:
            errors.append(f"{location}: multiline text or code fences are not allowed")
        if len(value) > MAX_PROP_VALUE_JSON_CHARS:
            errors.append(f"{location}: exceeds {MAX_PROP_VALUE_JSON_CHARS} chars")
        return
    if isinstance(value, list):
        if len(value) > MAX_PROP_LIST_ITEMS:
            errors.append(f"{location}: list exceeds {MAX_PROP_LIST_ITEMS} items")
        for idx, item in enumerate(value):
            if not isinstance(item, (str, int, float, bool)):
                errors.append(f"{location}[{idx}]: list items must be scalar values")
            elif isinstance(item, str) and ("\n" in item or "\r" in item or "```" in item):
                errors.append(f"{location}[{idx}]: multiline text or code fences are not allowed")
        encoded = json.dumps(value, ensure_ascii=False)
        if len(encoded) > MAX_PROP_VALUE_JSON_CHARS:
            errors.append(f"{location}: serialized list exceeds {MAX_PROP_VALUE_JSON_CHARS} chars")
        return
    errors.append(f"{location}: nested objects are not allowed; use scalars or short lists")


def validate_entity(entity: dict[str, Any], errors: list[str]) -> None:
    eid = entity.get("id")
    if not isinstance(eid, str) or not ENTITY_ID_RE.match(eid):
        errors.append(f"entity id {eid!r}: must match {ENTITY_ID_RE.pattern}")
        eid_label = repr(eid)
    else:
        eid_label = eid

    etype = entity.get("type")
    if not isinstance(etype, str) or etype not in ENTITY_TYPES:
        errors.append(f"entity {eid_label}: invalid type {etype!r} (allowed: {sorted(ENTITY_TYPES)})")

    name = entity.get("name")
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 100:
        errors.append(f"entity {eid_label}: name must be a non-empty string <= 100 chars")
    elif "\n" in name or "\r" in name:
        errors.append(f"entity {eid_label}: name must be single-line")
    else:
        _scan_text_for_secrets(name, f"entity {eid_label}.name", errors)

    status = entity.get("status", "active")
    if status not in ENTITY_STATUSES:
        errors.append(f"entity {eid_label}: invalid status {status!r} (allowed: {sorted(ENTITY_STATUSES)})")

    summary = entity.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        errors.append(f"entity {eid_label}: summary must be a non-empty string")
    else:
        if "\n" in summary or "\r" in summary or "```" in summary:
            errors.append(f"entity {eid_label}: summary must be single-line without code fences")
        if len(summary.strip()) > MAX_SUMMARY_CHARS:
            errors.append(
                f"entity {eid_label}: summary length {len(summary.strip())} exceeds limit {MAX_SUMMARY_CHARS}"
            )
        _scan_text_for_secrets(summary, f"entity {eid_label}.summary", errors)

    aliases = entity.get("aliases", [])
    if not isinstance(aliases, list):
        errors.append(f"entity {eid_label}: aliases must be a list of strings")
    else:
        if len(aliases) > MAX_ALIASES:
            errors.append(f"entity {eid_label}: aliases count exceeds limit {MAX_ALIASES}")
        for idx, alias in enumerate(aliases):
            if not isinstance(alias, str) or not alias.strip():
                errors.append(f"entity {eid_label}.aliases[{idx}]: must be a non-empty string")
            elif len(alias.strip()) > MAX_ALIAS_CHARS or "\n" in alias or "\r" in alias:
                errors.append(
                    f"entity {eid_label}.aliases[{idx}]: must be single-line <= {MAX_ALIAS_CHARS} chars"
                )
            else:
                _scan_text_for_secrets(alias, f"entity {eid_label}.aliases[{idx}]", errors)

    props = entity.get("props", {})
    if not isinstance(props, dict):
        errors.append(f"entity {eid_label}: props must be an object")
    else:
        if len(props) > MAX_PROPS_KEYS:
            errors.append(f"entity {eid_label}: props has {len(props)} keys (limit: {MAX_PROPS_KEYS})")
        for k, v in props.items():
            if not isinstance(k, str) or not k.strip():
                errors.append(f"entity {eid_label}.props: keys must be non-empty strings")
                continue
            _validate_scalar_or_short_list(v, f"entity {eid_label}.props.{k}", errors)
        _scan_mapping_for_secrets(props, f"entity {eid_label}.props", errors)


def validate_triple(triple: dict[str, Any], entity_map: dict[str, dict[str, Any]], errors: list[str]) -> None:
    s = triple.get("s")
    p = triple.get("p")
    o = triple.get("o")
    label = f"triple({s!r}, {p!r}, {o!r})"

    if not isinstance(s, str) or s not in entity_map:
        errors.append(f"{label}: subject {s!r} does not exist in domain entities")
    if not isinstance(p, str) or p not in PREDICATES:
        errors.append(f"{label}: predicate {p!r} is not in controlled vocabulary")
    if not isinstance(o, str) or o not in entity_map:
        errors.append(f"{label}: object {o!r} does not exist in domain entities")
    if isinstance(s, str) and isinstance(o, str) and s == o:
        errors.append(f"{label}: self-referential triples are not allowed")

    status = triple.get("status", "active")
    if status not in TRIPLE_STATUSES:
        errors.append(f"{label}: invalid status {status!r} (allowed: {sorted(TRIPLE_STATUSES)})")

    qualifiers = triple.get("qualifiers", {})
    if not isinstance(qualifiers, dict):
        errors.append(f"{label}: qualifiers must be an object")
    else:
        if len(qualifiers) > MAX_QUALIFIER_KEYS:
            errors.append(f"{label}: qualifiers has {len(qualifiers)} keys (limit: {MAX_QUALIFIER_KEYS})")
        for k, v in qualifiers.items():
            if not isinstance(k, str) or not k.strip():
                errors.append(f"{label}.qualifiers: keys must be non-empty strings")
                continue
            _validate_scalar_or_short_list(v, f"{label}.qualifiers.{k}", errors)
        encoded = json.dumps(qualifiers, ensure_ascii=False)
        if len(encoded) > MAX_QUALIFIER_JSON_CHARS:
            errors.append(f"{label}: serialized qualifiers exceed {MAX_QUALIFIER_JSON_CHARS} chars")
        _scan_mapping_for_secrets(qualifiers, f"{label}.qualifiers", errors)

    source = triple.get("source", "")
    if not isinstance(source, str) or len(source) > MAX_SOURCE_CHARS or "\n" in source:
        errors.append(f"{label}: source must be a single-line string <= {MAX_SOURCE_CHARS} chars")
    elif source:
        _scan_text_for_secrets(source, f"{label}.source", errors)


def validate_domain_graph(
    domain: str,
    entities: list[dict[str, Any]],
    triples: list[dict[str, Any]],
) -> list[str]:
    """Run all 6 hard schema, granularity, conflict, and secret guards."""
    errors: list[str] = []
    try:
        validate_domain_name(domain)
    except GraphValidationError as exc:
        errors.extend(exc.errors)

    entity_map: dict[str, dict[str, Any]] = {}
    for entity in entities:
        if not isinstance(entity, dict):
            errors.append("each entity must be an object")
            continue
        validate_entity(entity, errors)
        eid = entity.get("id")
        if isinstance(eid, str):
            if eid in entity_map:
                errors.append(f"duplicate entity id {eid!r} in domain {domain!r}")
            else:
                entity_map[eid] = entity

    # Guard 3: Global alias/name uniqueness among non-retired entities in the domain.
    alias_owners: dict[str, str] = {}
    for eid, entity in entity_map.items():
        if entity.get("status", "active") == "retired":
            continue
        terms: list[str] = []
        name = entity.get("name")
        if isinstance(name, str) and name.strip():
            terms.append(name)
        aliases = entity.get("aliases", [])
        if isinstance(aliases, list):
            terms.extend(a for a in aliases if isinstance(a, str) and a.strip())
        seen_local: set[str] = set()
        for raw_term in terms:
            norm = normalize_alias(raw_term)
            if not norm or norm in seen_local:
                continue
            seen_local.add(norm)
            existing_owner = alias_owners.get(norm)
            if existing_owner is not None and existing_owner != eid:
                errors.append(
                    f"alias collision on {raw_term!r}: claimed by both {existing_owner!r} and {eid!r}"
                )
            else:
                alias_owners[norm] = eid

    # Guard 1, 2, 4, 5, 6 on triples.
    active_roles: dict[tuple[str, str, str], str] = {}
    seen_triple_keys: set[tuple[str, str, str, str]] = set()
    for triple in triples:
        if not isinstance(triple, dict):
            errors.append("each triple must be an object")
            continue
        validate_triple(triple, entity_map, errors)
        s = triple.get("s")
        p = triple.get("p")
        o = triple.get("o")
        status = triple.get("status", "active")
        qualifiers = triple.get("qualifiers") if isinstance(triple.get("qualifiers"), dict) else {}
        role_val = qualifiers.get("role")
        role_key = role_val.strip().casefold() if isinstance(role_val, str) and role_val.strip() else ""

        if isinstance(s, str) and isinstance(p, str) and isinstance(o, str):
            tkey = (s, p, o, role_key)
            if tkey in seen_triple_keys:
                errors.append(f"duplicate triple ({s}, {p}, {o}, role={role_key!r})")
            seen_triple_keys.add(tkey)

            # Retired entities should only carry retired lineage edges, not active runtime edges.
            if status == "active":
                s_ent = entity_map.get(s)
                o_ent = entity_map.get(o)
                if s_ent and s_ent.get("status") == "retired":
                    errors.append(f"triple({s}, {p}, {o}): retired entity {s!r} cannot have active edges")
                if o_ent and o_ent.get("status") == "retired":
                    errors.append(f"triple({s}, {p}, {o}): retired entity {o!r} cannot have active edges")

            # Guard 5: Same-role conflict prevention for active triples.
            if status == "active" and role_key:
                rk = (s, p, role_key)
                prev_o = active_roles.get(rk)
                if prev_o is not None and prev_o != o:
                    errors.append(
                        f"role conflict on ({s}, {p}, role={role_val!r}): "
                        f"cannot have both {prev_o!r} and {o!r} active simultaneously"
                    )
                active_roles[rk] = o

    return errors


def ensure_valid_domain_graph(
    domain: str,
    entities: list[dict[str, Any]],
    triples: list[dict[str, Any]],
) -> None:
    errors = validate_domain_graph(domain, entities, triples)
    if errors:
        raise GraphValidationError(errors)
