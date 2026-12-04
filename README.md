# Knowledge Service

Personal Agent connects to this service over MCP. Check the Agent's MCP configuration and callers when changing the graph schema or tool contracts. See the [Personal Agent system architecture](https://github.com/wbw1537/personal-agent/blob/codex/homeview-agent/ARCHITECTURE.md) for dependency and contract ownership.

A lightweight, self-hosted, multi-domain semantic knowledge graph **MCP server** (Streamable HTTP & stdio) built for personal agents.

It stores a structured **world model** (entities, aliases, typed relationships, schedules, expiries, and retired landmarks) in a single SQLite database with FTS5 search, strict server-side granularity & security guards, and an append-only `mutations.jsonl` audit log supporting deterministic rollback.

## Design Principles

- **Zero external LLM or embedding calls**: deterministic <5 ms local graph lookups and structured SQL filters; runs cleanly with zero outbound internet access.
- **Static MCP tool surface (`listChanged: false`)**: 6 orthogonal tools shared across all domains so host agents preserve prompt KV-cache hit rates as new domains are added.
- **Server-enforced granularity & hygiene guards**: every mutation is validated atomically for referential integrity, closed entity-type/predicate vocabularies, alias uniqueness, anti-bloat bounds (`summary <= 160` chars, `props <= 6` keys), single-role conflict prevention, and secret/credential leak rejection.
- **Auditable & reversible**: every seed, mutation, entity merge, and rollback appends a versioned record with a pre-change domain snapshot to `mutations.jsonl`.

## MCP Tools

### Read (4)
- `knowledge_overview(domain?)` — List loaded domains or inspect a domain's core landmarks and counts.
- `knowledge_resolve(query, domain?, include_retired?)` — Resolve an entity by ID, name, or alias (with 1-hop incoming/outgoing edges). Exact matches on `retired` entities are always surfaced to prevent hallucination.
- `knowledge_traverse(domain, entity_id, direction?, predicates?, depth?, include_retired?)` — 1–3 hop graph traversal for dependency and impact analysis.
- `knowledge_query(domain?, entity_type?, status?, predicate?, prop_filter?, expiring_before?, has_known_gap?, limit?)` — Exact collection queries (e.g., all public services, upcoming expiries, known gaps).

### Write (2)
- `knowledge_mutate(domain, ops, reason, source_ref?)` — Atomic validated batch mutations (`upsert_domain`, `upsert_entity`, `retire_entity`, `delete_entity`, `upsert_triple`, `delete_triple`).
- `knowledge_merge_entities(domain, source_id, target_id, reason, source_ref?)` — Merge duplicate entities while migrating aliases and rewiring edges.

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[test]"
pytest

# Validate a compiled YAML seed
knowledge-service validate examples/homelab-example.yaml

# Seed a local SQLite database
knowledge-service seed --data-dir /tmp/ks-demo examples/homelab-example.yaml

# Run Streamable HTTP MCP server
KNOWLEDGE_DATA_DIR=/tmp/ks-demo \
KNOWLEDGE_BEARER_TOKEN=replace-with-strong-token \
knowledge-service serve --transport http --host 127.0.0.1 --port 4185
```

## CLI Commands

- `knowledge-service serve [--transport http|stdio] [--host 0.0.0.0] [--port 4185] [--data-dir ...] [--token-file ...]`
- `knowledge-service validate <seed.yaml>`
- `knowledge-service seed --data-dir <dir> <seed.yaml> [--replace]`
- `knowledge-service dump --data-dir <dir> --domain <name>`
- `knowledge-service audit --data-dir <dir> [--limit 20]`
- `knowledge-service rollback --data-dir <dir> --domain <name> --to-seq <seq>`

## Environment Variables

- `KNOWLEDGE_DATA_DIR`: persistent directory for `knowledge.sqlite3` and `mutations.jsonl` (default: `/var/lib/knowledge-service`)
- `KNOWLEDGE_BEARER_TOKEN_FILE`: path to mode-`0400`/`0440` file containing the HTTP Bearer token
- `KNOWLEDGE_BEARER_TOKEN`: alternative env var for local development (ignored if token file is set)
