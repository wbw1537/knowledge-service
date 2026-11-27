"""Tests for KnowledgeStore CRUD, traversal, structured queries, merge, and rollback."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from knowledge_service.schema import GraphValidationError
from knowledge_service.store import KnowledgeStore


@pytest.fixture()
def seeded_store(tmp_path: Path) -> KnowledgeStore:
    seed_path = Path(__file__).resolve().parent.parent / "examples" / "homelab-example.yaml"
    data = yaml.safe_load(seed_path.read_text(encoding="utf-8"))
    store = KnowledgeStore(tmp_path)
    store.seed_domain(data)
    yield store
    store.close()


def test_overview_resolve_and_retired_exact_hit(seeded_store: KnowledgeStore) -> None:
    ov = seeded_store.overview()
    assert len(ov["domains"]) == 1
    assert ov["domains"][0]["domain"] == "homelab"
    assert ov["domains"][0]["entities_count"] == 7

    dom_ov = seeded_store.overview("homelab")
    assert dom_ov["triples_count"] == 6

    # Active alias resolution
    res = seeded_store.resolve("music-server", domain="homelab")
    assert res["matches"][0]["entity"]["id"] == "svc:music_server"
    assert any(
        e["p"] == "depends_on" and e["o"] == "storage:nas_media" for e in res["matches"][0]["outgoing"]
    )

    # Retired exact alias still surfaces even when include_retired=False
    ret = seeded_store.resolve("old-server", domain="homelab", include_retired=False)
    assert len(ret["matches"]) == 1
    assert ret["matches"][0]["entity"]["id"] == "host:legacy_vm"
    assert ret["matches"][0]["entity"]["status"] == "retired"
    assert ret["matches"][0]["outgoing"][0]["p"] == "replaced_by"


def test_traverse_impact_and_query_filters(seeded_store: KnowledgeStore) -> None:
    # 2-hop upstream impact from nas_node -> storage:nas_media -> svc:music_server
    trav = seeded_store.traverse("homelab", "host:nas_node", direction="in", depth=2)
    node_ids = {n["id"] for n in trav["nodes"]}
    assert {"host:nas_node", "storage:nas_media", "svc:music_server"} <= node_ids

    # Query public services
    pub = seeded_store.query(domain="homelab", entity_type="service", prop_filter={"exposure": "public"})
    assert [e["id"] for e in pub["entities"]] == ["svc:music_server"]

    # Query expiring credentials
    exp = seeded_store.query(domain="homelab", expiring_before="2026-05-01")
    assert [e["id"] for e in exp["entities"]] == ["cred:ops_mcp_token"]

    # Query by predicate
    routes = seeded_store.query(domain="homelab", predicate="routes_to")
    assert routes["count"] == 1
    assert routes["triples"][0]["o"] == "svc:music_server"


def test_mutate_replace_role_retire_and_rollback(seeded_store: KnowledgeStore) -> None:
    # Add LLM providers and agent, then swap primary_llm in place
    r1 = seeded_store.mutate(
        "homelab",
        ops=[
            {
                "op": "upsert_entity",
                "id": "svc:agent",
                "type": "service",
                "name": "Personal Agent",
                "aliases": ["个人助手"],
                "summary": "Personal assistant service.",
                "props": {"exposure": "lan_only"},
            },
            {
                "op": "upsert_entity",
                "id": "ext:provider_a",
                "type": "external_service",
                "name": "Provider A",
                "aliases": ["prov-a"],
                "summary": "First LLM provider.",
            },
            {
                "op": "upsert_entity",
                "id": "ext:provider_b",
                "type": "external_service",
                "name": "Provider B",
                "aliases": ["prov-b"],
                "summary": "Second LLM provider.",
            },
            {
                "op": "upsert_triple",
                "s": "svc:agent",
                "p": "uses_provider",
                "o": "ext:provider_a",
                "qualifiers": {"role": "primary_llm"},
            },
        ],
        reason="Add personal agent and providers",
        source_ref="CR-TEST-001",
    )
    seq_add = r1["seq"]

    # Swap primary_llm using replace_role=True (default)
    r2 = seeded_store.mutate(
        "homelab",
        ops=[
            {
                "op": "upsert_triple",
                "s": "svc:agent",
                "p": "uses_provider",
                "o": "ext:provider_b",
                "qualifiers": {"role": "primary_llm"},
            }
        ],
        reason="Switch primary_llm to Provider B",
        source_ref="CR-TEST-002",
    )
    res = seeded_store.resolve("个人助手", domain="homelab")
    active_providers = [e["o"] for e in res["matches"][0]["outgoing"] if e["p"] == "uses_provider"]
    assert active_providers == ["ext:provider_b"]

    # Retire svc:music_server and verify active edges are stripped
    seeded_store.mutate(
        "homelab",
        ops=[
            {
                "op": "retire_entity",
                "id": "svc:music_server",
                "retired_date": "2026-06-01",
                "replaced_by": "svc:agent",
            }
        ],
        reason="Retire music server",
    )
    ret_music = seeded_store.resolve("music-server", domain="homelab")
    assert ret_music["matches"][0]["entity"]["status"] == "retired"
    assert [e["p"] for e in ret_music["matches"][0]["outgoing"]] == ["replaced_by"]

    # Rollback to before r2 -> primary_llm should revert to provider_a and music_server active again
    seeded_store.rollback("homelab", to_seq=r2["seq"], reason="Revert swap and retirement")
    res_after = seeded_store.resolve("个人助手", domain="homelab")
    assert [e["o"] for e in res_after["matches"][0]["outgoing"] if e["p"] == "uses_provider"] == [
        "ext:provider_a"
    ]
    assert (
        seeded_store.resolve("music-server", domain="homelab")["matches"][0]["entity"]["status"] == "active"
    )

    audit = seeded_store.list_audit(domain="homelab", limit=10)
    assert audit[0]["action"] == "seed_domain"
    assert audit[-1]["action"] == "rollback"
    assert any(a["seq"] == seq_add and a["source_ref"] == "CR-TEST-001" for a in audit)


def test_merge_entities_and_multi_domain(seeded_store: KnowledgeStore) -> None:
    # Create a new personal domain directly via mutate
    seeded_store.mutate(
        "people",
        ops=[
            {"op": "upsert_domain", "description": "Personal contacts and orgs"},
            {
                "op": "upsert_entity",
                "id": "person:alice",
                "type": "person",
                "name": "Alice",
                "aliases": ["小爱"],
                "summary": "Colleague working on robotics.",
            },
            {
                "op": "upsert_entity",
                "id": "person:alice_dup",
                "type": "person",
                "name": "Alice Chen",
                "aliases": ["阿丽斯"],
                "summary": "Duplicate entry for Alice.",
            },
            {
                "op": "upsert_entity",
                "id": "org:acme",
                "type": "organization",
                "name": "Acme Robotics",
                "aliases": ["Acme"],
                "summary": "Robotics company.",
            },
            {"op": "upsert_triple", "s": "person:alice_dup", "p": "works_at", "o": "org:acme"},
        ],
        reason="Add people domain entries",
    )

    merged = seeded_store.merge_entities(
        "people", "person:alice_dup", "person:alice", reason="Deduplicate Alice"
    )
    assert merged["merged_into"] == "person:alice"

    res = seeded_store.resolve("阿丽斯", domain="people")
    assert res["matches"][0]["entity"]["id"] == "person:alice"
    assert res["matches"][0]["outgoing"][0]["o"] == "org:acme"

    # Validation failure must leave database completely unchanged
    with pytest.raises(GraphValidationError):
        seeded_store.mutate(
            "people",
            ops=[{"op": "upsert_triple", "s": "person:alice", "p": "works_at", "o": "org:nonexistent"}],
            reason="Broken edge",
        )
    assert seeded_store.overview("people")["entities_by_status"]["active"] == 2
