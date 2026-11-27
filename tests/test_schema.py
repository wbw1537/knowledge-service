"""Unit tests for controlled schema, granularity limits, and secret guards."""

from __future__ import annotations

from pathlib import Path

import yaml

from knowledge_service.schema import validate_domain_graph


def _valid_entity(eid: str = "svc:app", **overrides) -> dict:
    base = {
        "id": eid,
        "type": "service",
        "name": f"Service {eid}",
        "aliases": [eid.split(":")[1]],
        "status": "active",
        "summary": "A concise active service summary.",
        "props": {"port": 8080, "exposure": "lan_only"},
    }
    base.update(overrides)
    return base


def test_example_seed_is_valid() -> None:
    seed_path = Path(__file__).resolve().parent.parent / "examples" / "homelab-example.yaml"
    data = yaml.safe_load(seed_path.read_text(encoding="utf-8"))
    errors = validate_domain_graph(data["domain"], data["entities"], data["triples"])
    assert errors == []


def test_rejects_dangling_triple_references() -> None:
    entities = [_valid_entity("svc:app")]
    triples = [{"s": "svc:app", "p": "runs_on", "o": "host:missing", "status": "active"}]
    errors = validate_domain_graph("homelab", entities, triples)
    assert any("does not exist" in e for e in errors)


def test_rejects_unknown_type_and_predicate() -> None:
    entities = [
        _valid_entity("svc:a", type="unknown_type"),
        _valid_entity("host:b", type="host", name="Host B", aliases=["host-b"]),
    ]
    triples = [{"s": "svc:a", "p": "invented_pred", "o": "host:b", "status": "active"}]
    errors = validate_domain_graph("homelab", entities, triples)
    assert any("invalid type" in e for e in errors)
    assert any("not in controlled vocabulary" in e for e in errors)


def test_rejects_alias_collision_among_active_entities() -> None:
    entities = [
        _valid_entity("svc:bot", name="Bot", aliases=["瓦莱莉"]),
        _valid_entity("svc:bridge", name="Bridge", aliases=["瓦莱莉"]),
    ]
    errors = validate_domain_graph("homelab", entities, [])
    assert any("alias collision" in e for e in errors)


def test_rejects_bloat_summary_and_props_limits() -> None:
    entities = [
        _valid_entity(
            "svc:bloated",
            summary="x" * 161,
            props={f"k{i}": i for i in range(7)},
        )
    ]
    errors = validate_domain_graph("homelab", entities, [])
    assert any("summary length" in e for e in errors)
    assert any("props has 7 keys" in e for e in errors)


def test_rejects_multiline_and_code_fence_summary() -> None:
    entities = [_valid_entity("svc:bad", summary="line1\n```yaml\nfoo: bar\n```")]
    errors = validate_domain_graph("homelab", entities, [])
    assert any("single-line" in e for e in errors)


def test_rejects_same_role_active_conflict() -> None:
    entities = [
        _valid_entity("svc:agent", name="Agent", aliases=["agent"]),
        _valid_entity("ext:deepseek", type="external_service", name="DeepSeek", aliases=["ds"]),
        _valid_entity("ext:gemini", type="external_service", name="Gemini", aliases=["gm"]),
    ]
    triples = [
        {"s": "svc:agent", "p": "uses_provider", "o": "ext:deepseek", "qualifiers": {"role": "primary_llm"}},
        {"s": "svc:agent", "p": "uses_provider", "o": "ext:gemini", "qualifiers": {"role": "primary_llm"}},
    ]
    errors = validate_domain_graph("homelab", entities, triples)
    assert any("role conflict" in e for e in errors)


def test_rejects_retired_entity_with_active_edge() -> None:
    entities = [
        _valid_entity("host:old", type="host", name="Old", aliases=["old"], status="retired"),
        _valid_entity("host:new", type="host", name="New", aliases=["new"], status="active"),
    ]
    triples = [{"s": "host:old", "p": "replaced_by", "o": "host:new", "status": "active"}]
    errors = validate_domain_graph("homelab", entities, triples)
    assert any("retired entity" in e for e in errors)


def test_rejects_secret_keys_and_token_values() -> None:
    entities = [
        _valid_entity(
            "svc:leaky",
            summary="Uses sk-1234567890abcdef1234567890 for API calls",
            props={"api_key": "dummy", "note": "ghp_1234567890abcdefghijklmno"},
        )
    ]
    errors = validate_domain_graph("homelab", entities, [])
    assert any("forbidden secret property key" in e for e in errors)
    assert any("openai_or_deepseek_key" in e for e in errors)
    assert any("github_token" in e for e in errors)
