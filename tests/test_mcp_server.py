"""End-to-end Streamable HTTP MCP and Bearer auth tests."""

from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path

import httpx
import pytest
import uvicorn
import yaml
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from knowledge_service.server import create_http_app
from knowledge_service.store import KnowledgeStore


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.asyncio
async def test_http_healthz_auth_and_mcp_tools(tmp_path: Path) -> None:
    seed_path = Path(__file__).resolve().parent.parent / "examples" / "homelab-example.yaml"
    data = yaml.safe_load(seed_path.read_text(encoding="utf-8"))
    store = KnowledgeStore(tmp_path)
    store.seed_domain(data)

    token = "test-bearer-secret-value-1234567890"
    app = create_http_app(store, bearer_token=token)
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    serve_task = asyncio.create_task(server.serve())

    try:
        base_url = f"http://127.0.0.1:{port}"
        async with httpx.AsyncClient(timeout=5.0) as client:
            for _ in range(50):
                try:
                    r = await client.get(f"{base_url}/healthz")
                    if r.status_code == 200:
                        break
                except httpx.ConnectError:
                    await asyncio.sleep(0.05)
            else:
                pytest.fail("server did not become ready")

            health = (await client.get(f"{base_url}/healthz")).json()
            assert health["status"] == "ready"
            assert "homelab" in health["domains"]

            # Missing or wrong bearer -> 401
            unauth = await client.post(
                f"{base_url}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"}
            )
            assert unauth.status_code == 401
            wrong = await client.post(
                f"{base_url}/mcp",
                headers={"Authorization": "Bearer wrong-token"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            )
            assert wrong.status_code == 401

        # Real Streamable HTTP MCP client session
        headers = {"Authorization": f"Bearer {token}"}
        async with httpx.AsyncClient(headers=headers, timeout=10.0) as mcp_http:
            async with streamable_http_client(f"{base_url}/mcp", http_client=mcp_http) as (
                read,
                write,
                _,
            ):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools_resp = await session.list_tools()
                    tool_names = sorted(t.name for t in tools_resp.tools)
                    assert tool_names == [
                        "knowledge_merge_entities",
                        "knowledge_mutate",
                        "knowledge_overview",
                        "knowledge_query",
                        "knowledge_resolve",
                        "knowledge_traverse",
                    ]

                    ov = await session.call_tool("knowledge_overview", {})
                    ov_data = json.loads(ov.content[0].text)
                    assert ov_data["domains"][0]["domain"] == "homelab"
                    assert ov_data["meta"]["semantics"] == "compiled_world_model_not_live_state"

                    res = await session.call_tool("knowledge_resolve", {"query": "old-server"})
                    res_data = json.loads(res.content[0].text)
                    assert res_data["matches"][0]["entity"]["id"] == "host:legacy_vm"
                    assert res_data["matches"][0]["entity"]["status"] == "retired"

                    trav = await session.call_tool(
                        "knowledge_traverse",
                        {
                            "domain": "homelab",
                            "entity_id": "host:nas_node",
                            "direction": "in",
                            "depth": 2,
                        },
                    )
                    trav_data = json.loads(trav.content[0].text)
                    assert any(n["id"] == "svc:music_server" for n in trav_data["nodes"])

                    qry = await session.call_tool(
                        "knowledge_query",
                        {"domain": "homelab", "expiring_before": "2026-05-01"},
                    )
                    qry_data = json.loads(qry.content[0].text)
                    assert qry_data["count"] == 1

                    mut = await session.call_tool(
                        "knowledge_mutate",
                        {
                            "domain": "homelab",
                            "reason": "Add test service",
                            "source_ref": "CR-TEST-HTTP",
                            "ops": [
                                {
                                    "op": "upsert_entity",
                                    "id": "svc:demo_box",
                                    "type": "service",
                                    "name": "Demo Box",
                                    "aliases": ["demo"],
                                    "summary": "Temporary demo service for HTTP MCP test.",
                                    "props": {"exposure": "lan_only"},
                                },
                                {
                                    "op": "upsert_triple",
                                    "s": "svc:demo_box",
                                    "p": "runs_on",
                                    "o": "host:app_node",
                                },
                            ],
                        },
                    )
                    mut_data = json.loads(mut.content[0].text)
                    assert mut_data["applied_ops"] == 2

                    # Reject secret leakage via MCP call
                    bad = await session.call_tool(
                        "knowledge_mutate",
                        {
                            "domain": "homelab",
                            "reason": "Try secret",
                            "ops": [
                                {
                                    "op": "upsert_entity",
                                    "id": "svc:bad_secret",
                                    "type": "service",
                                    "name": "Bad",
                                    "summary": "Contains sk-1234567890abcdef1234567890",
                                }
                            ],
                        },
                    )
                    assert bad.isError is True
    finally:
        server.should_exit = True
        await serve_task
        store.close()
