"""MCP server (Streamable HTTP & stdio) exposing the multi-domain Knowledge Graph."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
from collections.abc import Callable
from typing import Any

import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.responses import JSONResponse
from starlette.types import Receive, Scope, Send

from . import __version__
from .schema import ENTITY_STATUSES, ENTITY_TYPES, PREDICATES, TRIPLE_STATUSES
from .store import KnowledgeStore

SERVER_INSTRUCTIONS = (
    "Multi-domain semantic World Model (entities, aliases, relationships, capabilities, schedules, "
    "expiries, and retired landmarks).\n"
    "Semantics & boundaries:\n"
    "- Records represent compiled/recorded world-model intent, NEVER live runtime health. "
    "Use operational/live tools (e.g. Windmill, Home Assistant) to verify live status.\n"
    "- Knowledge vs Memory: store stable entities, aliases, cross-entity relationships, tool "
    "capabilities, recurring schedules, explicit credential/cert expiries, and major retirements "
    "here. Keep user preferences, conversational tone, episodic chat notes, transient states, "
    "and unexecuted hypotheses in personal memory instead.\n"
    "- Granularity: promote an object to an entity only if user-addressable, a multi-component "
    "dependency/failure hub, an agent tool surface, or a tracked schedule/expiry/retired landmark. "
    "Never record commit/image hashes, rollback paths, minor security patches, low-level tuning, "
    "or any secret/token values.\n"
    "- Always call knowledge_resolve before creating a new entity to avoid duplicates; use "
    "knowledge_merge_entities if duplicates occur. Replace changed relations in-place."
)


def _tool_definitions() -> list[types.Tool]:
    domain_prop = {
        "type": "string",
        "minLength": 1,
        "maxLength": 32,
        "description": "Domain name (e.g. 'homelab', 'people', 'projects').",
    }
    return [
        types.Tool(
            name="knowledge_overview",
            description=(
                "List all available knowledge domains, or inspect a single domain's entity counts "
                "and core landmarks. World-model intent only; not live runtime state."
            ),
            inputSchema={
                "type": "object",
                "properties": {"domain": domain_prop},
                "additionalProperties": False,
            },
        ),
        types.Tool(
            name="knowledge_resolve",
            description=(
                "Resolve an entity by ID, name, or colloquial alias (Chinese or English) and "
                "return its summary, props, and 1-hop incoming/outgoing relationships. Exact "
                "matches on retired entities are always returned so you know they are retired."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 120,
                        "description": "Entity ID, name, alias, or short keyword.",
                    },
                    "domain": domain_prop,
                    "include_retired": {
                        "type": "boolean",
                        "default": False,
                        "description": "Include retired entities in fuzzy results.",
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 15,
                        "default": 5,
                    },
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        ),
        types.Tool(
            name="knowledge_traverse",
            description=(
                "Traverse 1 to 3 hops from a known entity_id to inspect dependencies, routing "
                "chains, or downstream impact (e.g. direction='in' from a storage entity)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "domain": domain_prop,
                    "entity_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 105,
                        "description": "Canonical entity ID (e.g. 'storage:truenas_raid1').",
                    },
                    "direction": {
                        "type": "string",
                        "enum": ["in", "out", "both"],
                        "default": "both",
                    },
                    "predicates": {
                        "type": "array",
                        "items": {"type": "string", "enum": sorted(PREDICATES)},
                        "description": "Optional predicate allowlist for traversal.",
                    },
                    "depth": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 3,
                        "default": 2,
                    },
                    "include_retired": {
                        "type": "boolean",
                        "default": False,
                    },
                },
                "required": ["domain", "entity_id"],
                "additionalProperties": False,
            },
        ),
        types.Tool(
            name="knowledge_query",
            description=(
                "Run exact collection queries across entities or triples (e.g. all public "
                "services via prop_filter={'exposure':'public'}, credentials expiring before a "
                "date via expiring_before='2027-03-01', entities with has_known_gap=true, or all "
                "triples for a predicate)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "domain": domain_prop,
                    "entity_type": {
                        "type": "string",
                        "enum": sorted(ENTITY_TYPES),
                    },
                    "status": {
                        "type": "string",
                        "enum": sorted(ENTITY_STATUSES),
                    },
                    "predicate": {
                        "type": "string",
                        "enum": sorted(PREDICATES),
                        "description": "When set, returns matching triples instead of entities.",
                    },
                    "prop_filter": {
                        "type": "object",
                        "description": "Exact key/value matches against entity props.",
                    },
                    "expiring_before": {
                        "type": "string",
                        "maxLength": 32,
                        "description": (
                            "ISO date prefix (e.g. '2027-03-01') matched against props.expires_at."
                        ),
                    },
                    "has_known_gap": {
                        "type": "boolean",
                        "description": "Filter entities with non-empty props.known_gaps.",
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "default": 50,
                    },
                },
                "additionalProperties": False,
            },
        ),
        types.Tool(
            name="knowledge_mutate",
            description=(
                "Atomically update your Knowledge Graph with validated ops (upsert_domain, "
                "upsert_entity, retire_entity, delete_entity, upsert_triple, delete_triple). "
                "Use ONLY for durable entities, aliases, cross-entity relations, tool surfaces, "
                "schedules, expiries, and major retirements — keep preferences/episodes/transient "
                "states in personal memory. Entity gate: promote only user-addressable items, "
                "multi-component dependency hubs, agent tool surfaces, or tracked schedules/"
                "expiries/retired landmarks (never single-parent sidecars, embedded libs, or "
                "temp previews). Drop commit/image hashes, rollback paths, minor security "
                "patches, low-level audio/UI tuning, and all secrets. Always call "
                "knowledge_resolve first, replace changed roles in-place, and use retire_entity "
                "for major retirements. Enforces closed types/predicates, unique aliases, "
                "summary<=160 chars, props<=6 keys, single active role holder, and zero secrets."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "domain": domain_prop,
                    "reason": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 500,
                        "description": "Concise audit reason explaining why the graph changed.",
                    },
                    "source_ref": {
                        "type": "string",
                        "maxLength": 160,
                        "description": "Optional provenance tag (e.g. 'CR-20261127-001@b6ac90b').",
                    },
                    "ops": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 64,
                        "description": (
                            "List of mutation objects with 'op' in: upsert_domain, upsert_entity, "
                            "retire_entity, delete_entity, upsert_triple, delete_triple."
                        ),
                        "items": {
                            "type": "object",
                            "properties": {
                                "op": {
                                    "type": "string",
                                    "enum": [
                                        "upsert_domain",
                                        "upsert_entity",
                                        "retire_entity",
                                        "delete_entity",
                                        "upsert_triple",
                                        "delete_triple",
                                    ],
                                },
                                "description": {"type": "string"},
                                "source_of_truth": {"type": "string"},
                                "id": {"type": "string"},
                                "type": {"type": "string", "enum": sorted(ENTITY_TYPES)},
                                "name": {"type": "string"},
                                "aliases": {"type": "array", "items": {"type": "string"}},
                                "status": {
                                    "type": "string",
                                    "enum": sorted(ENTITY_STATUSES | TRIPLE_STATUSES),
                                },
                                "summary": {"type": "string"},
                                "props": {"type": "object"},
                                "merge_props": {"type": "boolean"},
                                "retired_date": {"type": "string"},
                                "replaced_by": {"type": "string"},
                                "retired_with": {"type": "string"},
                                "s": {"type": "string"},
                                "p": {"type": "string", "enum": sorted(PREDICATES)},
                                "o": {"type": "string"},
                                "qualifiers": {"type": "object"},
                                "source": {"type": "string"},
                                "replace_role": {"type": "boolean"},
                                "role": {"type": "string"},
                                "ignore_missing": {"type": "boolean"},
                            },
                            "required": ["op"],
                            "additionalProperties": False,
                        },
                    },
                },
                "required": ["domain", "ops", "reason"],
                "additionalProperties": False,
            },
        ),
        types.Tool(
            name="knowledge_merge_entities",
            description=(
                "Merge a duplicate entity (source_id) into a canonical entity (target_id), "
                "migrating aliases and rewiring all triples atomically with audit logging."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "domain": domain_prop,
                    "source_id": {"type": "string", "minLength": 1, "maxLength": 105},
                    "target_id": {"type": "string", "minLength": 1, "maxLength": 105},
                    "reason": {"type": "string", "minLength": 1, "maxLength": 500},
                    "source_ref": {"type": "string", "maxLength": 160},
                },
                "required": ["domain", "source_id", "target_id", "reason"],
                "additionalProperties": False,
            },
        ),
    ]


def build_mcp_server(get_store: Callable[[], KnowledgeStore]) -> Server:
    server = Server(
        "knowledge-service",
        version=__version__,
        instructions=SERVER_INSTRUCTIONS,
    )
    tools = _tool_definitions()

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return tools

    @server.call_tool(validate_input=True)
    async def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        store = get_store()
        if name == "knowledge_overview":
            return store.overview(arguments.get("domain"))

        if name == "knowledge_resolve":
            return store.resolve(
                arguments["query"],
                domain=arguments.get("domain"),
                include_retired=bool(arguments.get("include_retired", False)),
                limit=int(arguments.get("limit", 5)),
            )

        if name == "knowledge_traverse":
            return store.traverse(
                arguments["domain"],
                arguments["entity_id"],
                direction=str(arguments.get("direction", "both")),
                predicates=arguments.get("predicates"),
                depth=int(arguments.get("depth", 2)),
                include_retired=bool(arguments.get("include_retired", False)),
            )

        if name == "knowledge_query":
            return store.query(
                domain=arguments.get("domain"),
                entity_type=arguments.get("entity_type"),
                status=arguments.get("status"),
                predicate=arguments.get("predicate"),
                prop_filter=arguments.get("prop_filter"),
                expiring_before=arguments.get("expiring_before"),
                has_known_gap=arguments.get("has_known_gap"),
                limit=int(arguments.get("limit", 50)),
            )

        if name == "knowledge_mutate":
            return store.mutate(
                arguments["domain"],
                arguments["ops"],
                arguments["reason"],
                source_ref=str(arguments.get("source_ref", "")),
            )

        if name == "knowledge_merge_entities":
            return store.merge_entities(
                arguments["domain"],
                arguments["source_id"],
                arguments["target_id"],
                arguments["reason"],
                source_ref=str(arguments.get("source_ref", "")),
            )

        raise ValueError(f"unknown tool: {name}")

    return server


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


class _BearerAuthApp:
    """ASGI wrapper enforcing constant-time Bearer token auth on /mcp."""

    def __init__(self, inner: Any, token: str | None):
        self._inner = inner
        self._expected_digest = _digest(f"Bearer {token}") if token else None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._inner(scope, receive, send)
            return
        if self._expected_digest is not None:
            headers = {k.lower(): v for k, v in scope.get("headers", [])}
            auth = headers.get(b"authorization", b"").decode("latin-1")
            if not hmac.compare_digest(_digest(auth), self._expected_digest):
                resp = JSONResponse(
                    {"error": "Unauthorized"},
                    status_code=401,
                    headers={"Cache-Control": "no-store"},
                )
                await resp(scope, receive, send)
                return

        async def send_no_store(message: Any) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                if not any(k.lower() == b"cache-control" for k, _ in headers):
                    headers.append((b"cache-control", b"no-store"))
                message["headers"] = headers
            await send(message)

        await self._inner(scope, receive, send_no_store)


def create_http_app(
    store: KnowledgeStore,
    *,
    bearer_token: str | None,
    stateless: bool = False,
    json_response: bool = False,
) -> Any:
    mcp_server = build_mcp_server(lambda: store)
    session_manager = StreamableHTTPSessionManager(
        app=mcp_server,
        json_response=json_response,
        stateless=stateless,
    )

    async def _handle_mcp(scope: Scope, receive: Receive, send: Send) -> None:
        await session_manager.handle_request(scope, receive, send)

    protected_mcp = _BearerAuthApp(_handle_mcp, bearer_token)

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            async with contextlib.AsyncExitStack() as stack:
                while True:
                    message = await receive()
                    msg_type = message["type"]
                    if msg_type == "lifespan.startup":
                        try:
                            await stack.enter_async_context(session_manager.run())
                            await send({"type": "lifespan.startup.complete"})
                        except BaseException as exc:
                            await send({"type": "lifespan.startup.failed", "message": str(exc)})
                            return
                    elif msg_type == "lifespan.shutdown":
                        await stack.aclose()
                        await send({"type": "lifespan.shutdown.complete"})
                        return
            return

        if scope["type"] != "http":
            return

        path = scope.get("path", "")
        method = scope.get("method", "")
        if path == "/healthz" and method == "GET":
            info = store.health()
            resp = JSONResponse(
                {"status": "ready", "version": __version__, **info},
                headers={"Cache-Control": "no-store"},
            )
            await resp(scope, receive, send)
            return

        if path in {"/mcp", "/mcp/"}:
            await protected_mcp(scope, receive, send)
            return

        resp = JSONResponse(
            {"error": "Not found"},
            status_code=404,
            headers={"Cache-Control": "no-store"},
        )
        await resp(scope, receive, send)

    return app


async def run_stdio_server(store: KnowledgeStore) -> None:
    mcp_server = build_mcp_server(lambda: store)
    async with stdio_server() as (read_stream, write_stream):
        await mcp_server.run(
            read_stream,
            write_stream,
            mcp_server.create_initialization_options(),
        )
