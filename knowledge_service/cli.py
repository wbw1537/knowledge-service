"""CLI entrypoint for knowledge-service (serve, validate, seed, dump, audit, rollback)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

import uvicorn
import yaml

from . import __version__
from .schema import GraphValidationError, validate_domain_graph
from .server import create_http_app, run_stdio_server
from .store import KnowledgeStore

DEFAULT_DATA_DIR = "/var/lib/knowledge-service"


def _load_yaml_file(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected YAML mapping at root")
    return data


def _resolve_bearer_token(token_file: str | None) -> str | None:
    file_path = token_file or os.environ.get("KNOWLEDGE_BEARER_TOKEN_FILE")
    if file_path:
        raw = Path(file_path).read_text(encoding="utf-8").strip()
        if not raw:
            raise ValueError(f"bearer token file {file_path!r} is empty")
        return raw
    env_val = os.environ.get("KNOWLEDGE_BEARER_TOKEN", "").strip()
    return env_val or None


def _cmd_validate(args: argparse.Namespace) -> int:
    data = _load_yaml_file(Path(args.file))
    domain = str(data.get("domain", ""))
    entities = data.get("entities", [])
    triples = data.get("triples", [])
    errors = validate_domain_graph(domain, entities, triples)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"Validation failed with {len(errors)} error(s).", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "valid": True,
                "domain": domain,
                "entities": len(entities),
                "triples": len(triples),
            },
            ensure_ascii=False,
        )
    )
    return 0


def _cmd_seed(args: argparse.Namespace) -> int:
    data = _load_yaml_file(Path(args.file))
    store = KnowledgeStore(args.data_dir)
    try:
        result = store.seed_domain(
            data,
            replace=bool(args.replace),
            reason=args.reason,
            source_ref=args.source_ref or Path(args.file).name,
        )
        print(json.dumps(result, ensure_ascii=False))
        return 0
    finally:
        store.close()


def _cmd_dump(args: argparse.Namespace) -> int:
    store = KnowledgeStore(args.data_dir)
    try:
        dumped = store.dump_domain(args.domain)
        if args.format == "json":
            print(json.dumps(dumped, ensure_ascii=False, indent=2))
        else:
            print(yaml.safe_dump(dumped, allow_unicode=True, sort_keys=False))
        return 0
    finally:
        store.close()


def _cmd_audit(args: argparse.Namespace) -> int:
    store = KnowledgeStore(args.data_dir)
    try:
        entries = store.list_audit(domain=args.domain, limit=args.limit)
        print(json.dumps(entries, ensure_ascii=False, indent=2))
        return 0
    finally:
        store.close()


def _cmd_rollback(args: argparse.Namespace) -> int:
    store = KnowledgeStore(args.data_dir)
    try:
        res = store.rollback(args.domain, args.to_seq, reason=args.reason)
        print(json.dumps(res, ensure_ascii=False))
        return 0
    finally:
        store.close()


def _cmd_serve(args: argparse.Namespace) -> int:
    store = KnowledgeStore(args.data_dir)
    try:
        if args.transport == "stdio":
            asyncio.run(run_stdio_server(store))
            return 0
        token = _resolve_bearer_token(args.token_file)
        if token is None and not args.allow_unauthenticated:
            raise ValueError(
                "HTTP transport requires KNOWLEDGE_BEARER_TOKEN_FILE / KNOWLEDGE_BEARER_TOKEN "
                "(or --allow-unauthenticated for local testing)"
            )
        app = create_http_app(
            store,
            bearer_token=token,
            stateless=bool(args.stateless),
            json_response=bool(args.json_response),
        )
        uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level)
        return 0
    finally:
        store.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="knowledge-service",
        description="Lightweight multi-domain semantic knowledge graph MCP server.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    default_dir = os.environ.get("KNOWLEDGE_DATA_DIR", DEFAULT_DATA_DIR)

    p_val = sub.add_parser("validate", help="Validate a compiled YAML seed file.")
    p_val.add_argument("file", help="Path to YAML seed file.")
    p_val.set_defaults(func=_cmd_validate)

    p_seed = sub.add_parser("seed", help="Bootstrap-seed a domain from a YAML file.")
    p_seed.add_argument("file", help="Path to YAML seed file.")
    p_seed.add_argument("--data-dir", default=default_dir)
    p_seed.add_argument("--replace", action="store_true", help="Overwrite existing domain.")
    p_seed.add_argument("--reason", default="bootstrap seed")
    p_seed.add_argument("--source-ref", default="")
    p_seed.set_defaults(func=_cmd_seed)

    p_dump = sub.add_parser("dump", help="Dump a domain graph as YAML or JSON.")
    p_dump.add_argument("--data-dir", default=default_dir)
    p_dump.add_argument("--domain", required=True)
    p_dump.add_argument("--format", choices=["yaml", "json"], default="yaml")
    p_dump.set_defaults(func=_cmd_dump)

    p_audit = sub.add_parser("audit", help="Inspect recent mutations.jsonl audit entries.")
    p_audit.add_argument("--data-dir", default=default_dir)
    p_audit.add_argument("--domain", default=None)
    p_audit.add_argument("--limit", type=int, default=20)
    p_audit.set_defaults(func=_cmd_audit)

    p_rb = sub.add_parser("rollback", help="Roll back a domain to before a mutation seq.")
    p_rb.add_argument("--data-dir", default=default_dir)
    p_rb.add_argument("--domain", required=True)
    p_rb.add_argument("--to-seq", type=int, required=True)
    p_rb.add_argument("--reason", default="operator rollback")
    p_rb.set_defaults(func=_cmd_rollback)

    p_srv = sub.add_parser("serve", help="Run the MCP server (http or stdio).")
    p_srv.add_argument("--transport", choices=["http", "stdio"], default="http")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=4185)
    p_srv.add_argument("--data-dir", default=default_dir)
    p_srv.add_argument("--token-file", default=None)
    p_srv.add_argument("--allow-unauthenticated", action="store_true")
    p_srv.add_argument("--stateless", action="store_true")
    p_srv.add_argument("--json-response", action="store_true")
    p_srv.add_argument("--log-level", default="info")
    p_srv.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except GraphValidationError as exc:
        for err in exc.errors:
            print(f"VALIDATION ERROR: {err}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
