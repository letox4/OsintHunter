from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

from .datasets import query_datasets
from .db import db
from .graph_intel import analyze_graph
from .models import detect_type

TOOLS = [
    {"name": "osint_list_cases", "description": "Lista los casos en OsintHunter", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "osint_create_case", "description": "Crea un nuevo caso", "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}},
    {"name": "osint_scan", "description": "Escanea una entidad en un caso", "inputSchema": {"type": "object", "properties": {"case_id": {"type": "integer"}, "value": {"type": "string"}, "depth": {"type": "integer"}, "preset": {"type": "string"}}, "required": ["case_id", "value"]}},
    {"name": "osint_get_graph", "description": "Obtiene entidades y aristas de un caso", "inputSchema": {"type": "object", "properties": {"case_id": {"type": "integer"}}, "required": ["case_id"]}},
    {"name": "osint_global_search", "description": "Búsqueda global FTS5 entre todos los casos", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "osint_analyze_graph", "description": "Comunidades y centralidad del grafo", "inputSchema": {"type": "object", "properties": {"case_id": {"type": "integer"}}, "required": ["case_id"]}},
    {"name": "osint_query_datasets", "description": "Consulta datasets locales con DuckDB", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
]


async def _call_tool(name: str, args: dict[str, Any]) -> Any:
    if name == "osint_list_cases":
        return db.list_cases()
    if name == "osint_create_case":
        return db.create_case(args["name"])
    if name == "osint_get_graph":
        return db.graph(int(args["case_id"]))
    if name == "osint_global_search":
        return db.global_search(args["query"])
    if name == "osint_analyze_graph":
        return analyze_graph(int(args["case_id"]))
    if name == "osint_query_datasets":
        return query_datasets(args["query"])
    if name == "osint_scan":
        from .engine import Engine

        cid = int(args["case_id"])
        val = str(args["value"])
        ent, _ = db.upsert_entity(cid, detect_type(val), val, {}, root=True)
        eng = Engine()
        await eng.start()
        try:
            job = eng.start_scan(cid, ent["id"], None, int(args.get("depth", 0)), preset=args.get("preset"))
            if job.task:
                await job.task
        finally:
            await eng.stop()
        return {"ok": True, "entity_id": ent["id"]}
    raise ValueError(f"Tool desconocida: {name}")


def handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method")
    rid = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "osinthunter", "version": "2.0.0"},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        tname = params.get("name", "")
        targs = params.get("arguments") or {}
        try:
            res = asyncio.run(_call_tool(tname, targs))
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}]},
            }
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(exc)}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
