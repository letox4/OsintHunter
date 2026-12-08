from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from .db import db
from .datasets import query_datasets
from .exports import export_case_format
from .models import detect_type


async def _run_scan(args: argparse.Namespace) -> int:
    from .engine import Engine

    case_name = args.case or f"CLI: {args.value}"
    case = db.create_case(case_name)
    etype = detect_type(args.value)
    ent, _ = db.upsert_entity(case["id"], etype, args.value, {}, root=True)

    eng = Engine()
    await eng.start()
    try:
        job = eng.start_scan(case["id"], ent["id"], None, args.depth, preset=args.preset)
        if job.task:
            await job.task
    finally:
        await eng.stop()

    g = db.graph(case["id"])
    print(json.dumps({"case_id": case["id"], "entities": len(g["entities"]), "edges": len(g["edges"])}, indent=2))

    if args.export:
        payload, _, fname = export_case_format(case["id"], args.export)
        out = Path(args.out or fname)
        out.write_bytes(payload)
        print(f"Exportado a {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="osinthunter", description="OsintHunter v2.0 CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Escanea un objetivo")
    p_scan.add_argument("value")
    p_scan.add_argument("--case", default=None)
    p_scan.add_argument("--depth", type=int, default=0)
    p_scan.add_argument("--preset", default="standard")
    p_scan.add_argument("--export", default=None)
    p_scan.add_argument("--out", default=None)

    p_search = sub.add_parser("search", help="Búsqueda global FTS5")
    p_search.add_argument("query")

    p_exp = sub.add_parser("export", help="Exporta un caso")
    p_exp.add_argument("case_id", type=int)
    p_exp.add_argument("fmt")
    p_exp.add_argument("--out", default=None)

    p_ds = sub.add_parser("datasets", help="Busca en datasets locales")
    p_ds.add_argument("query")

    args = parser.parse_args(argv)
    if args.cmd == "scan":
        return asyncio.run(_run_scan(args))
    if args.cmd == "search":
        print(json.dumps(db.global_search(args.query), indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "export":
        payload, _, fname = export_case_format(args.case_id, args.fmt)
        out = Path(args.out or fname)
        out.write_bytes(payload)
        print(str(out))
        return 0
    if args.cmd == "datasets":
        print(json.dumps(query_datasets(args.query), indent=2, ensure_ascii=False))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
