from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from .config import DATA_DIR

DATASETS_DIR = DATA_DIR / "datasets"
DATASETS_DIR.mkdir(parents=True, exist_ok=True)
SUPPORTED_EXTS = (".csv", ".parquet", ".json", ".jsonl")


def list_datasets(base_dir: Path | None = None) -> list[dict[str, Any]]:
    d = base_dir or DATASETS_DIR
    d.mkdir(parents=True, exist_ok=True)
    out = []
    for f in sorted(d.iterdir()):
        if f.is_file() and f.suffix.lower() in SUPPORTED_EXTS:
            out.append({"name": f.name, "size": f.stat().st_size, "ext": f.suffix.lower()})
    return out


def query_datasets(
    term: str, filename: str | None = None, limit: int = 50, base_dir: Path | None = None
) -> list[dict[str, Any]]:
    q = (term or "").strip()
    if not q:
        return []
    d = base_dir or DATASETS_DIR
    d.mkdir(parents=True, exist_ok=True)
    files = [d / filename] if filename else [d / item["name"] for item in list_datasets(d)]
    files = [f for f in files if f.exists() and f.is_file()]
    results: list[dict[str, Any]] = []
    pat = f"%{q}%"

    for f in files:
        if len(results) >= limit:
            break
        rem = limit - len(results)
        try:
            import duckdb  # type: ignore

            con = duckdb.connect(database=":memory:")
            ext = f.suffix.lower()
            fpath = str(f).replace("'", "''")
            if ext == ".csv":
                rel = con.sql(f"SELECT * FROM read_csv_auto('{fpath}', all_varchar=true)")
            elif ext == ".parquet":
                rel = con.sql(f"SELECT * FROM read_parquet('{fpath}')")
            else:
                rel = con.sql(f"SELECT * FROM read_json_auto('{fpath}')")

            cols = [c[0] for c in rel.description]
            if not cols:
                con.close()
                continue
            where = " OR ".join(f'CAST("{c}" AS VARCHAR) ILIKE ?' for c in cols)
            params = [pat] * len(cols) + [rem]
            rows = con.execute(f"SELECT * FROM ({rel.sql_query()}) t WHERE {where} LIMIT ?", params).fetchall()
            for r in rows:
                results.append({"file": f.name, "row": {cols[i]: r[i] for i in range(len(cols))}})
            con.close()
        except Exception:
            # Fallback Python para CSV/JSONL
            if f.suffix.lower() == ".csv":
                with f.open("r", encoding="utf-8", errors="ignore") as fh:
                    for row in csv.DictReader(fh):
                        if any(q.lower() in str(v).lower() for v in row.values()):
                            results.append({"file": f.name, "row": row})
                            if len(results) >= limit:
                                break
            elif f.suffix.lower() in (".json", ".jsonl"):
                with f.open("r", encoding="utf-8", errors="ignore") as fh:
                    for line in fh:
                        if q.lower() in line.lower():
                            try:
                                results.append({"file": f.name, "row": json.loads(line)})
                            except Exception:
                                results.append({"file": f.name, "row": {"raw": line.strip()}})
                            if len(results) >= limit:
                                break
    return results[:limit]
