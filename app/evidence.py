from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

import httpx

from .config import DATA_DIR
from .db import db

EVIDENCE_DIR = DATA_DIR / "evidence"
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)


def _safe_name(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._\-]+", "_", Path(name).name)[:100] or "evidence.bin"


def evidence_path(case_id: int, filename: str) -> Path:
    cdir = EVIDENCE_DIR / str(case_id)
    cdir.mkdir(parents=True, exist_ok=True)
    return cdir / _safe_name(filename)


def save_evidence(
    case_id: int, entity_id: str, kind: str, filename: str, data: bytes, meta: dict | None = None
) -> dict[str, Any]:
    sha256 = hashlib.sha256(data).hexdigest()
    safe = _safe_name(filename)
    path = evidence_path(case_id, f"{sha256[:8]}_{safe}")
    path.write_bytes(data)
    return db.add_evidence(case_id, entity_id, kind, path.name, sha256, meta=meta)


def verify_evidence(case_id: int, ev_id: int) -> dict[str, Any]:
    ev = db.get_evidence(case_id, ev_id)
    if not ev:
        return {"exists": False, "valid": False, "expected": None, "actual": None}
    path = evidence_path(case_id, ev["filename"])
    if not path.exists():
        return {"exists": False, "valid": False, "expected": ev["sha256"], "actual": None}
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    return {
        "exists": True,
        "valid": actual == ev["sha256"],
        "expected": ev["sha256"],
        "actual": actual,
    }


async def stamp_evidence(case_id: int, ev_id: int) -> dict[str, Any]:
    ev = db.get_evidence(case_id, ev_id)
    if not ev:
        return {"ok": False, "status": "not_found"}
    digest = bytes.fromhex(ev["sha256"])
    path = evidence_path(case_id, ev["filename"])

    async with httpx.AsyncClient(timeout=15.0) as client:
        try:
            r = await client.post(
                "https://a.pool.opentimestamps.org/digest",
                content=digest,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if r.status_code == 200 and r.content:
                ots_path = path.with_suffix(path.suffix + ".ots")
                ots_path.write_bytes(r.content)
                db.update_evidence_ots(case_id, ev_id, "opentimestamps")
                return {"ok": True, "status": "opentimestamps", "ots_file": ots_path.name}
        except Exception:
            pass

        try:
            r = await client.post("https://freetsa.org/tsr", content=digest)
            if r.status_code == 200 and r.content:
                tsr_path = path.with_suffix(path.suffix + ".tsr")
                tsr_path.write_bytes(r.content)
                db.update_evidence_ots(case_id, ev_id, "freetsa")
                return {"ok": True, "status": "freetsa", "ots_file": tsr_path.name}
        except Exception:
            pass

    db.update_evidence_ots(case_id, ev_id, "failed")
    return {"ok": False, "status": "failed"}
