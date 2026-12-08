from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from .config import DATA_DIR
from .modules.username import check_site, load_sites, sweep_targets
from .net import SmartClient

BROKEN_FILE = DATA_DIR / "broken_sites.json"


def load_broken_report() -> dict[str, Any]:
    if not BROKEN_FILE.exists():
        return {"updated_at": None, "broken": [], "checked": 0, "ok": 0}
    try:
        data = json.loads(BROKEN_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
        if isinstance(data, list):
            return {"updated_at": None, "broken": data, "checked": len(data), "ok": 0}
    except Exception:
        pass
    return {"updated_at": None, "broken": [], "checked": 0, "ok": 0}


async def run_canary_checks(limit: int = 30, known_user: str = "torvalds") -> dict[str, Any]:
    """Prueba una muestra de sitios de username_sweep con un usuario conocido vs uno inventado."""
    client = SmartClient()
    broken: list[str] = []
    ok_sites: list[str] = []
    fake_user = "zz_nonexistent_canary_998877"
    try:
        sites = sweep_targets(await load_sites(client))
        sample = list(sites.items())[: max(1, min(limit, 100))]

        async def _probe(name: str, spec: dict) -> tuple[str, bool]:
            try:
                res_known, res_fake = await asyncio.gather(
                    check_site(client, spec, known_user, 8.0),
                    check_site(client, spec, fake_user, 8.0),
                )
                # Si el usuario inventado da "found", el sitio tiene falso positivo
                if res_fake == "found":
                    return name, False
                if res_known == "error" and res_fake == "error":
                    return name, False
                return name, True
            except Exception:
                return name, False

        results = await asyncio.gather(*(_probe(n, s) for n, s in sample))
        for name, is_ok in results:
            if is_ok:
                ok_sites.append(name)
            else:
                broken.append(name)

        report = {
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "checked": len(sample),
            "ok": len(ok_sites),
            "broken_count": len(broken),
            "broken": sorted(set(broken)),
        }
        BROKEN_FILE.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        return report
    finally:
        await client.aclose()
