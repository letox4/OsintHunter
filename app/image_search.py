from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .config import DATA_DIR
from .db import db
from .exif import analyze_image
from .local_ai import compute_photo_hashes

IMAGES_DIR = DATA_DIR / "images"
ALLOWED_IMG_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".tiff", ".bmp"}


def _hamming_hex(a: str, b: str) -> int:
    if not a or not b or len(a) != len(b):
        return 64
    try:
        return bin(int(a, 16) ^ int(b, 16)).count("1")
    except ValueError:
        return 64


def save_case_image(case_id: int, filename: str, data: bytes) -> dict[str, Any]:
    info = analyze_image(data, filename or "imagen")
    sha = info.get("SHA256") or hashlib.sha256(data).hexdigest()
    ext = Path(filename or "img.png").suffix.lower()
    if ext not in ALLOWED_IMG_EXTS:
        ext = ".png"

    cdir = IMAGES_DIR / str(case_id)
    cdir.mkdir(parents=True, exist_ok=True)
    img_path = cdir / f"{sha}{ext}"
    if not img_path.exists():
        img_path.write_bytes(data)

    hashes = compute_photo_hashes(data)
    local_url = f"/api/cases/{case_id}/image-file/{sha}"
    info["_fuentes"] = ["Metadatos EXIF"]
    info["_local_image"] = local_url
    info["_avatar"] = local_url
    if hashes.get("dhash"):
        info["_phash"] = hashes["dhash"]
    if hashes.get("phash"):
        info["_phash_dct"] = hashes["phash"]
    if hashes.get("center_dhash"):
        info["_center_dhash"] = hashes["center_dhash"]

    with db.batch():
        img, _ = db.upsert_entity(case_id, "image", sha, info, root=True)
        h, _ = db.upsert_entity(case_id, "hash", sha, {"_fuentes": ["Metadatos EXIF"]})
        db.add_edge(case_id, img["id"], h["id"], "sha256", "exif")
        if "_lat" in info:
            lat, lon = info["_lat"], info["_lon"]
            loc, _ = db.upsert_entity(
                case_id,
                "location",
                f"{lat}, {lon}",
                {
                    "_lat": lat,
                    "_lon": lon,
                    "Precisión": "GPS de la foto",
                    "_links": [
                        ["Google Maps", f"https://www.google.com/maps?q={lat},{lon}"],
                        ["OpenStreetMap", f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=17/{lat}/{lon}"],
                    ],
                    "_fuentes": ["Metadatos EXIF"],
                },
                pivot=False,
            )
            db.add_edge(case_id, img["id"], loc["id"], "tomada en", "exif")
        for key, rel in (("Autor", "autor"), ("Propietario cámara", "propietario"), ("Autor (Windows)", "autor")):
            if info.get(key) and len(str(info[key])) > 2:
                p, _ = db.upsert_entity(case_id, "person", str(info[key]), {"_fuentes": ["Metadatos EXIF"]}, pivot=False)
                db.add_edge(case_id, img["id"], p["id"], rel, "exif")
    db.touch(case_id)
    return {"entity_id": img["id"], "entity": img, "sha256": sha, "local_url": local_url}


def find_case_image_file(case_id: int, sha256: str) -> Path | None:
    if not re.fullmatch(r"[a-f0-9]{64}", sha256.lower()):
        return None
    cdir = IMAGES_DIR / str(case_id)
    if not cdir.exists():
        return None
    for ext in ALLOWED_IMG_EXTS:
        p = cdir / f"{sha256.lower()}{ext}"
        if p.exists():
            return p
    return None


def search_similar_images_global(data: bytes, max_dist: int = 12, limit: int = 30) -> dict[str, Any]:
    sha = hashlib.sha256(data).hexdigest()
    hashes = compute_photo_hashes(data)
    q_d = hashes.get("dhash") or ""
    q_p = hashes.get("phash") or ""
    q_c = hashes.get("center_dhash") or ""

    matches: list[dict[str, Any]] = []
    with db.lock:
        rows = db.conn.execute(
            "SELECT e.case_id, c.name AS case_name, e.id, e.type, e.value, e.attrs "
            "FROM entities e JOIN cases c ON c.id = e.case_id "
            "WHERE e.type IN ('image', 'account') OR e.attrs LIKE '%_phash%' OR e.attrs LIKE '%SHA256%'"
        ).fetchall()

    for r in rows:
        try:
            attrs = json.loads(r["attrs"] or "{}")
        except ValueError:
            attrs = {}
        best_sim = 0
        match_type = ""

        if r["value"] == sha or attrs.get("SHA256") == sha:
            best_sim = 100
            match_type = "SHA-256 exacto"
        else:
            dists = []
            if q_d and attrs.get("_phash"):
                dists.append((_hamming_hex(q_d, str(attrs["_phash"])), "dHash"))
            if q_p and attrs.get("_phash_dct"):
                dists.append((_hamming_hex(q_p, str(attrs["_phash_dct"])), "pHash"))
            if q_c and attrs.get("_center_dhash"):
                dists.append((_hamming_hex(q_c, str(attrs["_center_dhash"])), "Recorte central"))
            if dists:
                d_min, m_kind = min(dists, key=lambda x: x[0])
                if d_min <= max_dist:
                    best_sim = max(0, round(100 - d_min * 100 / 64))
                    match_type = f"{m_kind} (dist {d_min})"

        if best_sim > 0:
            matches.append(
                {
                    "case_id": r["case_id"],
                    "case_name": r["case_name"],
                    "entity_id": r["id"],
                    "type": r["type"],
                    "value": r["value"],
                    "label": attrs.get("Archivo") or attrs.get("Plataforma") or r["value"],
                    "avatar": attrs.get("_avatar") or attrs.get("_local_image") or "",
                    "similarity": best_sim,
                    "match_type": match_type,
                }
            )

    matches.sort(key=lambda x: -x["similarity"])
    return {"sha256": sha, "hashes": hashes, "matches": matches[:limit]}


def add_reverse_image_hits(case_id: int, entity_id: str, urls: list[str], engine_name: str = "Búsqueda inversa") -> dict[str, Any]:
    created: list[dict[str, Any]] = []
    with db.batch():
        for raw in urls[:50]:
            u = raw.strip()
            if not u or not re.match(r"^https?://", u, re.I):
                continue
            ent, _ = db.upsert_entity(
                case_id,
                "url",
                u,
                {"Origen": engine_name, "_links": [["Abrir", u]], "_fuentes": [engine_name]},
                pivot=True,
            )
            db.add_edge(case_id, entity_id, ent["id"], "búsqueda inversa", "reverse_image")
            created.append(ent)
    db.touch(case_id)
    return {"added": len(created), "entities": created}


def _ensure_standard_image(data: bytes, filename: str) -> tuple[bytes, str, str]:
    """Convierte formatos raros (webp/bmp/tiff) a PNG o mantiene JPG/PNG válidos para máxima compatibilidad."""
    ext = Path(filename or "image.png").suffix.lower()
    if ext in (".jpg", ".jpeg"):
        return data, "image.jpg", "image/jpeg"
    if ext == ".png":
        return data, "image.png", "image/png"
    try:
        import io
        from PIL import Image
        im = Image.open(io.BytesIO(data)).convert("RGB")
        buf = io.BytesIO()
        im.save(buf, format="JPEG", quality=92)
        return buf.getvalue(), "image.jpg", "image/jpeg"
    except Exception:
        return data, "image.png", "image/png"


async def _verify_direct_image_url(client, url: str) -> bool:
    try:
        r = await client.head(url, timeout=6.0)
        ct = (r.headers.get("content-type") or "").lower()
        if r.status_code == 200 and ct.startswith("image/"):
            return True
        r2 = await client.get(url, timeout=6.0, headers={"Range": "bytes=0-1024"})
        ct2 = (r2.headers.get("content-type") or "").lower()
        return r2.status_code in (200, 206) and ct2.startswith("image/")
    except Exception:
        return False


async def _upload_temp_image(data: bytes, filename: str = "image.png") -> str | None:
    import httpx
    img_bytes, fname, mime = _ensure_standard_image(data, filename)
    async with httpx.AsyncClient(timeout=12.0, follow_redirects=True) as client:
        # 1) uguu.se — temporal (expira automáticamente en 3h) y sirve imagen cruda directa (image/*)
        try:
            r = await client.post(
                "https://uguu.se/upload",
                files={"files[]": (fname, img_bytes, mime)},
                headers={"User-Agent": "curl/8.0"},
            )
            if r.status_code == 200:
                j = r.json()
                files = j.get("files") or []
                u = (files[0].get("url") or "").strip() if files else ""
                if u.startswith("https://") and await _verify_direct_image_url(client, u):
                    return u
        except Exception:
            pass
        # 2) Fallback: litterbox.catbox.moe (expira en 1h, imagen directa)
        try:
            r = await client.post(
                "https://litterbox.catbox.moe/resources/internals/api.php",
                data={"reqtype": "fileupload", "time": "1h"},
                files={"fileToUpload": (fname, img_bytes, mime)},
            )
            u = r.text.strip()
            if r.status_code == 200 and u.startswith("https://") and await _verify_direct_image_url(client, u):
                return u
        except Exception:
            pass
    return None


async def _query_iqdb(data: bytes, filename: str) -> list[dict[str, Any]]:
    import httpx
    results: list[dict[str, Any]] = []
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=True) as client:
            r = await client.post("https://iqdb.org/", files={"file": (filename, data)})
            if r.status_code != 200:
                return []
            html = r.text
            for m in re.finditer(r'<td class="image"><a href="(//[^"]+|https?://[^"]+)"[^>]*>.*?(\d+)%\s*similarity', html, re.S | re.I):
                u = m.group(1)
                if u.startswith("//"):
                    u = "https:" + u
                sim = int(m.group(2))
                if sim >= 55:
                    results.append({"engine": "IQDB", "similarity": sim, "url": u, "title": u})
    except Exception:
        pass
    return results[:8]


async def _query_saucenao(temp_url: str) -> list[dict[str, Any]]:
    import httpx
    results: list[dict[str, Any]] = []
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=True) as client:
            r = await client.get("https://saucenao.com/search.php", params={"db": 999, "output_type": 2, "url": temp_url})
            if r.status_code == 200:
                j = r.json()
                for item in (j.get("results") or [])[:8]:
                    hdr = item.get("header") or {}
                    dt = item.get("data") or {}
                    sim = float(hdr.get("similarity") or 0)
                    urls = dt.get("ext_urls") or []
                    if sim >= 50 and urls:
                        results.append({
                            "engine": "SauceNAO",
                            "similarity": round(sim),
                            "url": urls[0],
                            "title": dt.get("title") or dt.get("source") or hdr.get("index_name") or urls[0],
                        })
    except Exception:
        pass
    return results


async def web_reverse_image_search(data: bytes, filename: str = "image.png") -> dict[str, Any]:
    import asyncio
    from urllib.parse import quote

    temp_url = await _upload_temp_image(data, filename)
    tasks = [_query_iqdb(data, filename)]
    if temp_url:
        tasks.append(_query_saucenao(temp_url))
    gathered = await asyncio.gather(*tasks, return_exceptions=True)

    direct_results: list[dict[str, Any]] = []
    for g in gathered:
        if isinstance(g, list):
            direct_results.extend(g)
    direct_results.sort(key=lambda x: -x.get("similarity", 0))

    engine_links: list[dict[str, str]] = []
    if temp_url:
        enc = quote(temp_url, safe="")
        engine_links = [
            {"name": "Google Lens", "url": f"https://lens.google.com/uploadbyurl?url={enc}"},
            {"name": "Yandex Imágenes", "url": f"https://yandex.com/images/search?rpt=imageview&url={enc}"},
            {"name": "Bing Visual Search", "url": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&form=SBIVSP&sbisrc=UrlPaste&q=imgurl:{enc}"},
            {"name": "TinEye", "url": f"https://tineye.com/search?url={enc}"},
            {"name": "SauceNAO", "url": f"https://saucenao.com/search.php?url={enc}"},
            {"name": "IQDB", "url": f"https://iqdb.org/?url={enc}"},
            {"name": "KarmaDecay (Reddit)", "url": f"https://karmadecay.com/search?q={enc}"},
            {"name": "Baidu ShiTu", "url": f"https://graph.baidu.com/details?isfromtusoupc=1&tn=pc&carousel=0&image={enc}"},
        ]
    return {"temp_url": temp_url, "engine_links": engine_links, "direct_results": direct_results}
