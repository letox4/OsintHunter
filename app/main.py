import json
import secrets
import time
from contextlib import asynccontextmanager
from urllib.parse import urlparse

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__
from .analysis import score_identities
from .config import WEB_DIR, settings
from .db import db
from .engine import engine
from .exif import analyze_image
from .models import ENTITY_TYPES, detect_type
from .modules import REGISTRY
from .modules.username import PROFILE_URLS as MANUAL_PROFILE_URLS

SESSION_TOKEN = secrets.token_urlsafe(32)
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _validate_ai_base_url(url: str) -> str:
    val = (url or "").strip()
    if not val:
        return ""
    if any(c.isspace() for c in val):
        raise HTTPException(400, "URL base de IA no válida")
    parsed = urlparse(val)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise HTTPException(400, "URL base de IA no válida: solo se permiten esquemas http o https")
    return val


from .watchlist import WatchlistManager

watchlist_mgr = WatchlistManager(engine)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await engine.start()
    watchlist_mgr.start()
    yield
    await watchlist_mgr.stop()
    await engine.stop()


app = FastAPI(title="OsintHunter", version=__version__, lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"], www_redirect=False)


class CaseIn(BaseModel):
    name: str = ""
    notes: str | None = None
    layout: dict | None = None


class EntityIn(BaseModel):
    value: str
    type: str | None = None
    parent: str | None = None
    rel: str | None = None
    attrs: dict | None = None


class EdgeIn(BaseModel):
    src: str
    dst: str
    label: str = "relacionado"


class IdsIn(BaseModel):
    ids: list[str]


class VerdictIn(BaseModel):
    verdict: str | None = None


class ManualCheckIn(BaseModel):
    site: str
    exists: bool


class _Collector:
    """Recoge los eventos de un cálculo síncrono para devolverlos en la respuesta HTTP."""

    def __init__(self, case_id: int):
        self.case_id = case_id
        self.entities: dict[str, dict] = {}

    def emit(self, ev: dict) -> None:
        if ev.get("type") == "entity" and ev.get("entity"):
            self.entities[ev["entity"]["id"]] = ev["entity"]


class ScanIn(BaseModel):
    entity_id: str
    modules: list[str] | None = None
    depth: int = 0
    preset: str | None = None


class DetectIn(BaseModel):
    value: str


class AnalyzeIn(BaseModel):
    ai: bool = False


def _case(case_id: int) -> dict:
    c = db.get_case(case_id)
    if not c:
        raise HTTPException(404, "Caso no encontrado")
    return c


@app.get("/api/meta")
def meta():
    from .engine import PRESETS
    return {
        "entity_types": ENTITY_TYPES,
        "modules": [
            {**m.meta(), "ready": all(settings.key(k) for k in m.keys)}
            for m in REGISTRY.values()
        ] + [
            {"name": "photo_match", "title": "Comparación de fotos de perfil", "description": "", "inputs": [],
             "keys": [], "optional_keys": [], "sources": [], "ready": True},
            {"name": "ai_verify", "title": "Verificación con IA", "description": "", "inputs": [],
             "keys": [], "optional_keys": [], "sources": [], "ready": True},
        ],
        "ai_ready": bool(settings.get("ai_base_url") and settings.get("ai_model")),
        "presets": {k: {"label": v["label"]} for k, v in PRESETS.items()},
    }


@app.post("/api/detect")
def detect(body: DetectIn):
    return {"type": detect_type(body.value)}


@app.get("/api/settings")
def get_settings():
    return settings.public()


@app.put("/api/settings")
def put_settings(body: dict):
    changes = dict(body)
    if "ai_base_url" in changes:
        if not isinstance(changes["ai_base_url"], str):
            raise HTTPException(400, "URL base de IA no válida")
        changes["ai_base_url"] = _validate_ai_base_url(changes["ai_base_url"])
    settings.update(changes)
    return settings.public()


@app.get("/api/cases")
def list_cases():
    return db.list_cases()


@app.post("/api/cases")
def create_case(body: CaseIn):
    return db.create_case(body.name)


@app.get("/api/cases/{case_id}")
def get_case(case_id: int):
    return {"case": _case(case_id), **db.graph(case_id)}


@app.patch("/api/cases/{case_id}")
def update_case(case_id: int, body: CaseIn):
    _case(case_id)
    return db.update_case(case_id, name=body.name or None, notes=body.notes, layout=body.layout)


@app.delete("/api/cases/{case_id}")
def delete_case(case_id: int):
    db.delete_case(case_id)
    return {"ok": True}


@app.post("/api/cases/{case_id}/entities")
def add_entity(case_id: int, body: EntityIn):
    _case(case_id)
    value = body.value.strip()
    if not value:
        raise HTTPException(400, "Valor vacío")
    etype = body.type or detect_type(value)
    if etype not in ENTITY_TYPES:
        raise HTTPException(400, "Tipo desconocido")
    parent = db.get_entity(case_id, body.parent) if body.parent else None
    ent, _ = db.upsert_entity(case_id, etype, value, body.attrs or {}, root=not parent)
    if parent:
        db.add_edge(case_id, parent["id"], ent["id"], body.rel or "relacionado", "manual")
    db.touch(case_id)
    return ent


@app.post("/api/cases/{case_id}/entities/delete")
def delete_entities(case_id: int, body: IdsIn):
    _case(case_id)
    n = db.delete_entities(case_id, body.ids[:20000])
    db.touch(case_id)
    return {"deleted": n}


@app.post("/api/cases/{case_id}/edges")
def add_manual_edge(case_id: int, body: EdgeIn):
    _case(case_id)
    label = " ".join(body.label.split())[:60] or "relacionado"
    if body.src == body.dst or not db.get_entity(case_id, body.src) or not db.get_entity(case_id, body.dst):
        raise HTTPException(400, "Entidades no válidas")
    db.add_edge(case_id, body.src, body.dst, label, "manual")
    db.touch(case_id)
    return {"src": body.src, "dst": body.dst, "label": label, "source": "manual"}


@app.post("/api/cases/{case_id}/edges/delete")
def delete_manual_edge(case_id: int, body: EdgeIn):
    _case(case_id)
    return {"ok": db.delete_edge(case_id, body.src, body.dst, body.label)}


@app.put("/api/cases/{case_id}/verdict/{eid:path}")
def set_verdict(case_id: int, eid: str, body: VerdictIn):
    _case(case_id)
    if body.verdict not in (None, "confirmada", "descartada"):
        raise HTTPException(400, "Veredicto no válido")
    ent = db.update_attrs(case_id, eid, {"_verdict": body.verdict}, replace=True)
    if not ent:
        raise HTTPException(404, "Entidad no encontrada")
    job = _Collector(case_id)
    score_identities(job)
    job.entities.setdefault(ent["id"], db.get_entity(case_id, ent["id"]))
    db.touch(case_id)
    return {"entities": list(job.entities.values())}


@app.post("/api/cases/{case_id}/manual-check/{eid:path}")
def manual_check(case_id: int, eid: str, body: ManualCheckIn):
    """Resultado de un sitio bloqueado que el usuario comprobó en su navegador."""
    _case(case_id)
    ent = db.get_entity(case_id, eid)
    if not ent or ent["type"] != "username":
        raise HTTPException(404, "Entidad no encontrada")
    a = ent["attrs"]
    if body.site == "*":
        out = db.update_attrs(case_id, eid, {"_bloq_sitios": {}, "_bloq_perfiles": []}, replace=True)
        return {"entities": [out], "edge": None}
    sites = dict(a.get("_bloq_sitios") or {})
    url = sites.pop(body.site, None)
    platforms = [p for p in a.get("_bloq_perfiles") or [] if p != body.site]
    if url is None and body.site in (a.get("_bloq_perfiles") or []):
        url = MANUAL_PROFILE_URLS.get(body.site, "").format(ent["value"]) or None
    out = [db.update_attrs(case_id, eid, {"_bloq_sitios": sites, "_bloq_perfiles": platforms}, replace=True)]
    edge = None
    if body.exists and url:
        acc, _ = db.upsert_entity(case_id, "account", url, {
            "Plataforma": body.site, "Usuario": ent["value"], "Verificación": "Comprobado a mano en el navegador",
            "_links": [["Abrir perfil", url]], "_fuentes": ["Comprobación manual"]}, pivot=False)
        db.add_edge(case_id, eid, acc["id"], "cuenta", "manual")
        edge = {"src": eid, "dst": acc["id"], "label": "cuenta", "source": "manual"}
        out.append(acc)
    db.touch(case_id)
    return {"entities": out, "edge": edge}


@app.delete("/api/cases/{case_id}/entities/{eid:path}")
def delete_entity(case_id: int, eid: str):
    db.delete_entity(case_id, eid)
    return {"ok": True}


@app.post("/api/cases/{case_id}/scan")
async def scan(case_id: int, body: ScanIn):
    _case(case_id)
    if not db.get_entity(case_id, body.entity_id):
        raise HTTPException(404, "Entidad no encontrada")
    job = engine.start_scan(case_id, body.entity_id, body.modules, body.depth, preset=body.preset)
    return {"job_id": job.id}


@app.post("/api/cases/{case_id}/read-accounts")
async def read_accounts(case_id: int):
    _case(case_id)
    return {"job_id": engine.start_batch(case_id, "account_page").id}


@app.post("/api/cases/{case_id}/analyze")
async def analyze(case_id: int, body: AnalyzeIn):
    _case(case_id)
    job = engine.start_analysis(case_id, body.ai)
    return {"job_id": job.id}


@app.get("/api/jobs/{job_id}/events")
async def job_events(job_id: str):
    job = engine.jobs.get(job_id)
    if not job:
        raise HTTPException(404, "Trabajo no encontrado")

    async def gen():
        async for ev in job.stream():
            if ev is None:
                yield ": ping\n\n"
            else:
                yield f"data: {json.dumps(ev, ensure_ascii=False, default=str)}\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


@app.post("/api/jobs/{job_id}/cancel")
async def cancel_job(job_id: str):
    job = engine.jobs.get(job_id)
    if not job:
        raise HTTPException(404, "Trabajo no encontrado")
    cancelled = engine.cancel_job(job_id)
    return {"ok": True, "cancelled": cancelled}


@app.post("/api/cases/{case_id}/image")
async def upload_image(case_id: int, file: UploadFile = File(...)):
    _case(case_id)
    data = await file.read()
    if len(data) > 40 * 1024 * 1024:
        raise HTTPException(413, "Imagen demasiado grande (máx. 40 MB)")
    from .ingest import ingest_file
    try:
        res = ingest_file(case_id, file.filename or "imagen.png", data)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"No se pudo leer la imagen: {e}") from e
    inner = res.get("result") or {}
    img = inner.get("entity") or (db.get_entity(case_id, inner["entity_id"]) if inner.get("entity_id") else None)
    return {"entity": img, **res}


@app.get("/api/cases/{case_id}/export")
def export_case(case_id: int):
    case = _case(case_id)
    payload = {"exported": time.strftime("%Y-%m-%d %H:%M:%S"), "case": case, **db.graph(case_id)}
    name = "".join(ch if ch.isalnum() else "_" for ch in case["name"])[:40] or "caso"
    return Response(
        json.dumps(payload, ensure_ascii=False, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="osint_{name}.json"'},
    )


MAX_IMPORT_BYTES = 25 * 1024 * 1024
MAX_IMPORT_ITEMS = 50000


@app.post("/api/import")
async def import_case(file: UploadFile = File(...)):
    raw = await file.read(MAX_IMPORT_BYTES + 1)
    if len(raw) > MAX_IMPORT_BYTES:
        raise HTTPException(413, "Archivo demasiado grande (máx. 25 MB)")
    try:
        data = json.loads(raw)
    except ValueError as e:
        raise HTTPException(400, "JSON no válido") from e
    if not isinstance(data, dict) or not isinstance(data.get("case"), dict):
        raise HTTPException(400, "Archivo de caso no válido")
    src_case = data["case"]
    raw_entities = data.get("entities", [])
    raw_edges = data.get("edges", [])
    if not isinstance(raw_entities, list) or not isinstance(raw_edges, list):
        raise HTTPException(400, "Formato de entidades o aristas no válido")
    if len(raw_entities) > MAX_IMPORT_ITEMS or len(raw_edges) > MAX_IMPORT_ITEMS:
        raise HTTPException(400, f"El archivo supera el máximo de {MAX_IMPORT_ITEMS} elementos")

    validated_entities: list[tuple[str, str, dict, bool, bool, str | None]] = []
    for e in raw_entities:
        if not isinstance(e, dict):
            raise HTTPException(400, "Entidad mal formada en el archivo")
        etype = e.get("type")
        val = e.get("value")
        attrs = e.get("attrs") or {}
        if not isinstance(etype, str) or etype not in ENTITY_TYPES:
            raise HTTPException(400, f"Tipo de entidad no válido: {etype}")
        if not isinstance(val, str) or not val.strip() or len(val) > 4096:
            raise HTTPException(400, "Valor de entidad vacío o demasiado largo")
        if not isinstance(attrs, dict):
            raise HTTPException(400, "Atributos de entidad no válidos")
        orig_id = e.get("id") if isinstance(e.get("id"), str) else None
        validated_entities.append((etype, val, attrs, bool(e.get("root", False)), bool(e.get("pivot", True)), orig_id))

    with db.batch():
        case_name = str(src_case.get("name") or "Importado").strip()[:120] or "Importado"
        case = db.create_case(case_name + " (importado)")
        id_map: dict[str, str] = {}
        valid_ids: set[str] = set()
        for etype, val, attrs, is_root, is_pivot, orig_id in validated_entities:
            ent, _ = db.upsert_entity(case["id"], etype, val, attrs, root=is_root, pivot=is_pivot)
            valid_ids.add(ent["id"])
            id_map[ent["id"]] = ent["id"]
            if orig_id:
                id_map[orig_id] = ent["id"]

        for ed in raw_edges:
            if not isinstance(ed, dict):
                raise HTTPException(400, "Arista mal formada en el archivo")
            raw_src = ed.get("src")
            raw_dst = ed.get("dst")
            if not isinstance(raw_src, str) or not isinstance(raw_dst, str):
                raise HTTPException(400, "Arista con identificadores no válidos")
            src = id_map.get(raw_src)
            dst = id_map.get(raw_dst)
            if not src or not dst or src not in valid_ids or dst not in valid_ids:
                raise HTTPException(400, "Arista apunta a una entidad inexistente en el caso")
            if src == dst:
                continue
            label = " ".join(str(ed.get("label") or "relacionado").split())[:60] or "relacionado"
            source = str(ed.get("source") or "import").strip()[:60] or "import"
            db.add_edge(case["id"], src, dst, label, source)

        if isinstance(src_case.get("notes"), str) and src_case["notes"]:
            db.update_case(case["id"], notes=src_case["notes"][:200000])
        if isinstance(src_case.get("layout"), dict):
            db.update_case(case["id"], layout=src_case["layout"])
    return case


@app.get("/")
def index():
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    for asset in ("app.js", "panels.js", "lab.js", "style.css", "i18n.js", "i18n-en.js"):
        version = int((WEB_DIR / asset).stat().st_mtime)
        html = html.replace(f'"{asset}"', f'"{asset}?v={version}"')
    meta_tag = f'  <meta name="osint-token" content="{SESSION_TOKEN}">\n</head>'
    html = html.replace("</head>", meta_tag, 1)
    resp = Response(html, media_type="text/html", headers={"Cache-Control": "no-cache"})
    resp.set_cookie("osint_token", SESSION_TOKEN, samesite="strict", httponly=False, path="/")
    return resp


@app.middleware("http")
async def revalidate_static(request: Request, call_next):
    if request.url.path.startswith("/api/") and request.method in STATE_CHANGING_METHODS:
        token = request.headers.get("x-osint-token") or ""
        if not token or not secrets.compare_digest(token, SESSION_TOKEN):
            return JSONResponse({"detail": "Token de sesión no válido o ausente"}, status_code=403)
    response = await call_next(request)
    if not request.url.path.startswith(("/api/", "/vendor/")):
        response.headers.setdefault("Cache-Control", "no-cache")
    return response


@app.get("/api/health/canaries")
def get_canaries():
    from .canaries import load_broken_report
    return load_broken_report()


@app.post("/api/health/canaries")
async def run_canaries(limit: int = 30):
    from .canaries import run_canary_checks
    return await run_canary_checks(limit=limit)


# ---------- Ola 2: FTS5, Merge, Historial, Meta, Intel, Ingest, Exports, Datasets, Evidencia ----------

class MergeIn(BaseModel):
    source_case_id: int


class EntityMetaIn(BaseModel):
    notes: str | None = None
    tags: list[str] | None = None
    color: str | None = None


class CompareIn(BaseModel):
    a: str
    b: str


class EmailHeadersIn(BaseModel):
    raw: str


class DatasetQueryIn(BaseModel):
    q: str
    file: str | None = None
    limit: int = 50


@app.get("/api/search/global")
def global_search(q: str = "", limit: int = 100):
    return {"results": db.global_search(q, limit=limit)}


class IgnoreSiteIn(BaseModel):
    site: str


@app.get("/api/sites/ignore")
def list_ignored_sites():
    from .modules.username import _load_ignored_sites
    return {"ignored": sorted(_load_ignored_sites())}


@app.post("/api/sites/ignore")
def post_ignore_site(body: IgnoreSiteIn):
    from .modules.username import ignore_site
    return {"ignored": ignore_site(body.site.strip())}


class ImageHitsIn(BaseModel):
    entity_id: str
    urls: list[str]
    engine: str = "Búsqueda inversa"


@app.get("/api/cases/{case_id}/image-file/{sha256}")
def get_case_image_file(case_id: int, sha256: str):
    from fastapi.responses import FileResponse
    from .image_search import find_case_image_file
    _case(case_id)
    p = find_case_image_file(case_id, sha256)
    if not p:
        raise HTTPException(404, "Imagen no encontrada")
    return FileResponse(p)


@app.post("/api/search/image")
async def search_image_global(file: UploadFile = File(...), max_dist: int = 12):
    from .image_search import search_similar_images_global
    data = await file.read()
    if len(data) > 40 * 1024 * 1024:
        raise HTTPException(413, "Imagen demasiado grande (máx. 40 MB)")
    return search_similar_images_global(data, max_dist=max_dist)


@app.post("/api/search/image/web")
async def search_image_web(file: UploadFile = File(...)):
    from .image_search import web_reverse_image_search
    data = await file.read()
    if len(data) > 20 * 1024 * 1024:
        raise HTTPException(413, "Imagen demasiado grande (máx. 20 MB)")
    return await web_reverse_image_search(data, file.filename or "image.png")


@app.post("/api/cases/{case_id}/image-hits")
def post_image_hits(case_id: int, body: ImageHitsIn):
    from .image_search import add_reverse_image_hits
    _case(case_id)
    if not db.get_entity(case_id, body.entity_id):
        raise HTTPException(404, "Entidad no encontrada")
    return add_reverse_image_hits(case_id, body.entity_id, body.urls, body.engine)


@app.post("/api/cases/{case_id}/merge")
def merge_cases(case_id: int, body: MergeIn):
    _case(case_id)
    _case(body.source_case_id)
    return db.merge_cases(case_id, body.source_case_id)


@app.get("/api/cases/{case_id}/entities/{eid:path}/history")
def entity_history(case_id: int, eid: str):
    _case(case_id)
    return {"history": db.get_entity_history(case_id, eid)}


@app.put("/api/cases/{case_id}/entities/{eid:path}/meta")
def set_entity_meta(case_id: int, eid: str, body: EntityMetaIn):
    _case(case_id)
    return db.set_entity_meta(case_id, eid, notes=body.notes, tags=body.tags, color=body.color)


@app.get("/api/cases/{case_id}/intel/graph")
def intel_graph(case_id: int):
    _case(case_id)
    from .graph_intel import analyze_graph
    return analyze_graph(case_id)


@app.get("/api/cases/{case_id}/intel/path")
def intel_path(case_id: int, src: str, dst: str):
    _case(case_id)
    from .graph_intel import shortest_path
    return shortest_path(case_id, src, dst)


@app.get("/api/cases/{case_id}/intel/heatmap")
def intel_heatmap(case_id: int):
    _case(case_id)
    from .graph_intel import activity_heatmap
    return activity_heatmap(case_id)


@app.post("/api/cases/{case_id}/compare")
def compare_entities_ep(case_id: int, body: CompareIn):
    _case(case_id)
    from .graph_intel import compare_entities
    return compare_entities(case_id, body.a, body.b)


@app.post("/api/cases/{case_id}/upload")
async def universal_upload(case_id: int, file: UploadFile = File(...)):
    _case(case_id)
    data = await file.read()
    if len(data) > 100 * 1024 * 1024:
        raise HTTPException(413, "Archivo demasiado grande (máx 100 MB)")
    from .ingest import ingest_file
    return ingest_file(case_id, file.filename or "upload.bin", data)


@app.post("/api/cases/{case_id}/email-headers")
def email_headers_ep(case_id: int, body: EmailHeadersIn):
    _case(case_id)
    from .ingest import parse_email_headers
    return parse_email_headers(case_id, body.raw)


@app.get("/api/cases/{case_id}/export/{fmt}")
async def export_case_ep(case_id: int, fmt: str):
    c = _case(case_id)
    if fmt.lower() == "pdf":
        from .browser_engine import render_pdf
        g = db.graph(case_id)
        rows = "".join(f"<tr><td>{e['type']}</td><td>{e['label']}</td></tr>" for e in g["entities"][:200])
        html = f"<html><body><h1>{c['name']}</h1><table border='1'>{rows}</table></body></html>"
        pdf_bytes = await render_pdf(html)
        if pdf_bytes:
            return Response(content=pdf_bytes, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="case_{case_id}.pdf"'})
        return Response(content=html.encode("utf-8"), media_type="text/html", headers={"Content-Disposition": f'attachment; filename="case_{case_id}.html"'})
    from .exports import export_case_format
    try:
        payload, media_type, fname = export_case_format(case_id, fmt)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return Response(
        content=payload,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.get("/api/datasets")
def list_datasets_ep():
    from .datasets import list_datasets
    return {"datasets": list_datasets()}


@app.post("/api/datasets/query")
def query_datasets_ep(body: DatasetQueryIn):
    from .datasets import query_datasets
    return {"results": query_datasets(body.q, filename=body.file, limit=body.limit)}


@app.get("/api/cases/{case_id}/evidence")
def list_evidence_ep(case_id: int):
    _case(case_id)
    return {"evidence": db.list_evidence(case_id)}


@app.post("/api/cases/{case_id}/evidence/stamp/{ev_id}")
async def stamp_evidence_ep(case_id: int, ev_id: int):
    _case(case_id)
    from .evidence import stamp_evidence
    return await stamp_evidence(case_id, ev_id)


@app.get("/api/cases/{case_id}/evidence/verify/{ev_id}")
def verify_evidence_ep(case_id: int, ev_id: int):
    _case(case_id)
    from .evidence import verify_evidence
    return verify_evidence(case_id, ev_id)


@app.get("/api/cases/{case_id}/evidence/file/{ev_id}")
def download_evidence_ep(case_id: int, ev_id: int):
    _case(case_id)
    ev = db.get_evidence(case_id, ev_id)
    if not ev:
        raise HTTPException(404, "Evidencia no encontrada")
    from .evidence import evidence_path
    p = evidence_path(case_id, ev["filename"])
    if not p.exists():
        raise HTTPException(404, "Archivo no encontrado en disco")
    return Response(
        content=p.read_bytes(),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{ev["filename"]}"'},
    )


# ---------- Ola 3: IA Local, Visión, Playwright, Watchlists ----------

class AiChatIn(BaseModel):
    message: str
    history: list[dict] = []


class AiNerIn(BaseModel):
    apply: bool = False


class CaptureIn(BaseModel):
    entity_id: str = ""
    url: str


class WatchlistIn(BaseModel):
    enabled: bool = True
    interval_hours: float = 24.0


@app.get("/api/system/status")
def system_status_ep():
    from .local_ai import local_ai_status
    return local_ai_status()


@app.post("/api/cases/{case_id}/ai/chat")
async def ai_chat_ep(case_id: int, body: AiChatIn):
    _case(case_id)
    from .local_ai import ai_chat
    return await ai_chat(case_id, body.message, body.history)


@app.post("/api/cases/{case_id}/ai/suggest")
async def ai_suggest_ep(case_id: int):
    _case(case_id)
    from .local_ai import ai_suggest
    return await ai_suggest(case_id)


@app.post("/api/cases/{case_id}/ai/ner")
async def ai_ner_ep(case_id: int, body: AiNerIn):
    _case(case_id)
    from .local_ai import ai_ner
    return await ai_ner(case_id, apply=body.apply)


@app.post("/api/cases/{case_id}/transcribe")
async def transcribe_ep(case_id: int, file: UploadFile = File(...)):
    _case(case_id)
    import os, tempfile
    from pathlib import Path
    from .local_ai import transcribe_media
    from .ingest import _extract_iocs

    data = await file.read()
    with tempfile.NamedTemporaryFile(suffix=Path(file.filename or "audio.mp3").suffix, delete=False) as tf:
        tf.write(data)
        tmp_path = tf.name
    try:
        res = transcribe_media(tmp_path)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    if res.get("ok") and res.get("text"):
        ent, _ = db.upsert_entity(case_id, "document", f"Transcripción: {file.filename}", {"Texto": res["text"][:4000]}, pivot=False)
        _extract_iocs(case_id, ent["id"], res["text"])
        res["entity_id"] = ent["id"]
    return res


@app.post("/api/cases/{case_id}/capture")
async def capture_ep(case_id: int, body: CaptureIn):
    _case(case_id)
    from .browser_engine import capture_url
    return await capture_url(case_id, body.entity_id, body.url)


@app.get("/api/watchlists")
def list_watchlists_ep():
    return {"watchlists": db.list_watchlists()}


@app.put("/api/cases/{case_id}/watchlist")
def upsert_watchlist_ep(case_id: int, body: WatchlistIn):
    _case(case_id)
    return db.upsert_watchlist(case_id, interval_hours=body.interval_hours, enabled=body.enabled)


@app.post("/api/cases/{case_id}/watchlist/run")
async def run_watchlist_ep(case_id: int):
    _case(case_id)
    return await watchlist_mgr.run_now(case_id)


# ==================== LABORATORIO FORENSE, GEOINT, ACH, FININT & OPSEC ====================


class StylometryIn(BaseModel):
    unknown_text: str
    candidates: list[dict]


class SolarIn(BaseModel):
    lat: float
    lon: float
    date: str
    tz_offset: float = -3.0
    shadow_azimuth: float | None = None
    shadow_ratio: float | None = None
    year_scan_time: str | None = None


class WeatherIn(BaseModel):
    lat: float
    lon: float
    date: str


class OsmCluesIn(BaseModel):
    clues: list[str]
    place: str = ""
    lat: float | None = None
    lon: float | None = None
    search_radius_km: float = 8.0
    max_dist_m: int = 200


class PlotGeoIn(BaseModel):
    name: str
    lat: float
    lon: float
    note: str = ""


class AchIn(BaseModel):
    hypotheses: list[dict]
    evidences: list[dict]
    ratings: dict = {}


class VaultPassIn(BaseModel):
    password: str


class OpsecRuleIn(BaseModel):
    name: str
    pattern: str
    kind: str = "regex"
    severity: str = "media"


@app.post("/api/lab/image-forensics")
async def lab_image_forensics(file: UploadFile = File(...), ela_quality: int = 90):
    from .forensics_img import analyze_image_forensics
    data = await file.read()
    if len(data) > 40 * 1024 * 1024:
        raise HTTPException(413, "Imagen demasiado grande (máx. 40 MB)")
    try:
        return analyze_image_forensics(data, file.filename or "imagen", ela_quality=ela_quality)
    except Exception as exc:
        raise HTTPException(400, f"No se pudo analizar la imagen: {exc}") from exc


@app.post("/api/lab/doc-forensics")
async def lab_doc_forensics(file: UploadFile = File(...)):
    from .forensics_doc import inspect_document_forensics
    data = await file.read()
    if len(data) > 50 * 1024 * 1024:
        raise HTTPException(413, "Archivo demasiado grande (máx. 50 MB)")
    return inspect_document_forensics(file.filename or "documento", data)


@app.post("/api/lab/doc-diff")
async def lab_doc_diff(file_a: UploadFile = File(...), file_b: UploadFile = File(...)):
    from .forensics_doc import diff_documents
    da, db_bytes = await file_a.read(), await file_b.read()
    return diff_documents(file_a.filename or "A", da, file_b.filename or "B", db_bytes)


@app.post("/api/lab/stylometry")
def lab_stylometry(body: StylometryIn):
    from .forensics_doc import stylometry_analyze
    return stylometry_analyze(body.unknown_text, body.candidates)


@app.post("/api/lab/geoint/solar")
def lab_geoint_solar(body: SolarIn):
    from .geoint import chronolocate_solar, chronolocate_year_dates
    res = chronolocate_solar(body.lat, body.lon, body.date, body.tz_offset, body.shadow_azimuth, body.shadow_ratio)
    if body.year_scan_time and (body.shadow_azimuth is not None or body.shadow_ratio is not None):
        res["year_matches"] = chronolocate_year_dates(
            body.lat, body.lon, body.year_scan_time, body.tz_offset, body.shadow_azimuth, body.shadow_ratio
        ).get("best_dates", [])
    return res


@app.post("/api/lab/geoint/weather")
async def lab_geoint_weather(body: WeatherIn):
    from .geoint import historical_weather
    return await historical_weather(body.lat, body.lon, body.date)


@app.post("/api/lab/geoint/osm")
async def lab_geoint_osm(body: OsmCluesIn):
    from .geoint import osm_visual_triangulate
    return await osm_visual_triangulate(
        body.clues, body.place, body.lat, body.lon, body.search_radius_km, body.max_dist_m
    )


@app.post("/api/cases/{case_id}/geoint/plot")
def plot_geoint_location(case_id: int, body: PlotGeoIn):
    _case(case_id)
    ent, _ = db.upsert_entity(
        case_id,
        "location",
        body.name or f"{body.lat}, {body.lon}",
        {
            "_lat": body.lat,
            "_lon": body.lon,
            "Nota GEOINT": body.note or "Triangulación GEOINT",
            "_links": [
                ["Google Maps", f"https://www.google.com/maps?q={body.lat},{body.lon}"],
                ["Street View", f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={body.lat},{body.lon}"],
            ],
            "_fuentes": ["GEOINT Lab"],
        },
        pivot=False,
    )
    db.touch(case_id)
    return {"entity": ent}


@app.get("/api/cases/{case_id}/ach")
def get_ach_ep(case_id: int):
    from .intel_advanced import evaluate_ach, seed_ach_from_case
    _case(case_id)
    saved = db.get_ach(case_id)
    if not saved:
        saved = db.save_ach(case_id, seed_ach_from_case(case_id))
    return {"matrix": saved, "eval": evaluate_ach(saved)}


@app.put("/api/cases/{case_id}/ach")
def save_ach_ep(case_id: int, body: AchIn):
    from .intel_advanced import evaluate_ach
    _case(case_id)
    saved = db.save_ach(case_id, body.model_dump())
    return {"matrix": saved, "eval": evaluate_ach(saved)}


@app.post("/api/cases/{case_id}/ach/seed")
def seed_ach_ep(case_id: int):
    from .intel_advanced import evaluate_ach, seed_ach_from_case
    _case(case_id)
    saved = db.save_ach(case_id, seed_ach_from_case(case_id))
    return {"matrix": saved, "eval": evaluate_ach(saved)}


@app.post("/api/lab/finint")
async def lab_finint(
    file: UploadFile = File(...),
    smurf_threshold: float = 10000.0,
    case_id: int | None = None,
    import_to_case: bool = False,
):
    from .intel_advanced import analyze_financial_csv
    raw = (await file.read()).decode("utf-8", "ignore")
    if import_to_case and case_id is not None:
        _case(case_id)
    return analyze_financial_csv(raw, smurf_threshold=smurf_threshold, case_id=case_id, import_to_case=import_to_case)


@app.get("/api/cases/{case_id}/intel/fuzzy")
def intel_fuzzy_ep(case_id: int, threshold: float = 0.78):
    from .intel_advanced import find_fuzzy_duplicates
    _case(case_id)
    return find_fuzzy_duplicates(case_id, threshold=max(0.5, min(0.99, threshold)))


@app.get("/api/cases/{case_id}/intel/copresence")
def intel_copresence_ep(case_id: int, window_hours: float = 48.0, radius_km: float = 35.0):
    from .intel_advanced import analyze_copresence
    _case(case_id)
    return analyze_copresence(case_id, window_hours=window_hours, radius_km=radius_km)


@app.get("/api/cases/{case_id}/opsec/redact")
def opsec_redact_ep(case_id: int):
    from .opsec import export_redacted_case
    _case(case_id)
    return export_redacted_case(case_id)


@app.post("/api/cases/{case_id}/opsec/vault-encrypt")
def opsec_vault_encrypt(case_id: int, body: VaultPassIn):
    from .opsec import encrypt_case_vault
    _case(case_id)
    try:
        blob, fname = encrypt_case_vault(case_id, body.password)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return Response(
        blob,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.post("/api/opsec/vault-decrypt")
async def opsec_vault_decrypt(file: UploadFile = File(...), password: str = Form("")):
    from .opsec import decrypt_case_vault
    data = await file.read()
    try:
        case = decrypt_case_vault(data, password)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return case


@app.get("/api/opsec/rules")
def list_opsec_rules_ep():
    return {"rules": db.list_opsec_rules()}


@app.post("/api/opsec/rules")
def add_opsec_rule_ep(body: OpsecRuleIn):
    if not body.name.strip() or not body.pattern.strip():
        raise HTTPException(400, "Nombre y patrón son obligatorios")
    return db.add_opsec_rule(body.name, body.pattern, body.kind, body.severity)


@app.delete("/api/opsec/rules/{rule_id}")
def delete_opsec_rule_ep(rule_id: int):
    return {"ok": db.delete_opsec_rule(rule_id)}


@app.post("/api/cases/{case_id}/opsec/scan-rules")
def scan_opsec_rules_ep(case_id: int):
    from .opsec import scan_case_with_rules
    _case(case_id)
    return scan_case_with_rules(case_id)


class DecodeIdIn(BaseModel):
    value: str


@app.post("/api/lab/decode-id")
def lab_decode_id_ep(body: DecodeIdIn):
    from .forensics_ids import decode_forensic_id
    return decode_forensic_id(body.value)


@app.get("/api/cases/{case_id}/dossier")
def get_case_dossier_ep(case_id: int):
    from .dossier import build_case_dossier
    _case(case_id)
    return build_case_dossier(case_id)


app.mount("/", StaticFiles(directory=WEB_DIR), name="web")
