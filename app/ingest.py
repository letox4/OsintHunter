from __future__ import annotations

import email
import email.policy
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from .db import db
from .exif import analyze_image

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
URL_RE = re.compile(r"https?://[^\s<>\"'\]\)]+")
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
RUT_RE = re.compile(r"\b\d{1,2}\.?\d{3}\.?\d{3}-[\dkK]\b")


def _extract_iocs(case_id: int, src_id: str, text: str) -> dict[str, int]:
    counts = {"email": 0, "url": 0, "ip": 0, "rut": 0}
    for em in sorted(set(EMAIL_RE.findall(text)))[:15]:
        ent, _ = db.upsert_entity(case_id, "email", em, {})
        db.add_edge(case_id, src_id, ent["id"], "menciona", "ingest")
        counts["email"] += 1
    for u in sorted(set(URL_RE.findall(text)))[:15]:
        ent, _ = db.upsert_entity(case_id, "url", u, {"_links": [["Abrir", u]]}, pivot=False)
        db.add_edge(case_id, src_id, ent["id"], "menciona", "ingest")
        counts["url"] += 1
    for ip in sorted(set(IP_RE.findall(text)))[:15]:
        if ip.startswith(("127.", "0.", "10.", "192.168.")):
            continue
        ent, _ = db.upsert_entity(case_id, "ip", ip, {})
        db.add_edge(case_id, src_id, ent["id"], "menciona", "ingest")
        counts["ip"] += 1
    for rut in sorted(set(RUT_RE.findall(text)))[:10]:
        ent, _ = db.upsert_entity(case_id, "rut", rut, {})
        db.add_edge(case_id, src_id, ent["id"], "menciona", "ingest")
        counts["rut"] += 1
    return counts


def parse_email_headers(case_id: int, raw_headers: str, filename: str = "email_headers.eml") -> dict[str, Any]:
    msg = email.message_from_string(raw_headers, policy=email.policy.default)
    subj = str(msg.get("Subject") or filename)
    frm = str(msg.get("From") or "")
    to = str(msg.get("To") or "")
    date = str(msg.get("Date") or "")
    msg_id = str(msg.get("Message-ID") or "")
    x_mailer = str(msg.get("X-Mailer") or msg.get("User-Agent") or "")
    auth = str(msg.get("Authentication-Results") or "")

    doc_ent, _ = db.upsert_entity(
        case_id,
        "document",
        f"EML: {subj[:80]}",
        {
            "From": frm,
            "To": to,
            "Date": date,
            "Message-ID": msg_id,
            "X-Mailer": x_mailer,
            "Authentication-Results": auth,
        },
        pivot=False,
    )

    for em in EMAIL_RE.findall(frm):
        e_ent, _ = db.upsert_entity(case_id, "email", em, {})
        db.add_edge(case_id, doc_ent["id"], e_ent["id"], "remitente", "ingest_eml")
    for em in EMAIL_RE.findall(to):
        e_ent, _ = db.upsert_entity(case_id, "email", em, {})
        db.add_edge(case_id, doc_ent["id"], e_ent["id"], "destinatario", "ingest_eml")

    hops = msg.get_all("Received") or []
    ips_found: list[str] = []
    for hop in hops:
        for ip in IP_RE.findall(str(hop)):
            if not ip.startswith(("127.", "10.", "192.168.")):
                ips_found.append(ip)
                ip_ent, _ = db.upsert_entity(case_id, "ip", ip, {})
                db.add_edge(case_id, doc_ent["id"], ip_ent["id"], "salto Received", "ingest_eml")

    body_text = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try:
                    body_text += part.get_content() + "\n"
                except Exception:
                    pass
    else:
        try:
            body_text = msg.get_content()
        except Exception:
            body_text = ""
    if body_text:
        _extract_iocs(case_id, doc_ent["id"], str(body_text))

    return {"entity_id": doc_ent["id"], "received_ips": sorted(set(ips_found)), "subject": subj}


def _ingest_document(case_id: int, filename: str, data: bytes, ext: str) -> dict[str, Any]:
    text = ""
    meta: dict[str, Any] = {"Archivo": filename}

    if ext == ".pdf":
        try:
            from pypdf import PdfReader
            reader = PdfReader(io.BytesIO(data))
            if reader.metadata:
                for k in ("/Author", "/Creator", "/Producer", "/CreationDate"):
                    if reader.metadata.get(k):
                        meta[k.lstrip("/")] = str(reader.metadata.get(k))
            text = "\n".join((p.extract_text() or "") for p in reader.pages[:25])
        except Exception as exc:
            meta["Error"] = str(exc)
    elif ext == ".docx":
        try:
            import docx  # type: ignore
            d = docx.Document(io.BytesIO(data))
            cp = d.core_properties
            if cp.author:
                meta["Author"] = cp.author
            if cp.created:
                meta["Created"] = str(cp.created)
            text = "\n".join(p.text for p in d.paragraphs)
        except Exception as exc:
            meta["Error"] = str(exc)
    elif ext == ".xlsx":
        try:
            import openpyxl  # type: ignore
            wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
            lines = []
            for ws in wb.worksheets[:5]:
                for row in ws.iter_rows(max_row=200, values_only=True):
                    vals = [str(c) for c in row if c is not None]
                    if vals:
                        lines.append(" ".join(vals))
            text = "\n".join(lines)
        except Exception as exc:
            meta["Error"] = str(exc)
    else:
        text = data.decode("utf-8", "ignore")[:100000]

    doc_ent, _ = db.upsert_entity(case_id, "document", filename, meta, pivot=False)
    iocs = _extract_iocs(case_id, doc_ent["id"], text)
    return {"entity_id": doc_ent["id"], "iocs": iocs}


def _ingest_media(case_id: int, filename: str, data: bytes) -> dict[str, Any]:
    meta: dict[str, Any] = {"Archivo": filename}
    if shutil.which("ffprobe"):
        with tempfile.NamedTemporaryFile(suffix=Path(filename).suffix, delete=False) as tf:
            tf.write(data)
            tmp_path = tf.name
        try:
            out = subprocess.check_output(
                ["ffprobe", "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams", tmp_path],
                timeout=15,
            )
            info = json.loads(out.decode("utf-8", "ignore"))
            tags = (info.get("format") or {}).get("tags") or {}
            for k, v in tags.items():
                meta[str(k)] = str(v)
        except Exception:
            pass
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    ent, _ = db.upsert_entity(case_id, "document", filename, meta, pivot=False)
    return {"entity_id": ent["id"], "meta": meta}


def ingest_file(case_id: int, filename: str, data: bytes) -> dict[str, Any]:
    ext = Path(filename).suffix.lower()
    if ext in (".jpg", ".jpeg", ".png", ".webp", ".gif", ".tiff", ".bmp"):
        from .image_search import save_case_image
        res = save_case_image(case_id, filename, data)
        from .config import settings
        if settings.get("enable_ocr", True):
            from .local_ai import extract_text_ocr
            ocr_txt = extract_text_ocr(data)
            if ocr_txt and isinstance(res, dict) and res.get("entity_id"):
                db.update_attrs(case_id, res["entity_id"], {"Texto OCR": ocr_txt[:2000]})
                _extract_iocs(case_id, res["entity_id"], ocr_txt)
                res["ocr_text"] = ocr_txt
        return {"kind": "image", "result": res}
    if ext == ".eml":
        return {"kind": "eml", "result": parse_email_headers(case_id, data.decode("utf-8", "ignore"), filename)}
    if ext in (".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".txt", ".csv", ".json"):
        return {"kind": "document", "result": _ingest_document(case_id, filename, data, ext)}
    if ext in (".mp4", ".mov", ".mkv", ".webm", ".mp3", ".wav", ".m4a"):
        return {"kind": "media", "result": _ingest_media(case_id, filename, data)}
    if ext == ".zip":
        processed = []
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist()[:25]:
                if info.is_dir() or info.file_size > 10 * 1024 * 1024:
                    continue
                inner_bytes = zf.read(info.filename)
                processed.append({"file": info.filename, "res": ingest_file(case_id, info.filename, inner_bytes)})
        return {"kind": "zip", "files": len(processed), "results": processed}

    ent, _ = db.upsert_entity(case_id, "document", filename, {"Archivo": filename, "Tamaño": len(data)}, pivot=False)
    return {"kind": "raw", "entity_id": ent["id"]}
