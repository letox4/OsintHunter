from __future__ import annotations

import difflib
import hashlib
import io
import math
import re
import unicodedata
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

PATH_RE = re.compile(r"(?:[A-Za-z]:\\(?:Users|Documents and Settings)\\[^\x00-\x1f\"<>|\r\n]{2,120}|/Users/[^\x00-\x1f\"<>|\r\n]{2,120}|/home/[^\x00-\x1f\"<>|\r\n]{2,120}|\\\\[A-Za-z0-9._\-]+\\[^\x00-\x1f\"<>|\r\n]{2,100})")
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
NUM_RE = re.compile(r"\b\d{1,3}(?:[.,]\d{3})*(?:[.,]\d+)?\b")

# Palabras función ES + EN para Burrows' Delta
FUNCTION_WORDS = [
    "de", "la", "que", "el", "en", "y", "a", "los", "se", "del", "las", "un", "por", "con", "no",
    "una", "su", "para", "es", "al", "lo", "como", "mas", "pero", "sus", "le", "ya", "o", "este",
    "si", "porque", "esta", "entre", "cuando", "muy", "sin", "sobre", "tambien", "me", "hasta",
    "hay", "donde", "quien", "desde", "todo", "nos", "durante", "todos", "uno", "les", "ni",
    "contra", "otros", "ese", "eso", "ante", "ellos", "esto", "mi", "antes", "yo", "otro", "ella",
    "tanto", "esa", "mucho", "nada", "cual", "poco", "ser", "fue", "son", "tiene", "hacer", "puede",
    "the", "and", "to", "of", "in", "is", "that", "for", "it", "with", "as", "was", "on", "be",
    "this", "are", "not", "but", "from", "have", "by", "or", "at", "they", "you", "we", "an",
]


def _extract_plain_text(filename: str, data: bytes) -> str:
    ext = Path(filename or "").suffix.lower()
    if ext == ".pdf":
        try:
            from pypdf import PdfReader
            reader = PdfReader(io.BytesIO(data))
            return "\n".join((p.extract_text() or "") for p in reader.pages[:80])
        except Exception:
            return ""
    if ext == ".docx":
        try:
            import docx
            d = docx.Document(io.BytesIO(data))
            return "\n".join(p.text for p in d.paragraphs)
        except Exception:
            pass
    if ext == ".xlsx":
        try:
            import openpyxl
            wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
            lines = []
            for ws in wb.worksheets[:10]:
                for row in ws.iter_rows(max_row=500, values_only=True):
                    vals = [str(c) for c in row if c is not None]
                    if vals:
                        lines.append(" | ".join(vals))
            return "\n".join(lines)
        except Exception:
            pass
    return data.decode("utf-8", "ignore")


def _inspect_pdf(data: bytes) -> dict[str, Any]:
    from pypdf import PdfReader

    alerts: list[str] = []
    meta: dict[str, Any] = {}
    xmp: dict[str, Any] = {}

    eof_count = len(re.findall(rb"%%EOF", data))
    prev_count = len(re.findall(rb"/Prev\s+\d+", data))
    revisions = max(eof_count, prev_count + 1)
    if revisions > 1:
        alerts.append(f"PDF con {revisions} revisiones incrementales (fue guardado/editado después de su creación original)")

    # XMP raw metadata
    m_xmp = re.search(rb"<x:xmpmeta.*?</x:xmpmeta>", data, re.S)
    if m_xmp:
        xmp_txt = m_xmp.group(0).decode("utf-8", "ignore")
        for tag in ("CreatorTool", "Producer", "CreateDate", "ModifyDate", "MetadataDate", "creator"):
            m = re.search(rf":{tag}[^>]*>([^<]+)<", xmp_txt)
            if m and m.group(1).strip():
                xmp[tag] = m.group(1).strip()

    reader = PdfReader(io.BytesIO(data))
    info = reader.metadata or {}
    for k in ("/Author", "/Creator", "/Producer", "/Title", "/Subject", "/CreationDate", "/ModDate"):
        if info.get(k):
            meta[k.lstrip("/")] = str(info.get(k))

    # Discrepancias Creator vs Producer o CreateDate vs ModDate
    if meta.get("CreationDate") and meta.get("ModDate") and meta["CreationDate"] != meta["ModDate"]:
        alerts.append(f"Fecha de modificación ({meta['ModDate']}) distinta a la de creación ({meta['CreationDate']})")
    if xmp.get("CreatorTool") and meta.get("Creator") and xmp["CreatorTool"] not in meta["Creator"]:
        alerts.append(f"Discrepancia XMP vs Info: CreatorTool='{xmp['CreatorTool']}' vs Creator='{meta['Creator']}'")

    # Detector de tachados falsos (rectángulos negros sobre texto aún extraíble)
    fake_redactions: list[dict[str, Any]] = []
    dark_rect_re = re.compile(
        rb"(?:(?:0(?:\.0+)?\s+){1,3}(?:g|rg|k|scn|sc)\s+)?(?:-?\d+(?:\.\d+)?\s+){4}re\s+(?:f\*?|B\*?)",
        re.S,
    )
    for idx, page in enumerate(reader.pages[:60], start=1):
        txt = (page.extract_text() or "").strip()
        suspicious_boxes = 0
        # 1) Anotaciones /Square o /Redact
        annots = page.get("/Annots")
        if annots:
            try:
                for a_ref in annots:
                    ao = a_ref.get_object()
                    sub = str(ao.get("/Subtype") or "")
                    if sub in ("/Square", "/Redact", "/Highlight", "/Polygon"):
                        suspicious_boxes += 1
            except Exception:
                pass
        # 2) Rectángulos oscuros dibujados en el content stream
        try:
            content = page.get_contents()
            raw_stream = content.get_data() if content is not None else b""
            if isinstance(raw_stream, list):
                raw_stream = b"".join(x.get_data() for x in raw_stream if hasattr(x, "get_data"))
            # Buscar explícitamente color negro/muy oscuro seguido de rectángulos rellenos
            if re.search(rb"(?:0(?:\.0+)?\s+g|0(?:\.0+)?\s+0(?:\.0+)?\s+0(?:\.0+)?\s+rg)", raw_stream):
                boxes = dark_rect_re.findall(raw_stream)
                if boxes:
                    suspicious_boxes += len(boxes)
        except Exception:
            pass

        if suspicious_boxes > 0 and len(txt) > 10:
            fake_redactions.append({
                "page": idx,
                "dark_boxes_or_annots": suspicious_boxes,
                "extractable_text_sample": txt[:500],
            })

    if fake_redactions:
        alerts.append(f"Posible tachado falso detectado en {len(fake_redactions)} página(s): existen rectángulos/anotaciones sobre texto aún extraíble")

    # Rutas locales y correos filtrados en el binario
    raw_txt = data.decode("latin1", "ignore")
    leaked_paths = sorted(set(PATH_RE.findall(raw_txt)))[:15]
    leaked_emails = sorted(set(EMAIL_RE.findall(raw_txt)))[:15]
    if leaked_paths:
        alerts.append(f"Rutas locales del equipo filtradas en el archivo ({len(leaked_paths)})")

    return {
        "kind": "pdf",
        "pages": len(reader.pages),
        "revisions": revisions,
        "metadata": meta,
        "xmp": xmp,
        "fake_redactions": fake_redactions,
        "leaked_paths": leaked_paths,
        "leaked_emails": leaked_emails,
        "alerts": alerts,
    }


def _inspect_office_zip(data: bytes, ext: str) -> dict[str, Any]:
    alerts: list[str] = []
    meta: dict[str, Any] = {}
    deleted_text: list[str] = []
    inserted_text: list[str] = []
    comments: list[str] = []
    leaked_paths: set[str] = set()
    leaked_emails: set[str] = set()

    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = zf.namelist()
        # docProps/core.xml & app.xml
        for prop_file in ("docProps/core.xml", "docProps/app.xml"):
            if prop_file in names:
                try:
                    root = ET.fromstring(zf.read(prop_file))
                    for elem in root.iter():
                        tag = elem.tag.split("}")[-1]
                        if elem.text and elem.text.strip():
                            meta[tag] = elem.text.strip()
                except Exception:
                    pass

        for n in names:
            if not n.endswith((".xml", ".rels")):
                continue
            try:
                raw = zf.read(n).decode("utf-8", "ignore")
            except Exception:
                continue
            for p in PATH_RE.findall(raw):
                leaked_paths.add(p)
            for em in EMAIL_RE.findall(raw):
                if not em.endswith((".openxmlformats.org", "w3.org", "schemas.microsoft.com")):
                    leaked_emails.add(em)

            # Control de cambios en Word (texto borrado que sigue dentro del archivo)
            if n == "word/document.xml":
                try:
                    root = ET.fromstring(raw.encode("utf-8"))
                    for elem in root.iter():
                        tag = elem.tag.split("}")[-1]
                        if tag == "del":
                            author = next((v for k, v in elem.attrib.items() if k.endswith("author")), "")
                            txt = "".join(t.text or "" for t in elem.iter() if t.tag.split("}")[-1] == "delText")
                            if txt.strip():
                                deleted_text.append(f"[{author or 'autor'}] {txt.strip()[:250]}")
                        elif tag == "ins":
                            author = next((v for k, v in elem.attrib.items() if k.endswith("author")), "")
                            txt = "".join(t.text or "" for t in elem.iter() if t.tag.split("}")[-1] == "t")
                            if txt.strip():
                                inserted_text.append(f"[{author or 'autor'}] {txt.strip()[:250]}")
                except Exception:
                    pass

            if "comments" in n.lower():
                try:
                    root = ET.fromstring(raw.encode("utf-8"))
                    for elem in root.iter():
                        if elem.tag.split("}")[-1] == "comment":
                            author = next((v for k, v in elem.attrib.items() if k.endswith("author")), "")
                            txt = "".join(t.text or "" for t in elem.iter() if t.tag.split("}")[-1] == "t")
                            if txt.strip():
                                comments.append(f"[{author or 'autor'}] {txt.strip()[:250]}")
                except Exception:
                    pass

    if deleted_text:
        alerts.append(f"Se recuperaron {len(deleted_text)} fragmento(s) de texto BORRADO en el historial de cambios (Tracked Changes)")
    if comments:
        alerts.append(f"El documento contiene {len(comments)} comentario(s) interno(s)")
    if leaked_paths:
        alerts.append(f"Rutas locales o de red filtradas en el XML interno ({len(leaked_paths)})")
    if meta.get("creator") and meta.get("lastModifiedBy") and meta["creator"] != meta["lastModifiedBy"]:
        alerts.append(f"Autor original ({meta['creator']}) distinto de quien lo modificó al final ({meta['lastModifiedBy']})")

    return {
        "kind": ext.lstrip("."),
        "metadata": meta,
        "deleted_tracked_text": deleted_text[:25],
        "inserted_tracked_text": inserted_text[:25],
        "comments": comments[:25],
        "leaked_paths": sorted(leaked_paths)[:15],
        "leaked_emails": sorted(leaked_emails)[:15],
        "alerts": alerts,
    }


def inspect_document_forensics(filename: str, data: bytes) -> dict[str, Any]:
    ext = Path(filename or "").suffix.lower()
    base = {"filename": filename, "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}
    if ext == ".pdf" or data.startswith(b"%PDF"):
        return {**base, **_inspect_pdf(data)}
    if ext in (".docx", ".xlsx", ".pptx", ".odt") or data.startswith(b"PK\x03\x04"):
        return {**base, **_inspect_office_zip(data, ext or ".zip")}
    txt = data.decode("utf-8", "ignore")
    return {
        **base,
        "kind": "text",
        "metadata": {"Líneas": len(txt.splitlines()), "Caracteres": len(txt)},
        "leaked_paths": sorted(set(PATH_RE.findall(txt)))[:15],
        "leaked_emails": sorted(set(EMAIL_RE.findall(txt)))[:15],
        "alerts": [],
    }


def diff_documents(name_a: str, data_a: bytes, name_b: str, data_b: bytes) -> dict[str, Any]:
    txt_a = _extract_plain_text(name_a, data_a)
    txt_b = _extract_plain_text(name_b, data_b)
    lines_a = [l.rstrip() for l in txt_a.splitlines()]
    lines_b = [l.rstrip() for l in txt_b.splitlines()]

    diff_lines = list(difflib.unified_diff(lines_a, lines_b, fromfile=name_a, tofile=name_b, lineterm="", n=2))
    added = [l[1:] for l in diff_lines if l.startswith("+") and not l.startswith("+++")]
    removed = [l[1:] for l in diff_lines if l.startswith("-") and not l.startswith("---")]

    nums_a = Counter(NUM_RE.findall(txt_a))
    nums_b = Counter(NUM_RE.findall(txt_b))
    changed_numbers = {
        "only_in_a": sorted(list((nums_a - nums_b).elements()))[:30],
        "only_in_b": sorted(list((nums_b - nums_a).elements()))[:30],
    }
    sim = round(difflib.SequenceMatcher(None, txt_a[:40000], txt_b[:40000]).ratio() * 100, 1)

    return {
        "file_a": name_a,
        "file_b": name_b,
        "similarity_pct": sim,
        "added_lines": len(added),
        "removed_lines": len(removed),
        "changed_numbers": changed_numbers,
        "unified_diff": "\n".join(diff_lines[:400]),
    }


# ------------------------------------------------------------------ Estilometría (Burrows' Delta + N-gramas)


def _strip_accents(s: str) -> str:
    return "".join(ch for ch in unicodedata.normalize("NFD", s) if unicodedata.category(ch) != "Mn")


def _stylo_profile(text: str) -> dict[str, Any]:
    raw = text or ""
    words_raw = re.findall(r"[A-Za-zÁÉÍÓÚáéíóúÑñÜü]+", raw)
    words_norm = [_strip_accents(w.lower()) for w in words_raw]
    n_words = max(1, len(words_norm))
    sents = [s.strip() for s in re.split(r"[.!?\n]+", raw) if len(s.strip()) > 2]

    fw_counts = Counter(w for w in words_norm if w in FUNCTION_WORDS)
    fw_vec = [fw_counts[w] * 1000.0 / n_words for w in FUNCTION_WORDS]

    # N-gramas de caracteres (3-gramas) normalizados
    clean_c = re.sub(r"\s+", " ", raw.lower()).strip()
    ngrams = Counter(clean_c[i : i + 3] for i in range(max(0, len(clean_c) - 2)))

    accents = sum(1 for ch in raw if ch in "áéíóúÁÉÍÓÚñÑüÜ")
    uppers = sum(1 for ch in raw if ch.isupper())
    letters = max(1, sum(1 for ch in raw if ch.isalpha()))
    excl = raw.count("!")
    quest = raw.count("?")
    ellipsis = raw.count("...")
    commas = raw.count(",")
    emojis = re.findall(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]", raw)

    return {
        "word_count": len(words_norm),
        "unique_words": len(set(words_norm)),
        "ttr": round(len(set(words_norm)) / n_words, 3),
        "avg_word_len": round(sum(len(w) for w in words_raw) / n_words, 2),
        "avg_sent_len": round(len(words_norm) / max(1, len(sents)), 1),
        "accent_rate_pct": round(accents * 100.0 / letters, 2),
        "upper_rate_pct": round(uppers * 100.0 / letters, 2),
        "punct_per_100w": {
            "commas": round(commas * 100.0 / n_words, 1),
            "exclamations": round(excl * 100.0 / n_words, 1),
            "questions": round(quest * 100.0 / n_words, 1),
            "ellipsis": round(ellipsis * 100.0 / n_words, 1),
        },
        "emoji_count": len(emojis),
        "top_emojis": [e for e, _ in Counter(emojis).most_common(5)],
        "_fw_vec": fw_vec,
        "_ngrams": ngrams,
    }


def _cosine_counter(a: Counter, b: Counter) -> float:
    if not a or not b:
        return 0.0
    common = set(a) & set(b)
    dot = sum(a[k] * b[k] for k in common)
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    return dot / (na * nb) if na and nb else 0.0


def stylometry_analyze(unknown_text: str, candidates: list[dict[str, str]]) -> dict[str, Any]:
    u_prof = _stylo_profile(unknown_text)
    c_profs = []
    for c in candidates:
        name = (c.get("name") or "Candidato").strip()
        txt = c.get("text") or ""
        if len(txt.strip()) < 15:
            continue
        c_profs.append((name, _stylo_profile(txt)))

    if not c_profs:
        return {"error": "Se necesita al menos un texto candidato con más de 15 caracteres."}

    # Matriz de frecuencias de palabras función para Burrows' Delta
    all_vecs = [u_prof["_fw_vec"]] + [p["_fw_vec"] for _, p in c_profs]
    dim = len(FUNCTION_WORDS)
    means = [sum(v[i] for v in all_vecs) / len(all_vecs) for i in range(dim)]
    stds = []
    for i in range(dim):
        var = sum((v[i] - means[i]) ** 2 for v in all_vecs) / len(all_vecs)
        stds.append(math.sqrt(var) if var > 1e-9 else 1.0)

    def _zvec(v: list[float]) -> list[float]:
        return [(v[i] - means[i]) / stds[i] for i in range(dim)]

    zu = _zvec(u_prof["_fw_vec"])

    ranking = []
    for name, prof in c_profs:
        zc = _zvec(prof["_fw_vec"])
        # Sólo palabras que aparecieron al menos en uno de los textos
        active = [i for i in range(dim) if u_prof["_fw_vec"][i] > 0 or prof["_fw_vec"][i] > 0]
        delta = sum(abs(zu[i] - zc[i]) for i in active) / max(1, len(active))
        ngram_sim = _cosine_counter(u_prof["_ngrams"], prof["_ngrams"])

        # Similitud de hábitos (tildes, puntuación, longitud de palabras/frases)
        habit_diff = (
            abs(u_prof["avg_word_len"] - prof["avg_word_len"]) * 0.12
            + abs(u_prof["accent_rate_pct"] - prof["accent_rate_pct"]) * 0.06
            + abs(u_prof["upper_rate_pct"] - prof["upper_rate_pct"]) * 0.04
            + abs(u_prof["ttr"] - prof["ttr"]) * 0.5
        )
        delta_score = max(0.0, min(100.0, 100.0 * math.exp(-0.55 * delta)))
        habit_score = max(0.0, min(100.0, 100.0 * math.exp(-0.7 * habit_diff)))
        composite = round(0.45 * delta_score + 0.40 * (ngram_sim * 100.0) + 0.15 * habit_score, 1)

        clues = []
        if ngram_sim > 0.72:
            clues.append(f"Alta coincidencia de 3-gramas de caracteres ({round(ngram_sim*100)}%)")
        if delta < 0.9:
            clues.append(f"Burrows' Delta muy bajo ({delta:.2f} — uso muy parecido de palabras función)")
        if abs(u_prof["accent_rate_pct"] - prof["accent_rate_pct"]) < 1.2:
            clues.append(f"Uso similar de tildes ({prof['accent_rate_pct']}% vs {u_prof['accent_rate_pct']}%)")
        shared_emojis = set(u_prof["top_emojis"]) & set(prof["top_emojis"])
        if shared_emojis:
            clues.append(f"Comparte emojis frecuentes: {' '.join(shared_emojis)}")

        ranking.append({
            "name": name,
            "composite_score": composite,
            "burrows_delta": round(delta, 3),
            "ngram_similarity_pct": round(ngram_sim * 100, 1),
            "profile": {k: v for k, v in prof.items() if not k.startswith("_")},
            "clues": clues,
        })

    ranking.sort(key=lambda x: -x["composite_score"])
    return {
        "unknown_profile": {k: v for k, v in u_prof.items() if not k.startswith("_")},
        "ranking": ranking,
        "warning": "La estilometría es más fiable con textos de al menos 150–300 palabras por candidato."
        if u_prof["word_count"] < 120
        else "",
    }
