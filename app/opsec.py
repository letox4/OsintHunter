from __future__ import annotations

import base64
import json
import os
import re
import time
import zlib
from collections import defaultdict
from typing import Any

from .db import db

# ------------------------------------------------------------------ Redaction / Exportación Anonimizada

REDACT_PREFIX = {
    "person": "SUJETO",
    "email": "EMAIL",
    "phone": "TEL",
    "rut": "RUT",
    "plate": "PATENTE",
    "ip": "IP",
    "username": "ALIAS",
    "crypto": "WALLET",
    "organization": "ORG",
}


def export_redacted_case(case_id: int) -> dict[str, Any]:
    case = db.get_case(case_id)
    if not case:
        raise ValueError("Caso no encontrado")
    g = db.graph(case_id)

    counters: dict[str, int] = defaultdict(int)
    mapping: dict[str, str] = {}

    for e in g["entities"]:
        t = e["type"]
        if t in REDACT_PREFIX:
            val = str(e["value"] or "").strip()
            if val and len(val) >= 3 and val not in mapping:
                counters[t] += 1
                mapping[val] = f"[{REDACT_PREFIX[t]}-{counters[t]}]"
            lbl = str(e.get("label") or "").strip()
            if lbl and len(lbl) >= 3 and lbl not in mapping and t in ("person", "organization"):
                mapping[lbl] = mapping.get(val, f"[{REDACT_PREFIX[t]}-{counters[t]}]")

    # Ordenar por longitud descendente para evitar reemplazos parciales
    ordered_keys = sorted(mapping.keys(), key=len, reverse=True)
    if ordered_keys:
        pattern = re.compile("|".join(re.escape(k) for k in ordered_keys), re.IGNORECASE)
        lower_map = {k.lower(): v for k, v in mapping.items()}

        def _redact_str(s: str) -> str:
            return pattern.sub(lambda m: lower_map.get(m.group(0).lower(), m.group(0)), s)
    else:
        def _redact_str(s: str) -> str:
            return s

    def _redact_obj(obj: Any) -> Any:
        if isinstance(obj, str):
            return _redact_str(obj)
        if isinstance(obj, list):
            return [_redact_obj(x) for x in obj]
        if isinstance(obj, dict):
            return {k: _redact_obj(v) for k, v in obj.items() if k not in ("_avatar", "_local_image")}
        return obj

    redacted_case = {
        "name": _redact_str(case["name"]),
        "notes": _redact_str(case.get("notes") or ""),
        "exported_redacted": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    redacted_entities = []
    for e in g["entities"]:
        redacted_entities.append({
            "id": _redact_str(e["id"]),
            "type": e["type"],
            "value": _redact_str(e["value"]),
            "label": _redact_str(e["label"]),
            "attrs": _redact_obj(e.get("attrs") or {}),
        })
    redacted_edges = [
        {"src": _redact_str(ed["src"]), "dst": _redact_str(ed["dst"]), "label": ed["label"]}
        for ed in g["edges"]
    ]

    md_lines = [
        f"# Informe Anonimizado: {redacted_case['name']}",
        f"_Generado: {redacted_case['exported_redacted']} · {len(mapping)} identificadores redactados_",
        "",
        "## Entidades",
    ]
    for re_ent in redacted_entities:
        md_lines.append(f"- **{re_ent['type']}**: `{re_ent['label']}`")
    if redacted_edges:
        md_lines.append("\n## Relaciones")
        for ed in redacted_edges[:150]:
            md_lines.append(f"- `{ed['src']}` — *{ed['label']}* → `{ed['dst']}`")
    if redacted_case["notes"]:
        md_lines.append("\n## Notas\n" + redacted_case["notes"])

    return {
        "redacted_count": len(mapping),
        "redacted_markdown": "\n".join(md_lines),
        "redacted_json": {"case": redacted_case, "entities": redacted_entities, "edges": redacted_edges},
        "key_map": mapping,
    }


# ------------------------------------------------------------------ Bóveda Cifrada AES-256-GCM (.osintenc)


def _derive_key(password: str, salt: bytes, iterations: int = 310_000) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def encrypt_case_vault(case_id: int, password: str) -> tuple[bytes, str]:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not password or len(password) < 4:
        raise ValueError("La contraseña maestra debe tener al menos 4 caracteres.")
    case = db.get_case(case_id)
    if not case:
        raise ValueError("Caso no encontrado")

    payload = {"exported": time.strftime("%Y-%m-%d %H:%M:%S"), "case": case, **db.graph(case_id)}
    plain = zlib.compress(json.dumps(payload, ensure_ascii=False).encode("utf-8"), level=6)

    salt = os.urandom(16)
    nonce = os.urandom(12)
    iterations = 310_000
    key = _derive_key(password, salt, iterations)
    ct = AESGCM(key).encrypt(nonce, plain, b"OsintHunterVaultV1")

    envelope = {
        "magic": "OHV1",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": iterations,
        "cipher": "AES-256-GCM",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }
    safe_name = "".join(ch if ch.isalnum() else "_" for ch in case["name"])[:40] or "caso"
    return json.dumps(envelope, indent=2).encode("utf-8"), f"osint_{safe_name}.osintenc"


def decrypt_case_vault(raw_bytes: bytes, password: str) -> dict[str, Any]:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        env = json.loads(raw_bytes.decode("utf-8"))
        if env.get("magic") != "OHV1":
            raise ValueError("Formato de bóveda no reconocido")
        salt = base64.b64decode(env["salt"])
        nonce = base64.b64decode(env["nonce"])
        ct = base64.b64decode(env["ciphertext"])
        iterations = int(env.get("iterations", 310_000))
    except Exception as exc:
        raise ValueError(f"Archivo .osintenc corrupto: {exc}") from exc

    key = _derive_key(password, salt, iterations)
    try:
        plain = AESGCM(key).decrypt(nonce, ct, b"OsintHunterVaultV1")
    except Exception as exc:
        raise ValueError("Contraseña incorrecta o archivo manipulado (falló verificación AES-GCM).") from exc

    data = json.loads(zlib.decompress(plain).decode("utf-8"))
    src_case = data["case"]
    case = db.create_case((src_case.get("name") or "Bóveda") + " (descifrado)")
    with db.batch():
        for e in data.get("entities", []):
            db.upsert_entity(case["id"], e["type"], e["value"], e.get("attrs") or {}, root=bool(e.get("root")), pivot=bool(e.get("pivot", True)))
        for ed in data.get("edges", []):
            db.add_edge(case["id"], ed["src"], ed["dst"], ed["label"], ed.get("source", "vault"))
        if src_case.get("notes"):
            db.update_case(case["id"], notes=src_case["notes"])
    return case


# ------------------------------------------------------------------ Motor de Reglas (YARA-like)


def _compile_rule(rule: dict[str, Any]):
    pat = rule["pattern"]
    kind = rule.get("kind", "regex")
    if kind == "keyword":
        return re.compile(re.escape(pat), re.I)
    if kind == "list":
        terms = [t.strip() for t in re.split(r"[\n,;]+", pat) if t.strip()]
        if not terms:
            return None
        return re.compile("|".join(re.escape(t) for t in terms), re.I)
    try:
        return re.compile(pat, re.I)
    except re.error:
        return None


def scan_case_with_rules(case_id: int) -> dict[str, Any]:
    rules = [r for r in db.list_opsec_rules() if r.get("enabled", 1)]
    compiled = [(r, _compile_rule(r)) for r in rules]
    compiled = [(r, rx) for r, rx in compiled if rx is not None]

    case = db.get_case(case_id)
    g = db.graph(case_id)
    hits = []

    if case and case.get("notes"):
        notes = case["notes"]
        for r, rx in compiled:
            m = rx.search(notes)
            if m:
                start = max(0, m.start() - 35)
                end = min(len(notes), m.end() + 45)
                hits.append({
                    "rule_id": r["id"],
                    "rule_name": r["name"],
                    "severity": r["severity"],
                    "where": "Notas del caso",
                    "entity_id": None,
                    "match": m.group(0),
                    "snippet": notes[start:end],
                })

    for e in g["entities"]:
        blob = f"{e['label']} {e['value']} " + json.dumps(e.get("attrs") or {}, ensure_ascii=False)
        for r, rx in compiled:
            m = rx.search(blob)
            if m:
                start = max(0, m.start() - 35)
                end = min(len(blob), m.end() + 45)
                hits.append({
                    "rule_id": r["id"],
                    "rule_name": r["name"],
                    "severity": r["severity"],
                    "where": f"{e['type']}: {e['label']}",
                    "entity_id": e["id"],
                    "match": m.group(0),
                    "snippet": blob[start:end],
                })

    sev_rank = {"alta": 0, "media": 1, "baja": 2}
    hits.sort(key=lambda x: sev_rank.get(x["severity"], 9))
    return {"rules_checked": len(compiled), "total_hits": len(hits), "hits": hits[:120]}
