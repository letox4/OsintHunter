from __future__ import annotations

import base64
import datetime as dt
import json
import re
import uuid
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

SNOWFLAKE_EPOCHS = [
    ("Discord", 1420070400000, 22),
    ("X / Twitter", 1288834974657, 22),
    ("Mastodon (aprox)", 0, 16),
    ("Instagram (shard)", 1314220021721, 23),
    ("Sonyflake / Otros", 1409529600000, 24),
]


def _fmt_utc(ms: float) -> str | None:
    try:
        # Rango razonable: 2005-01-01 a 2035-01-01
        if not (1104537600000 <= ms <= 2051222400000):
            return None
        d = dt.datetime.fromtimestamp(ms / 1000.0, tz=dt.timezone.utc)
        return d.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"
    except (OSError, OverflowError, ValueError):
        return None


def _decode_jwt(token: str) -> dict[str, Any] | None:
    parts = token.strip().split(".")
    if len(parts) not in (2, 3) or not parts[0].startswith("eyJ"):
        return None
    try:
        def _b64(s: str) -> Any:
            pad = "=" * ((4 - len(s) % 4) % 4)
            return json.loads(base64.urlsafe_b64decode(s + pad).decode("utf-8"))

        hdr = _b64(parts[0])
        pay = _b64(parts[1])
        dates = {}
        for k in ("iat", "exp", "nbf", "auth_time"):
            if isinstance(pay.get(k), (int, float)):
                f = _fmt_utc(float(pay[k]) * 1000.0)
                if f:
                    dates[k] = f
        return {"kind": "JWT (JSON Web Token)", "header": hdr, "payload": pay, "decoded_dates": dates}
    except Exception:
        return None


def _decode_uuid(raw: str) -> dict[str, Any] | None:
    try:
        u = uuid.UUID(raw.strip())
    except ValueError:
        return None
    info: dict[str, Any] = {"kind": f"UUID v{u.version}", "canonical": str(u), "version": u.version}
    if u.version == 1:
        # 100-ns intervals since 1582-10-15
        unix_ms = (u.time - 0x01B21DD213814000) / 10000.0
        ts = _fmt_utc(unix_ms)
        if ts:
            info["timestamp_utc"] = ts
        mac_int = u.node
        mac_hex = ":".join(f"{(mac_int >> (8 * i)) & 0xFF:02x}" for i in reversed(range(6)))
        multicast = bool((mac_int >> 40) & 1)
        info["mac_address"] = mac_hex
        info["mac_note"] = "MAC aleatoria/multicast" if multicast else "Dirección MAC física real del dispositivo que lo generó"
    elif u.version == 7:
        unix_ms = u.int >> 80
        ts = _fmt_utc(float(unix_ms))
        if ts:
            info["timestamp_utc"] = ts
    return info


def _decode_objectid(raw: str) -> dict[str, Any] | None:
    s = raw.strip()
    if not re.fullmatch(r"[0-9a-fA-F]{24}", s):
        return None
    sec = int(s[:8], 16)
    ts = _fmt_utc(sec * 1000.0)
    if not ts:
        return None
    return {
        "kind": "MongoDB ObjectId (12 bytes)",
        "timestamp_utc": ts,
        "machine_process_hex": s[8:18],
        "counter": int(s[18:], 16),
    }


def _decode_ulid(raw: str) -> dict[str, Any] | None:
    s = raw.strip().upper()
    if len(s) != 26 or any(ch not in CROCKFORD for ch in s):
        return None
    ms = 0
    for ch in s[:10]:
        ms = ms * 32 + CROCKFORD.index(ch)
    ts = _fmt_utc(float(ms))
    if not ts:
        return None
    return {"kind": "ULID (Universally Unique Lexicographically Sortable ID)", "timestamp_utc": ts}


def _decode_snowflake_or_epoch(raw: str) -> list[dict[str, Any]]:
    s = raw.strip()
    if not re.fullmatch(r"\d{9,20}", s):
        return []
    val = int(s)
    out = []

    # 1) Posible Unix timestamp directo (s, ms, us, ns)
    if 9 <= len(s) <= 10:
        ts = _fmt_utc(val * 1000.0)
        if ts:
            out.append({"kind": "Unix Timestamp (segundos)", "timestamp_utc": ts})
    elif len(s) == 13:
        ts = _fmt_utc(float(val))
        if ts:
            out.append({"kind": "Unix Timestamp (milisegundos)", "timestamp_utc": ts})
    elif len(s) == 16:
        ts = _fmt_utc(val / 1000.0)
        if ts:
            out.append({"kind": "Unix Timestamp (microsegundos)", "timestamp_utc": ts})

    # 2) Snowflakes de 64 bits (típicamente 17–20 dígitos)
    if val > (1 << 32):
        for platform, epoch_ms, shift in SNOWFLAKE_EPOCHS:
            ms = (val >> shift) + epoch_ms
            ts = _fmt_utc(float(ms))
            if ts:
                worker = (val & 0x3E0000) >> 17 if shift == 22 else None
                seq = val & 0xFFF if shift == 22 else None
                item: dict[str, Any] = {
                    "kind": f"Snowflake ({platform})",
                    "platform": platform,
                    "timestamp_utc": ts,
                }
                if worker is not None:
                    item["worker_id"] = worker
                    item["sequence"] = seq
                out.append(item)
    return out


def decode_forensic_id(raw_input: str) -> dict[str, Any]:
    text = (raw_input or "").strip()
    if not text:
        return {"input": "", "findings": []}

    findings: list[dict[str, Any]] = []
    tokens_to_check = [text]

    # Si es una URL (ej: link a tweet, mensaje de Discord, post de Instagram/Mastodon), extraer segmentos y query params
    if text.startswith(("http://", "https://")):
        p = urlparse(text)
        host = (p.hostname or "").lower()
        segs = [unquote(x) for x in p.path.split("/") if x]
        tokens_to_check.extend(segs)
        for vals in parse_qs(p.query).values():
            tokens_to_check.extend(vals)
        findings.append({"kind": "URL desglosada", "host": host, "segments": segs})

    seen_tokens = set()
    for tok in tokens_to_check:
        tok = tok.strip()
        if not tok or tok in seen_tokens:
            continue
        seen_tokens.add(tok)

        jwt_res = _decode_jwt(tok)
        if jwt_res:
            findings.append({"token": tok[:40] + ("…" if len(tok) > 40 else ""), **jwt_res})
            continue

        uuid_res = _decode_uuid(tok)
        if uuid_res:
            findings.append({"token": tok, **uuid_res})
            continue

        oid_res = _decode_objectid(tok)
        if oid_res:
            findings.append({"token": tok, **oid_res})
            continue

        ulid_res = _decode_ulid(tok)
        if ulid_res:
            findings.append({"token": tok, **ulid_res})
            continue

        for sf in _decode_snowflake_or_epoch(tok):
            # Si viene de URL de discord/twitter, priorizar la plataforma exacta
            if text.startswith("http"):
                low_u = text.lower()
                if ("discord" in low_u and "Discord" not in sf["kind"]) or (
                    ("twitter.com" in low_u or "x.com" in low_u) and "Twitter" not in sf["kind"]
                ):
                    if "Snowflake" in sf["kind"]:
                        continue
            findings.append({"token": tok, **sf})

        # Intento Base64 legible si mide >= 12 chars
        if len(tok) >= 12 and re.fullmatch(r"[A-Za-z0-9+/=\-_]+", tok) and not tok.isdigit():
            try:
                pad = "=" * ((4 - len(tok) % 4) % 4)
                dec = base64.urlsafe_b64decode(tok + pad).decode("utf-8")
                if dec and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in dec):
                    findings.append({"token": tok[:36], "kind": "Base64 / URL-safe Base64", "decoded_text": dec[:500]})
            except Exception:
                pass

    return {"input": text, "count": len(findings), "findings": findings}
