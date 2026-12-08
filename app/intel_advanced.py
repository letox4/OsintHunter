from __future__ import annotations

import csv
import datetime as dt
import difflib
import io
import math
import re
import unicodedata
from collections import defaultdict
from typing import Any

import networkx as nx

from .db import db

# ------------------------------------------------------------------ Matriz ACH (CIA / Heuer)

RATING_WEIGHTS = {
    "++": (2, 0),   # (support, inconsistency)
    "+": (1, 0),
    "0": (0, 0),
    "-": (0, 1),
    "--": (0, 2),
}


def evaluate_ach(data: dict[str, Any]) -> dict[str, Any]:
    hyps = data.get("hypotheses") or []
    evs = data.get("evidences") or []
    ratings = data.get("ratings") or {}

    hyp_scores = []
    for h in hyps:
        hid = h["id"]
        incons = 0.0
        supp = 0.0
        contradictions = 0
        for ev in evs:
            eid = ev["id"]
            cred = float(ev.get("credibility") or 2)
            r = (ratings.get(eid) or {}).get(hid, "0")
            s_val, i_val = RATING_WEIGHTS.get(r, (0, 0))
            supp += s_val * cred
            incons += i_val * cred
            if i_val > 0:
                contradictions += 1
        hyp_scores.append({
            "id": hid,
            "title": h.get("title", hid),
            "inconsistency_score": round(-incons, 2),  # 0 es lo mejor; más negativo = más contradicciones
            "support_score": round(supp, 2),
            "contradictions": contradictions,
        })

    # En ACH (Heuer), gana la hipótesis con MENOS inconsistencias (inconsistency_score más cercano a 0)
    hyp_scores.sort(key=lambda x: (-x["inconsistency_score"], -x["support_score"]))

    # Diagnosticidad por evidencia: cuánto diferencia entre hipótesis
    diag_rows = []
    num_map = {"++": 2, "+": 1, "0": 0, "-": -1, "--": -2}
    for ev in evs:
        eid = ev["id"]
        vals = [num_map.get((ratings.get(eid) or {}).get(h["id"], "0"), 0) for h in hyps]
        if len(vals) >= 2:
            mean = sum(vals) / len(vals)
            spread = math.sqrt(sum((v - mean) ** 2 for v in vals) / len(vals))
        else:
            spread = 0.0
        diag_rows.append({
            "id": eid,
            "text": ev.get("text", ""),
            "credibility": ev.get("credibility", 2),
            "diagnosticity": round(spread, 2),
            "is_diagnostic": spread >= 0.75,
        })
    diag_rows.sort(key=lambda x: -x["diagnosticity"])

    return {
        "ranking": hyp_scores,
        "diagnosticity": diag_rows,
        "leading_hypothesis": hyp_scores[0] if hyp_scores else None,
        "decisive_evidence": [d for d in diag_rows if d["is_diagnostic"]][:5],
    }


def seed_ach_from_case(case_id: int) -> dict[str, Any]:
    g = db.graph(case_id)
    roots = [e["label"] for e in g["entities"] if e.get("root")][:2]
    subj = ", ".join(roots) or "el objetivo"
    hyps = [
        {"id": "H1", "title": f"Las cuentas/indicios corresponden a la misma persona ({subj})"},
        {"id": "H2", "title": "Coincidencia de homónimo o persona distinta"},
        {"id": "H3", "title": "Cuenta suplantada / sockpuppet / datos fabricados"},
    ]
    evs = []
    idx = 1
    for e in g["entities"]:
        if idx > 12:
            break
        at = e.get("attrs") or {}
        if e["type"] == "account" and (at.get("Señales") or at.get("Confianza") is not None):
            sig = "; ".join((at.get("Señales") or [])[:2])
            evs.append({
                "id": f"E{idx}",
                "text": f"{e['label']} (Confianza {at.get('Confianza', '?')}%): {sig or at.get('Verificación', '')}",
                "credibility": 2,
            })
            idx += 1
        elif e["type"] in ("breach", "location", "email", "rut", "organization"):
            evs.append({"id": f"E{idx}", "text": f"[{e['type']}] {e['label']}", "credibility": 2})
            idx += 1
    if not evs:
        evs = [
            {"id": "E1", "text": "Coincidencia de alias o correo entre plataformas", "credibility": 2},
            {"id": "E2", "text": "Foto de perfil o metadatos coincidentes", "credibility": 3},
        ]
    return {"hypotheses": hyps, "evidences": evs, "ratings": {}}


# ------------------------------------------------------------------ FININT / Analizador de Flujos CSV


def _parse_amount(v: str) -> float:
    s = re.sub(r"[^\d.,\-]", "", str(v or "").strip())
    if not s:
        return 0.0
    # Heurística formato latino (1.250.000,50) vs anglosajón (1,250,000.50)
    if "." in s and "," in s:
        if s.rfind(",") > s.rfind("."):
            s = s.replace(".", "").replace(",", ".")
        else:
            s = s.replace(",", "")
    elif "," in s and len(s.split(",")[-1]) <= 2:
        s = s.replace(",", ".")
    elif "." in s and len(s.split(".")[-1]) == 3 and s.count(".") >= 1:
        s = s.replace(".", "")
    else:
        s = s.replace(",", "")
    try:
        return abs(float(s))
    except ValueError:
        return 0.0


def analyze_financial_csv(
    csv_text: str,
    smurf_threshold: float = 10000.0,
    case_id: int | None = None,
    import_to_case: bool = False,
) -> dict[str, Any]:
    sample = csv_text[:4096]
    delim = ";" if sample.count(";") > sample.count(",") else ("\t" if sample.count("\t") > sample.count(",") else ",")
    reader = csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff")), delimiter=delim)
    fields = [f.strip() for f in (reader.fieldnames or []) if f]
    if len(fields) < 2:
        return {"error": "CSV inválido: se necesitan al menos columnas de origen, destino (y monto opcional)."}

    def _pick(cands: tuple[str, ...], fallback_idx: int | None = None) -> str | None:
        low = {f.lower(): f for f in fields}
        for c in cands:
            for k, orig in low.items():
                if c in k:
                    return orig
        if fallback_idx is not None and fallback_idx < len(fields):
            return fields[fallback_idx]
        return None

    col_src = _pick(("origen", "from", "sender", "emisor", "remitente", "pagador", "src", "cuenta_origen"), 0)
    col_dst = _pick(("destino", "to", "receiver", "receptor", "beneficiario", "dst", "cuenta_destino"), 1)
    col_amt = _pick(("monto", "amount", "valor", "importe", "total", "value", "usd", "clp", "duracion"), 2 if len(fields) > 2 else None)
    col_date = _pick(("fecha", "date", "time", "timestamp", "dia"), None)

    G = nx.DiGraph()
    txns: list[dict[str, Any]] = []
    pair_txns: dict[tuple[str, str], list[float]] = defaultdict(list)
    dst_txns: dict[str, list[float]] = defaultdict(list)

    for row in reader:
        if len(txns) >= 5000:
            break
        src = (row.get(col_src) or "").strip() if col_src else ""
        dst = (row.get(col_dst) or "").strip() if col_dst else ""
        if not src or not dst or src == dst:
            continue
        amt = _parse_amount(row.get(col_amt, "1")) if col_amt else 1.0
        if amt <= 0:
            amt = 1.0
        date_v = (row.get(col_date) or "").strip() if col_date else ""
        txns.append({"src": src, "dst": dst, "amount": amt, "date": date_v})
        pair_txns[(src, dst)].append(amt)
        dst_txns[dst].append(amt)

        if G.has_edge(src, dst):
            G[src][dst]["weight"] += amt
            G[src][dst]["count"] += 1
        else:
            G.add_edge(src, dst, weight=amt, count=1)

    if not txns:
        return {"error": "No se encontraron filas válidas de transferencias en el CSV."}

    # 1) Detección de ciclos / triangulaciones (A -> B -> C -> A)
    cycles = []
    try:
        for idx, cyc in enumerate(nx.simple_cycles(G, length_bound=6)):
            if idx >= 25:
                break
            if len(cyc) >= 2:
                edge_vals = [G[cyc[i]][cyc[(i + 1) % len(cyc)]]["weight"] for i in range(len(cyc))]
                cycles.append({
                    "nodes": cyc + [cyc[0]],
                    "length": len(cyc),
                    "min_flow": round(min(edge_vals), 2),
                    "total_flow": round(sum(edge_vals), 2),
                })
    except Exception:
        pass
    cycles.sort(key=lambda x: -x["min_flow"])

    # 2) Detección de fraccionamiento / smurfing
    smurfing = []
    low_band = smurf_threshold * 0.60
    for (s, d), amts in pair_txns.items():
        just_below = [a for a in amts if low_band <= a < smurf_threshold]
        if len(just_below) >= 3:
            smurfing.append({
                "type": "Par origen→destino justo bajo umbral",
                "from": s,
                "to": d,
                "count": len(just_below),
                "total": round(sum(just_below), 2),
                "threshold": smurf_threshold,
            })
    for d, amts in dst_txns.items():
        just_below = [a for a in amts if low_band <= a < smurf_threshold]
        if len(just_below) >= 4 and sum(just_below) > smurf_threshold * 2:
            smurfing.append({
                "type": "Concentración entrante fraccionada",
                "from": f"Múltiples ({len(list(G.predecessors(d)))} emisores)",
                "to": d,
                "count": len(just_below),
                "total": round(sum(just_below), 2),
                "threshold": smurf_threshold,
            })

    # 3) Nodos puente / cuentas "mula" (entrada ≈ salida + alta intermediación)
    btw = nx.betweenness_centrality(G) if G.number_of_nodes() <= 500 else {}
    mules = []
    hubs = []
    for n in G.nodes():
        vol_in = sum(d["weight"] for _, _, d in G.in_edges(n, data=True))
        vol_out = sum(d["weight"] for _, _, d in G.out_edges(n, data=True))
        tot = vol_in + vol_out
        hubs.append({
            "node": n,
            "in_total": round(vol_in, 2),
            "out_total": round(vol_out, 2),
            "in_degree": G.in_degree(n),
            "out_degree": G.out_degree(n),
            "betweenness": round(btw.get(n, 0.0), 3),
        })
        if vol_in > 0 and vol_out > 0:
            ratio = min(vol_in, vol_out) / max(vol_in, vol_out)
            if ratio >= 0.80 and tot >= smurf_threshold * 0.5:
                mules.append({
                    "node": n,
                    "in_total": round(vol_in, 2),
                    "out_total": round(vol_out, 2),
                    "pass_through_pct": round(ratio * 100, 1),
                })

    hubs.sort(key=lambda x: -(x["in_total"] + x["out_total"]))
    mules.sort(key=lambda x: -x["out_total"])

    imported = 0
    if import_to_case and case_id is not None:
        with db.batch():
            for u, v, d in list(G.edges(data=True))[:200]:
                eu, _ = db.upsert_entity(case_id, "organization", u, {"_fuentes": ["FININT CSV"]}, pivot=False)
                ev, _ = db.upsert_entity(case_id, "organization", v, {"_fuentes": ["FININT CSV"]}, pivot=False)
                lbl = f"flujo {round(d['weight'], 2)} ({d['count']}x)"
                db.add_edge(case_id, eu["id"], ev["id"], lbl, "finint")
                imported += 1
        db.touch(case_id)

    return {
        "columns": {"src": col_src, "dst": col_dst, "amount": col_amt, "date": col_date},
        "summary": {
            "transactions": len(txns),
            "nodes": G.number_of_nodes(),
            "edges": G.number_of_edges(),
            "total_volume": round(sum(t["amount"] for t in txns), 2),
            "cycles_found": len(cycles),
            "smurfing_alerts": len(smurfing),
            "mule_candidates": len(mules),
            "imported_edges": imported,
        },
        "cycles": cycles[:15],
        "smurfing": smurfing[:15],
        "mules": mules[:15],
        "top_hubs": hubs[:15],
    }


# ------------------------------------------------------------------ Resolución Difusa (Fuzzy Entity Resolution)

LEGAL_SUFFIX_RE = re.compile(r"\b(spa|ltda|limitada|s\.?a\.?|e\.?i\.?r\.?l\.?|inc|llc|corp|s\.?r\.?l\.?|cia)\b", re.I)


def _norm_fuzzy(s: str) -> str:
    s = unicodedata.normalize("NFD", (s or "").lower())
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Mn")
    s = LEGAL_SUFFIX_RE.sub(" ", s)
    s = re.sub(r"[^a-z0-9\s]", " ", s)
    return " ".join(s.split())


def _phonetic_es(s: str) -> str:
    t = _norm_fuzzy(s).replace(" ", "")
    t = re.sub(r"h", "", t)
    t = t.replace("v", "b").replace("ll", "y").replace("qu", "k").replace("ge", "je").replace("gi", "ji")
    t = re.sub(r"c(?=[ei])", "s", t).replace("z", "s").replace("c", "k")
    t = re.sub(r"(.)\1+", r"\1", t)
    return t


def find_fuzzy_duplicates(case_id: int, threshold: float = 0.78) -> dict[str, Any]:
    g = db.graph(case_id)
    existing_edges = {(e["src"], e["dst"]) for e in g["edges"]} | {(e["dst"], e["src"]) for e in g["edges"]}
    cands = [e for e in g["entities"] if e["type"] in ("person", "organization", "username", "location", "email")]

    prep = []
    for e in cands[:400]:
        val = e["value"].split("@")[0] if e["type"] == "email" else e["value"]
        n = _norm_fuzzy(val)
        if len(n) < 3:
            continue
        prep.append((e, n, set(n.split()), _phonetic_es(val)))

    pairs = []
    for i in range(len(prep)):
        ea, na, ta, pa = prep[i]
        for j in range(i + 1, len(prep)):
            eb, nb, tb, pb = prep[j]
            if (ea["id"], eb["id"]) in existing_edges:
                continue
            # Compatibilidad de tipos
            if ea["type"] != eb["type"] and {ea["type"], eb["type"]} not in ({"person", "username"}, {"username", "email"}):
                continue
            seq_r = difflib.SequenceMatcher(None, na, nb).ratio()
            phon_r = difflib.SequenceMatcher(None, pa, pb).ratio() if pa and pb else 0.0
            tok_r = (len(ta & tb) / max(1, min(len(ta), len(tb)))) if (ta and tb and len(ta & tb) >= 1 and min(len(ta), len(tb)) >= 2) else 0.0
            best = max(seq_r, phon_r * 0.96, tok_r * 0.92)
            if best >= threshold:
                reasons = []
                if pa == pb and na != nb:
                    reasons.append("Fonética española idéntica")
                if seq_r >= threshold:
                    reasons.append(f"Similitud texto {round(seq_r*100)}%")
                if tok_r >= 0.8:
                    reasons.append(f"Palabras compartidas ({', '.join(sorted(ta & tb)[:3])})")
                pairs.append({
                    "a": {"id": ea["id"], "type": ea["type"], "label": ea["label"]},
                    "b": {"id": eb["id"], "type": eb["type"], "label": eb["label"]},
                    "score": round(best * 100, 1),
                    "reasons": reasons or ["Similitud difusa alta"],
                })

    pairs.sort(key=lambda x: -x["score"])
    return {"total": len(pairs), "pairs": pairs[:40]}


# ------------------------------------------------------------------ Co-Presencia (Pattern of Life)

ISO_DATE_RE = re.compile(r"\b(20\d{2}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}))?")


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def analyze_copresence(case_id: int, window_hours: float = 48.0, radius_km: float = 35.0) -> dict[str, Any]:
    g = db.graph(case_id)
    ents = {e["id"]: e for e in g["entities"]}

    # 1) Eventos temporales por entidad
    events: list[tuple[dt.datetime, str, str, str]] = []
    for e in g["entities"]:
        for k, v in (e.get("attrs") or {}).items():
            if k.startswith("_"):
                continue
            for m in ISO_DATE_RE.finditer(str(v)):
                try:
                    dstr = m.group(1) + (" " + m.group(2) if m.group(2) else " 12:00")
                    ts = dt.datetime.strptime(dstr, "%Y-%m-%d %H:%M")
                    events.append((ts, e["id"], e["label"], k))
                except ValueError:
                    pass
    events.sort(key=lambda x: x[0])

    temporal_hits = []
    seen_t = set()
    for i in range(len(events)):
        ti, ei, li, ki = events[i]
        for j in range(i + 1, len(events)):
            tj, ej, lj, kj = events[j]
            diff_h = (tj - ti).total_seconds() / 3600.0
            if diff_h > window_hours:
                break
            if ei == ej:
                continue
            pair_k = tuple(sorted((ei, ej))) + (ti.date().isoformat(),)
            if pair_k in seen_t:
                continue
            seen_t.add(pair_k)
            temporal_hits.append({
                "a": {"id": ei, "label": li, "field": ki, "ts": ti.strftime("%Y-%m-%d %H:%M")},
                "b": {"id": ej, "label": lj, "field": kj, "ts": tj.strftime("%Y-%m-%d %H:%M")},
                "delta_hours": round(diff_h, 1),
            })

    # 2) Co-presencia espacial entre entidades vinculadas a ubicaciones
    ent_locs: dict[str, list[tuple[float, float, str]]] = defaultdict(list)
    for e in g["entities"]:
        at = e.get("attrs") or {}
        if at.get("_lat") is not None and at.get("_lon") is not None:
            ent_locs[e["id"]].append((float(at["_lat"]), float(at["_lon"]), e["label"]))
    for ed in g["edges"]:
        s, d = ents.get(ed["src"]), ents.get(ed["dst"])
        if not s or not d:
            continue
        for x, y in ((s, d), (d, s)):
            yat = y.get("attrs") or {}
            if yat.get("_lat") is not None and yat.get("_lon") is not None and x["type"] != "location":
                ent_locs[x["id"]].append((float(yat["_lat"]), float(yat["_lon"]), y["label"]))

    spatial_hits = []
    loc_ids = [eid for eid in ent_locs if ents.get(eid, {}).get("type") != "location"]
    for i in range(len(loc_ids)):
        for j in range(i + 1, len(loc_ids)):
            ea, eb = ents[loc_ids[i]], ents[loc_ids[j]]
            best_d = 999999.0
            best_pair = None
            for la, loa, na in ent_locs[ea["id"]]:
                for lb, lob, nb in ent_locs[eb["id"]]:
                    dist = _haversine_km(la, loa, lb, lob)
                    if dist < best_d:
                        best_d = dist
                        best_pair = (na, nb)
            if best_d <= radius_km and best_pair:
                spatial_hits.append({
                    "a": {"id": ea["id"], "label": ea["label"], "location": best_pair[0]},
                    "b": {"id": eb["id"], "label": eb["label"], "location": best_pair[1]},
                    "distance_km": round(best_d, 2),
                })

    spatial_hits.sort(key=lambda x: x["distance_km"])
    temporal_hits.sort(key=lambda x: x["delta_hours"])

    return {
        "temporal_events_scanned": len(events),
        "temporal_coincidences": temporal_hits[:30],
        "spatial_coincidences": spatial_hits[:30],
    }
