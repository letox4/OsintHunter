from __future__ import annotations

import math
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from .db import db


def _build_nx(case_id: int):
    import networkx as nx  # type: ignore

    g_data = db.graph(case_id)
    G = nx.Graph()
    ents = {e["id"]: e for e in g_data["entities"]}
    for eid, e in ents.items():
        G.add_node(eid, label=e["label"], type=e["type"])
    for ed in g_data["edges"]:
        if ed["src"] in ents and ed["dst"] in ents:
            G.add_edge(ed["src"], ed["dst"], label=ed["label"], source=ed["source"])
    return G, ents, g_data["edges"]


def analyze_graph(case_id: int) -> dict[str, Any]:
    try:
        import networkx as nx  # type: ignore
        from networkx.algorithms.community import greedy_modularity_communities  # type: ignore
    except ImportError:
        return {"error": "networkx no instalado", "communities": [], "bridges": []}

    G, ents, _ = _build_nx(case_id)
    if G.number_of_nodes() == 0:
        return {"nodes": 0, "edges": 0, "communities": [], "bridges": []}

    communities = []
    if G.number_of_edges() > 0:
        for idx, comm in enumerate(greedy_modularity_communities(G)):
            members = sorted(comm)
            communities.append({
                "id": idx,
                "size": len(members),
                "members": [{"id": m, "label": ents[m]["label"], "type": ents[m]["type"]} for m in members[:30]],
            })
    else:
        communities = [{"id": i, "size": 1, "members": [{"id": m, "label": ents[m]["label"], "type": ents[m]["type"]}]} for i, m in enumerate(G.nodes())]

    deg = nx.degree_centrality(G)
    bet = nx.betweenness_centrality(G) if G.number_of_nodes() > 2 else {n: 0.0 for n in G.nodes()}
    bridges = sorted(
        [
            {
                "id": n,
                "label": ents[n]["label"],
                "type": ents[n]["type"],
                "degree": round(deg.get(n, 0.0), 4),
                "betweenness": round(bet.get(n, 0.0), 4),
            }
            for n in G.nodes()
        ],
        key=lambda x: (x["betweenness"], x["degree"]),
        reverse=True,
    )[:15]

    return {
        "nodes": G.number_of_nodes(),
        "edges": G.number_of_edges(),
        "communities": communities,
        "bridges": bridges,
    }


def shortest_path(case_id: int, src: str, dst: str) -> dict[str, Any]:
    try:
        import networkx as nx  # type: ignore
    except ImportError:
        return {"found": False, "path": [], "edges": []}

    G, ents, raw_edges = _build_nx(case_id)
    if src not in G or dst not in G:
        return {"found": False, "path": [], "edges": []}
    try:
        path = nx.shortest_path(G, source=src, target=dst)
    except nx.NetworkXNoPath:
        return {"found": False, "path": [], "edges": []}

    edge_map = {}
    for ed in raw_edges:
        edge_map[(ed["src"], ed["dst"])] = ed["label"]
        edge_map[(ed["dst"], ed["src"])] = ed["label"]

    path_edges = [
        {"src": path[i], "dst": path[i + 1], "label": edge_map.get((path[i], path[i + 1]), "relacionado")}
        for i in range(len(path) - 1)
    ]
    return {
        "found": True,
        "path": [{"id": n, "label": ents[n]["label"], "type": ents[n]["type"]} for n in path],
        "edges": path_edges,
    }


def activity_heatmap(case_id: int) -> dict[str, Any]:
    g_data = db.graph(case_id)
    matrix = [[0 for _ in range(24)] for _ in range(7)]
    hours_24 = [0 for _ in range(24)]
    total = 0

    iso_re = re.compile(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}):(\d{2})")
    for e in g_data["entities"]:
        txt = str(e.get("attrs") or "")
        for m in iso_re.finditer(txt):
            try:
                dt = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}:{m.group(3)}:00+00:00")
                wd = dt.weekday()
                hr = dt.hour
                matrix[wd][hr] += 1
                hours_24[hr] += 1
                total += 1
            except Exception:
                pass

    # Ventana de sueño estimada (6 horas consecutivas con menor actividad)
    sleep_start = 0
    if total > 0:
        min_sum = float("inf")
        for h in range(24):
            s = sum(hours_24[(h + k) % 24] for k in range(6))
            if s < min_sum:
                min_sum = s
                sleep_start = h
    sleep_end = (sleep_start + 6) % 24
    # Estimación gruesa de offset UTC asumiendo sueño centrado en ~03:00 local
    sleep_mid = (sleep_start + 3) % 24
    utc_offset = (3 - sleep_mid)
    if utc_offset > 12:
        utc_offset -= 24
    elif utc_offset < -12:
        utc_offset += 24

    return {
        "total_events": total,
        "matrix": matrix,
        "hours": hours_24,
        "sleep_window_utc": f"{sleep_start:02d}:00 - {sleep_end:02d}:00",
        "estimated_utc_offset": utc_offset if total > 0 else None,
    }


def _cosine_text(a: str, b: str) -> float:
    toks_a = re.findall(r"\w{2,}", (a or "").lower())
    toks_b = re.findall(r"\w{2,}", (b or "").lower())
    if not toks_a or not toks_b:
        return 0.0
    ca, cb = Counter(toks_a), Counter(toks_b)
    common = set(ca) & set(cb)
    dot = sum(ca[w] * cb[w] for w in common)
    na = math.sqrt(sum(v * v for v in ca.values()))
    nb = math.sqrt(sum(v * v for v in cb.values()))
    return round((dot / (na * nb)) * 100.0, 1) if na and nb else 0.0


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return round(2 * r * math.asin(math.sqrt(a)), 2)


def compare_entities(case_id: int, eid_a: str, eid_b: str) -> dict[str, Any]:
    g_data = db.graph(case_id)
    ents = {e["id"]: e for e in g_data["entities"]}
    ea = ents.get(eid_a)
    eb = ents.get(eid_b)
    if not ea or not eb:
        return {"error": "Entidad no encontrada"}

    adj: dict[str, set[str]] = {eid_a: set(), eid_b: set()}
    for ed in g_data["edges"]:
        if ed["src"] == eid_a:
            adj[eid_a].add(ed["dst"])
        elif ed["dst"] == eid_a:
            adj[eid_a].add(ed["src"])
        if ed["src"] == eid_b:
            adj[eid_b].add(ed["dst"])
        elif ed["dst"] == eid_b:
            adj[eid_b].add(ed["src"])

    common_ids = sorted(adj[eid_a] & adj[eid_b])
    common_neighbors = [{"id": cid, "label": ents[cid]["label"], "type": ents[cid]["type"]} for cid in common_ids if cid in ents]

    bio_a = str((ea.get("attrs") or {}).get("Bio") or (ea.get("attrs") or {}).get("bio") or "")
    bio_b = str((eb.get("attrs") or {}).get("Bio") or (eb.get("attrs") or {}).get("bio") or "")
    bio_sim = _cosine_text(bio_a, bio_b)

    ph_a = (ea.get("attrs") or {}).get("_phash")
    ph_b = (eb.get("attrs") or {}).get("_phash")
    photo_sim = None
    if isinstance(ph_a, str) and isinstance(ph_b, str) and len(ph_a) == len(ph_b):
        try:
            dist = bin(int(ph_a, 16) ^ int(ph_b, 16)).count("1")
            photo_sim = round(max(0.0, 100.0 - (dist / (len(ph_a) * 4)) * 100.0), 1)
        except Exception:
            photo_sim = None

    def _coords(eid: str):
        for nid in adj.get(eid, ()):
            ne = ents.get(nid)
            if ne and ne["type"] == "location":
                at = ne.get("attrs") or {}
                if at.get("lat") is not None and at.get("lon") is not None:
                    return float(at["lat"]), float(at["lon"])
        return None

    ca, cb = _coords(eid_a), _coords(eid_b)
    distance_km = _haversine_km(ca[0], ca[1], cb[0], cb[1]) if ca and cb else None

    return {
        "a": ea,
        "b": eb,
        "common_neighbors": common_neighbors,
        "bio_similarity": bio_sim,
        "photo_similarity": photo_sim,
        "distance_km": distance_km,
        "stylometry": {
            "a_len": len(bio_a),
            "b_len": len(bio_b),
            "a_exclam": bio_a.count("!"),
            "b_exclam": bio_b.count("!"),
        },
    }
