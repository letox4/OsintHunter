from __future__ import annotations

import csv
import io
import json
import re
import uuid
import zipfile
from xml.sax.saxutils import escape

from .db import db


def _safe_slug(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_\-\.]+", "_", name)[:60] or "node"


def export_case_format(case_id: int, fmt: str) -> tuple[bytes, str, str]:
    fmt = fmt.lower().strip()
    case = db.get_case(case_id) or {"name": f"case_{case_id}"}
    g = db.graph(case_id)
    ents = g["entities"]
    edges = g["edges"]
    cname = _safe_slug(case["name"])

    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "type", "value", "label", "root", "attrs"])
        for e in ents:
            w.writerow([e["id"], e["type"], e["value"], e["label"], e["root"], json.dumps(e["attrs"], ensure_ascii=False)])
        return ("\ufeff" + buf.getvalue()).encode("utf-8"), "text/csv; charset=utf-8", f"{cname}.csv"

    if fmt == "gexf":
        nodes_xml = "\n".join(
            f'      <node id="{escape(e["id"])}" label="{escape(e["label"])}"><attvalues><attvalue for="0" value="{escape(e["type"])}"/></attvalues></node>'
            for e in ents
        )
        edges_xml = "\n".join(
            f'      <edge id="{i}" source="{escape(ed["src"])}" target="{escape(ed["dst"])}" label="{escape(ed["label"])}"/>'
            for i, ed in enumerate(edges)
        )
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<gexf xmlns="http://gexf.net/1.2" version="1.2">\n'
            '  <graph mode="static" defaultedgetype="directed">\n'
            '    <attributes class="node"><attribute id="0" title="type" type="string"/></attributes>\n'
            f'    <nodes>\n{nodes_xml}\n    </nodes>\n'
            f'    <edges>\n{edges_xml}\n    </edges>\n'
            '  </graph>\n'
            '</gexf>'
        )
        return xml.encode("utf-8"), "application/gexf+xml", f"{cname}.gexf"

    if fmt == "kml":
        placemarks = []
        for e in ents:
            at = e.get("attrs") or {}
            if at.get("lat") is not None and at.get("lon") is not None:
                placemarks.append(
                    f"<Placemark><name>{escape(e['label'])}</name>"
                    f"<Point><coordinates>{at['lon']},{at['lat']},0</coordinates></Point></Placemark>"
                )
        kml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<kml xmlns="http://www.opengis.net/kml/2.2"><Document>'
            f"<name>{escape(case['name'])}</name>{''.join(placemarks)}</Document></kml>"
        )
        return kml.encode("utf-8"), "application/vnd.google-earth.kml+xml", f"{cname}.kml"

    if fmt == "geojson":
        features = []
        for e in ents:
            at = e.get("attrs") or {}
            if at.get("lat") is not None and at.get("lon") is not None:
                features.append({
                    "type": "Feature",
                    "geometry": {"type": "Point", "coordinates": [float(at["lon"]), float(at["lat"])]},
                    "properties": {"id": e["id"], "type": e["type"], "label": e["label"]},
                })
        fc = {"type": "FeatureCollection", "features": features}
        return json.dumps(fc, indent=2, ensure_ascii=False).encode("utf-8"), "application/geo+json", f"{cname}.geojson"

    if fmt == "stix":
        objs = []
        id_map = {}
        for e in ents:
            stix_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, e['id'])}"
            id_map[e["id"]] = stix_id
            objs.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": stix_id,
                "name": e["label"],
                "description": f"{e['type']}: {e['value']}",
                "pattern_type": "stix",
                "pattern": f"[x-osint:value = '{e['value']}']",
            })
        for ed in edges:
            if ed["src"] in id_map and ed["dst"] in id_map:
                objs.append({
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": f"relationship--{uuid.uuid4()}",
                    "relationship_type": ed["label"],
                    "source_ref": id_map[ed["src"]],
                    "target_ref": id_map[ed["dst"]],
                })
        bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}
        return json.dumps(bundle, indent=2, ensure_ascii=False).encode("utf-8"), "application/stix+json", f"{cname}_stix.json"

    if fmt == "obsidian":
        buf = io.BytesIO()
        id_to_slug = {e["id"]: _safe_slug(f"{e['type']}_{e['label']}") for e in ents}
        adj: dict[str, list[str]] = {e["id"]: [] for e in ents}
        for ed in edges:
            if ed["src"] in adj and ed["dst"] in id_to_slug:
                adj[ed["src"]].append(f"- {ed['label']} → [[{id_to_slug[ed['dst']]}]]")
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            readme_lines = [f"# {case['name']}", "", "## Entidades"]
            for e in ents:
                slug = id_to_slug[e["id"]]
                readme_lines.append(f"- [[{slug}]] ({e['type']})")
                md = [
                    "---",
                    f"type: {e['type']}",
                    f"value: \"{e['value']}\"",
                    "---",
                    f"# {e['label']}",
                    "",
                    "## Atributos",
                    "```json",
                    json.dumps(e["attrs"], indent=2, ensure_ascii=False),
                    "```",
                    "",
                    "## Conexiones",
                    *(adj.get(e["id"]) or ["- Sin conexiones"]),
                ]
                zf.writestr(f"{slug}.md", "\n".join(md))
            zf.writestr("README.md", "\n".join(readme_lines))
        return buf.getvalue(), "application/zip", f"{cname}_obsidian.zip"

    raise ValueError(f"Formato no soportado: {fmt}")
