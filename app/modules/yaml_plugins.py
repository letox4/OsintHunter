from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

from ..config import ROOT
from .base import Module, register

log = logging.getLogger("osint")

PLUGINS_DIR = ROOT / "plugins"


def _json_path(data: Any, path: str) -> Any:
    cur = data
    for part in path.split("."):
        if not part:
            continue
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            cur = cur[idx] if 0 <= idx < len(cur) else None
        else:
            return None
    return cur


def _load_spec(path: Path) -> dict | None:
    try:
        raw = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".json":
            data = json.loads(raw)
        else:
            import yaml  # type: ignore
            data = yaml.safe_load(raw)
        return data if isinstance(data, dict) else None
    except Exception as exc:
        log.warning("No se pudo cargar plugin %s: %s", path.name, exc)
        return None


def _build_module(spec: dict) -> type[Module] | None:
    name = str(spec.get("name") or "").strip()
    url_tpl = str(spec.get("url") or "").strip()
    inputs = tuple(spec.get("inputs") or ())
    if not name or not url_tpl or not inputs:
        return None

    title = str(spec.get("title") or name)
    description = str(spec.get("description") or f"Plugin declarativo: {title}")
    method = str(spec.get("method") or "GET").upper()
    match_regex = spec.get("match_regex")
    json_path = spec.get("json_path")
    extract: dict[str, str] = spec.get("extract") or {}
    sources = tuple(spec.get("sources") or (title,))

    class YamlPluginModule(Module):
        pass

    YamlPluginModule.name = name
    YamlPluginModule.title = title
    YamlPluginModule.description = description
    YamlPluginModule.inputs = inputs
    YamlPluginModule.sources = sources
    YamlPluginModule.deep = bool(spec.get("deep", False))

    async def run(self, ctx):
        url = url_tpl.replace("{value}", quote(ctx.value))
        r = await ctx.http.request(method, url)
        if r.status_code >= 400:
            ctx.message = f"{title} respondió {r.status_code}"
            return
        matched = True
        if match_regex:
            matched = bool(re.search(match_regex, r.text))
        data = None
        if json_path or extract:
            try:
                data = r.json()
            except Exception:
                data = None
        if json_path:
            matched = _json_path(data, json_path) is not None
        if not matched:
            ctx.message = "Sin coincidencias"
            return

        attrs: dict[str, Any] = {"_links": [[title, url]]}
        if isinstance(data, (dict, list)) and extract:
            for label, jp in extract.items():
                val = _json_path(data, jp)
                if val not in (None, ""):
                    attrs[label] = val
        ctx.enrich(attrs)
        ctx.message = f"{title}: encontrado"

    YamlPluginModule.run = run  # type: ignore[method-assign]
    YamlPluginModule.__name__ = f"YamlPlugin_{name}"
    return YamlPluginModule


def load_yaml_plugins(plugins_dir: Path | None = None) -> int:
    pdir = plugins_dir or PLUGINS_DIR
    if not pdir.exists():
        return 0
    count = 0
    for f in sorted(pdir.iterdir()):
        if f.suffix.lower() not in (".yaml", ".yml", ".json"):
            continue
        spec = _load_spec(f)
        if not spec:
            continue
        cls = _build_module(spec)
        if cls:
            register(cls)
            count += 1
    return count


load_yaml_plugins()
