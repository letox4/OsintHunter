from __future__ import annotations

import base64
import codecs
import re
from urllib.parse import quote, urljoin, urlparse

from ..util import social_from_url
from .base import Module, Skip, register


# ---------------------------------------------------------------------------
# 1. Agregadores de enlaces (Linktree, Beacons, Carrd, Bio.link, Bento, etc.)
# ---------------------------------------------------------------------------

AGGREGATOR_HOSTS = (
    "linktr.ee",
    "beacons.ai",
    "carrd.co",
    "bio.link",
    "bento.me",
    "about.me",
    "allmylinks.com",
)


@register
class LinkAggregators(Module):
    name = "link_aggregators"
    title = "Agregadores de enlaces"
    description = "Extrae perfiles sociales y enlaces desde Linktree, Beacons, Carrd, Bio.link, Bento.me, About.me y AllMyLinks."
    inputs = ("url", "account")
    auto = True
    sources = ("Linktree", "Beacons", "Carrd", "Bio.link", "Bento.me", "About.me", "AllMyLinks")

    async def run(self, ctx):
        url = (ctx.entity.get("attrs") or {}).get("url") or ctx.value
        if not str(url).startswith(("http://", "https://")):
            raise Skip("No es una URL")
        host = (urlparse(url).hostname or "").lower()
        if not any(h in host for h in AGGREGATOR_HOSTS):
            raise Skip("No es un agregador de enlaces conocido")

        r = await ctx.get_stealth(url)
        if r.status_code != 200:
            ctx.message = f"Agregador respondió {r.status_code}"
            return

        links = set(re.findall(r'href=["\'](https?://[^"\'\s<>]+)["\']', r.text, re.I))
        added = 0
        for link in sorted(links):
            lhost = (urlparse(link).hostname or "").lower()
            if any(h in lhost for h in AGGREGATOR_HOSTS):
                continue
            plat, handle = social_from_url(link)
            if plat and handle:
                ctx.add("account", f"{plat}: {handle}", {"Plataforma": plat, "url": link, "_links": [[plat, link]]}, rel="enlaza a")
                added += 1
            elif lhost and not any(x in lhost for x in ("w3.org", "schema.org", "googleapis.com", "gstatic.com", "cloudflare.com")):
                ctx.add("url", link, {"_links": [["Abrir", link]]}, rel="enlaza a", pivot=False)
                added += 1
        ctx.message = f"{added} enlaces extraídos"


# ---------------------------------------------------------------------------
# 2. Dominio/Web avanzado gratis (mmh3 favicon, GA/GTM/AdSense, stack, robots/sitemap/security.txt)
# ---------------------------------------------------------------------------

TECH_FINGERPRINTS: dict[str, tuple[str, ...]] = {
    "WordPress": ("wp-content/", "wp-includes/", "wordpress"),
    "Next.js": ("__next_data__", "/_next/static/"),
    "React": ("react-root", "data-reactroot", "react.production.min.js"),
    "Shopify": ("cdn.shopify.com", "shopify.theme"),
    "Laravel": ("laravel_session", "csrf-token"),
    "Django": ("csrfmiddlewaretoken", "django"),
    "Cloudflare": ("cf-ray", "cloudflare"),
    "Nginx": ("nginx",),
}


@register
class DomainDeepFree(Module):
    name = "domain_deep_free"
    title = "Análisis web profundo (gratis)"
    description = "Calcula hash mmh3 del favicon (pivote Shodan), extrae IDs GA/GTM/AdSense, detecta stack tecnológico y lee robots/sitemap/security.txt."
    inputs = ("domain",)
    sources = ("HTTP", "mmh3", "robots.txt", "security.txt")

    async def run(self, ctx):
        dom = ctx.value.strip().lower()
        base = f"https://{dom}"
        r = await ctx.get_stealth(base)
        if r.status_code >= 500:
            base = f"http://{dom}"
            r = await ctx.get_stealth(base)

        html_text = r.text if r.status_code == 200 else ""
        headers_str = " ".join(f"{k}:{v}" for k, v in (r.headers or {}).items()).lower()
        haystack = (html_text[:100000] + "\n" + headers_str).lower()

        techs = [name for name, sigs in TECH_FINGERPRINTS.items() if any(s in haystack for s in sigs)]
        ga_ids = sorted(set(re.findall(r"\b(?:UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{6,12})\b", html_text)))
        gtm_ids = sorted(set(re.findall(r"\bGTM-[A-Z0-9]{5,10}\b", html_text)))
        adsense_ids = sorted(set(re.findall(r"\bca-pub-\d{10,20}\b", html_text)))

        fav_hash = None
        try:
            import mmh3  # type: ignore

            fr = await ctx.http.get(urljoin(base, "/favicon.ico"))
            if fr.status_code == 200 and fr.content:
                b64 = codecs.encode(fr.content, "base64")
                fav_hash = mmh3.hash(b64)
        except Exception:
            fav_hash = None

        found_files: list[str] = []
        for path in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt"):
            try:
                rr = await ctx.http.get(urljoin(base, path))
                if rr.status_code == 200 and len(rr.text.strip()) > 10:
                    found_files.append(path)
            except Exception:
                pass

        attrs: dict = {}
        if techs:
            attrs["Stack"] = ", ".join(techs)
        if ga_ids:
            attrs["Google Analytics"] = ", ".join(ga_ids[:5])
        if gtm_ids:
            attrs["Google Tag Manager"] = ", ".join(gtm_ids[:5])
        if adsense_ids:
            attrs["AdSense"] = ", ".join(adsense_ids[:5])
        if fav_hash is not None:
            attrs["Favicon mmh3"] = str(fav_hash)
            attrs["_links"] = [["Buscar favicon en Shodan", f"https://www.shodan.io/search?query=http.favicon.hash%3A{fav_hash}"]]
        if found_files:
            attrs["Archivos"] = ", ".join(found_files)

        if attrs:
            ctx.enrich(attrs)

        # Pivote inverso gratuito (HackerTarget): encontrar otros dominios con el mismo Google Analytics / AdSense
        sibling_domains: set[str] = set()
        for tag_id in (ga_ids[:2] + adsense_ids[:2]):
            try:
                ar = await ctx.http.get("https://api.hackertarget.com/analyticslookup/", params={"q": tag_id}, timeout=10)
                if ar.status_code == 200 and "API count exceeded" not in ar.text and "error" not in ar.text.lower()[:40]:
                    for line in ar.text.splitlines()[:25]:
                        d_cand = line.strip().lower()
                        if d_cand and "." in d_cand and " " not in d_cand and d_cand != dom:
                            sibling_domains.add(d_cand)
                            ctx.add("domain", d_cand, {"Pivote": f"Comparte ID {tag_id}"}, rel=f"mismo Analytics ({tag_id})", pivot=False)
            except Exception:
                pass

        # Reverse Host / Shared IP (sólo si NO está detrás de Cloudflare para evitar ruido de CDN)
        if "Cloudflare" not in techs:
            try:
                hr = await ctx.http.get("https://api.hackertarget.com/reverseiplookup/", params={"q": dom}, timeout=10)
                if hr.status_code == 200 and "API count exceeded" not in hr.text and "No DNS" not in hr.text:
                    hosts = [l.strip().lower() for l in hr.text.splitlines() if "." in l.strip() and " " not in l.strip() and l.strip().lower() != dom]
                    # Si hay pocos dominios (<=15), suele ser servidor dedicado / VPS del mismo dueño
                    if 1 <= len(hosts) <= 15:
                        for h_cand in hosts[:10]:
                            if h_cand not in sibling_domains:
                                ctx.add("domain", h_cand, {"Pivote": f"Alojado en el mismo servidor que {dom}"}, rel="mismo servidor", pivot=False)
                                sibling_domains.add(h_cand)
            except Exception:
                pass

        ctx.message = (
            f"Stack: {len(techs)} · IDs: {len(ga_ids) + len(gtm_ids) + len(adsense_ids)}"
            f" · Dominios hermanos: {len(sibling_domains)} · Archivos: {len(found_files)}"
        )


# ---------------------------------------------------------------------------
# 3. Wayback CDX
# ---------------------------------------------------------------------------

@register
class WaybackCdx(Module):
    name = "wayback_cdx"
    title = "Wayback Machine CDX"
    description = "Lista rutas históricas interesantes (PDFs, paneles, endpoints) en archive.org."
    inputs = ("domain",)
    sources = ("Wayback CDX",)
    deep = True

    async def run(self, ctx):
        st, data = await ctx.get_json(
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"{ctx.value}/*",
                "output": "json",
                "fl": "original,statuscode,timestamp",
                "collapse": "urlkey",
                "limit": 40,
            },
        )
        if st != 200 or not isinstance(data, list) or len(data) < 2:
            ctx.message = "Sin registros históricos en Wayback"
            return
        interesting = []
        for row in data[1:]:
            if not isinstance(row, list) or not row:
                continue
            u = str(row[0])
            if any(ext in u.lower() for ext in (".pdf", ".env", ".sql", "admin", "login", "api", "config", "backup")):
                interesting.append(u)
        for u in interesting[:15]:
            ctx.add("url", u, {"_links": [["Wayback", f"https://web.archive.org/web/*/{u}"]]}, rel="histórico", pivot=False)
        ctx.message = f"{len(data) - 1} URLs históricas ({len(interesting)} destacadas)"


# ---------------------------------------------------------------------------
# 4. IP BGP / ASN (RIPEstat gratis)
# ---------------------------------------------------------------------------

@register
class IpBgp(Module):
    name = "ip_bgp"
    title = "BGP y ASN (RIPEstat)"
    description = "Consulta ASN, prefijo anunciado y organización en RIPEstat (gratis, sin clave)."
    inputs = ("ip",)
    sources = ("RIPEstat",)

    async def run(self, ctx):
        st, data = await ctx.get_json(
            "https://stat.ripe.net/data/prefix-overview/data.json",
            params={"resource": ctx.value},
        )
        if st != 200 or not isinstance(data, dict):
            ctx.message = f"RIPEstat respondió {st}"
            return
        d = data.get("data") or {}
        asns = d.get("asns") or []
        resource = d.get("resource")
        if asns:
            asn = asns[0]
            ctx.enrich({
                "Prefijo BGP": resource,
                "ASN": f"AS{asn.get('asn')}",
                "Holder": asn.get("holder"),
            })
            ctx.message = f"AS{asn.get('asn')} ({asn.get('holder')})"
        else:
            ctx.message = "Sin información BGP"


# ---------------------------------------------------------------------------
# 5. Perfiles de desarrolladores y creadores (gratis)
# ---------------------------------------------------------------------------

@register
class DevProfiles(Module):
    name = "dev_profiles"
    title = "Perfiles Dev y Creadores"
    description = "Busca el usuario en NPM, PyPI, Crates.io, Hugging Face, Kaggle, GitHub Gists, Letterboxd y SoundCloud."
    inputs = ("username",)
    sources = ("NPM", "PyPI", "Crates.io", "Hugging Face", "Kaggle", "GitHub Gists", "Letterboxd", "SoundCloud")

    async def run(self, ctx):
        u = ctx.value
        found = 0
        checks = [
            ("NPM", f"https://registry.npmjs.org/-/v1/search?text=maintainer:{quote(u)}&size=1", f"https://www.npmjs.com/~{u}"),
            ("Crates.io", f"https://crates.io/api/v1/users/{quote(u)}", f"https://crates.io/users/{u}"),
            ("Hugging Face", f"https://huggingface.co/api/users/{quote(u)}/overview", f"https://huggingface.co/{u}"),
            ("GitHub Gists", f"https://api.github.com/users/{quote(u)}/gists?per_page=5", f"https://gist.github.com/{u}"),
        ]
        for plat, api_url, prof_url in checks:
            try:
                st, data = await ctx.get_json(api_url)
                ok = False
                if st == 200 and data:
                    if plat == "NPM" and isinstance(data, dict) and data.get("total", 0) > 0:
                        ok = True
                    elif plat == "GitHub Gists" and isinstance(data, list) and len(data) > 0:
                        ok = True
                    elif plat in ("Crates.io", "Hugging Face") and isinstance(data, dict):
                        ok = True
                if ok:
                    ctx.add("account", f"{plat}: {u}", {"Plataforma": plat, "url": prof_url, "_links": [[plat, prof_url]]}, rel="perfil")
                    found += 1
            except Exception:
                pass

        for plat, prof_url in [
            ("PyPI", f"https://pypi.org/user/{u}/"),
            ("Kaggle", f"https://www.kaggle.com/{u}"),
            ("Letterboxd", f"https://letterboxd.com/{u}/"),
            ("SoundCloud", f"https://soundcloud.com/{u}"),
        ]:
            try:
                r = await ctx.http.get(prof_url)
                if r.status_code == 200:
                    ctx.add("account", f"{plat}: {u}", {"Plataforma": plat, "url": prof_url, "_links": [[plat, prof_url]]}, rel="perfil")
                    found += 1
            except Exception:
                pass

        ctx.message = f"{found} perfiles dev/creadores encontrados"


# ---------------------------------------------------------------------------
# 6. Chile extra (fuentes públicas chilenas)
# ---------------------------------------------------------------------------

@register
class ChileExtra(Module):
    name = "chile_extra"
    title = "Fuentes públicas Chile (extra)"
    description = "Genera enlaces de consulta directa en Mercado Público, InfoLobby, Diario Oficial, INAPI, Poder Judicial y SERVEL."
    inputs = ("person", "rut", "organization")
    sources = ("Mercado Público", "InfoLobby", "Diario Oficial", "INAPI", "PJUD")

    async def run(self, ctx):
        q = quote(ctx.value)
        links = [
            ["Mercado Público", f"https://www.mercadopublico.cl/Portal/Modules/Site/Search/Search.aspx?q={q}"],
            ["InfoLobby", f"https://www.infolobby.cl/Busqueda?q={q}"],
            ["Diario Oficial", f"https://www.diariooficial.interior.gob.cl/busqueda/?q={q}"],
            ["INAPI Marcas", f"https://ion.inapi.cl/Marca/BuscarMarca.aspx"],
            ["Poder Judicial", f"https://oficinajudicialvirtual.pjud.cl/"],
        ]
        ctx.enrich({"_links": links})
        ctx.message = f"{len(links)} enlaces chilenos añadidos"


# ---------------------------------------------------------------------------
# 7. LatAm & ES IDs (CUIT/CUIL, RUC, NIT, RFC, NIF/CIF)
# ---------------------------------------------------------------------------

def validate_cuit(val: str) -> bool:
    digits = re.sub(r"\D", "", val)
    if len(digits) != 11:
        return False
    mult = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2]
    total = sum(int(d) * m for d, m in zip(digits[:10], mult))
    rem = 11 - (total % 11)
    dv = 0 if rem == 11 else (9 if rem == 10 else rem)
    return dv == int(digits[10])


def validate_ruc_pe(val: str) -> bool:
    digits = re.sub(r"\D", "", val)
    if len(digits) != 11 or not digits.startswith(("10", "15", "17", "20")):
        return False
    mult = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2]
    total = sum(int(d) * m for d, m in zip(digits[:10], mult))
    dv = (11 - (total % 11)) % 10
    return dv == int(digits[10])


def validate_nif_es(val: str) -> bool:
    v = re.sub(r"[^A-Z0-9]", "", val.upper())
    if not re.match(r"^[0-9]{8}[A-Z]$", v):
        return False
    letters = "TRWAGMYFPDXBNJZSQVHLCKE"
    return letters[int(v[:8]) % 23] == v[8]


@register
class LatamIds(Module):
    name = "latam_ids"
    title = "Identificadores LatAm y España"
    description = "Valida matemáticamente CUIT/CUIL (AR), RUC (PE), NIT (CO), RFC (MX) y NIF (ES) y genera enlaces públicos."
    inputs = ("person", "organization", "username")
    sources = ("Validación matemática",)

    async def run(self, ctx):
        v = ctx.value.strip().upper()
        matched: list[str] = []
        links: list[list[str]] = []

        if validate_cuit(v):
            matched.append("CUIT/CUIL (AR) válido")
            cuit_digits = re.sub(r"\D", "", v)
            links.append(["CUIT Online", f"https://www.cuitonline.com/search.php?q={quote(cuit_digits)}"])
        if validate_ruc_pe(v):
            matched.append("RUC (PE) válido")
            links.append(["SUNAT RUC", "https://e-consultaruc.sunat.gob.pe/cl-ti-itmrconsruc/FrameCriterioBusquedaWeb.jsp"])
        if validate_nif_es(v):
            matched.append("NIF (ES) válido")
        if re.match(r"^[A-ZÑ&]{3,4}\d{6}[A-Z0-9]{3}$", v):
            matched.append("Formato RFC (MX)")
        if re.match(r"^\d{9,10}-\d$", v):
            matched.append("Formato NIT (CO)")

        if not matched:
            raise Skip("No coincide con formatos CUIT/RUC/NIT/RFC/NIF")
        ctx.enrich({"ID LatAm/ES": ", ".join(matched), **({"_links": links} if links else {})})
        ctx.message = ", ".join(matched)


# ---------------------------------------------------------------------------
# 8. Cripto multi-salto gratis (Mempool.space BTC, Blockscout ETH, ENS)
# ---------------------------------------------------------------------------

@register
class CryptoHops(Module):
    name = "crypto_hops"
    title = "Cripto transacciones y contrapartes (gratis)"
    description = "Obtiene transacciones recientes (1 salto) en BTC (Mempool.space) y ETH (Blockscout)."
    inputs = ("crypto",)
    sources = ("Mempool.space", "Blockscout")

    async def run(self, ctx):
        addr = ctx.value.strip()
        if addr.lower().startswith("0x") and len(addr) == 42:
            st, data = await ctx.get_json(f"https://eth.blockscout.com/api/v2/addresses/{addr}/transactions")
            if st == 200 and isinstance(data, dict):
                items = data.get("items") or []
                for tx in items[:5]:
                    frm = ((tx.get("from") or {}).get("hash") or "").lower()
                    to = ((tx.get("to") or {}).get("hash") or "").lower()
                    peer = to if frm == addr.lower() else frm
                    if peer:
                        ctx.add("crypto", peer, {"Red": "ETH"}, rel="transacción ETH", pivot=False)
                ctx.message = f"{len(items)} transacciones ETH recientes"
                return
        elif addr.startswith(("1", "3", "bc1")):
            st, txs = await ctx.get_json(f"https://mempool.space/api/address/{addr}/txs")
            if st == 200 and isinstance(txs, list):
                ctx.enrich({"Transacciones BTC recientes": len(txs)})
                ctx.message = f"{len(txs)} transacciones BTC recientes"
                return
        ctx.message = "Sin transacciones recientes"


# ---------------------------------------------------------------------------
# 9. Ahmia (.onion mentions)
# ---------------------------------------------------------------------------

@register
class AhmiaOnion(Module):
    name = "ahmia_onion"
    title = "Ahmia (.onion)"
    description = "Busca menciones en servicios ocultos .onion a través de ahmia.fi."
    inputs = ("username", "email", "domain", "person")
    sources = ("ahmia.fi",)
    deep = True

    async def run(self, ctx):
        url = f"https://ahmia.fi/search/?q={quote(ctx.value)}"
        r = await ctx.http.get(url, module_name=self.name)
        if r.status_code != 200:
            ctx.message = f"Ahmia respondió {r.status_code}"
            return
        onions = sorted(set(re.findall(r"[a-z2-7]{16,56}\.onion", r.text, re.I)))[:10]
        for o in onions:
            ctx.add("domain", o, {"Red": "Tor .onion"}, rel="mencionado en Tor", pivot=False)
        ctx.message = f"{len(onions)} dominios .onion encontrados"
