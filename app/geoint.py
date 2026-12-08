from __future__ import annotations

import datetime as dt
import math
from typing import Any

import httpx

USER_AGENT = "OsintHunter/2.0 (GEOINT local research tool)"

# Mapeo amigable de pistas visuales (ES/EN) a filtros Overpass OSM
OSM_CLUE_MAP: dict[str, str] = {
    "farmacia": '["amenity"="pharmacy"]',
    "pharmacy": '["amenity"="pharmacy"]',
    "metro": '["station"="subway"]',
    "subway": '["station"="subway"]',
    "estacion": '["railway"~"station|halt|subway_entrance"]',
    "parque": '["leisure"="park"]',
    "park": '["leisure"="park"]',
    "plaza": '["leisure"~"park|garden"]["name"~"Plaza",i]',
    "iglesia": '["amenity"="place_of_worship"]',
    "church": '["amenity"="place_of_worship"]',
    "colegio": '["amenity"="school"]',
    "escuela": '["amenity"="school"]',
    "school": '["amenity"="school"]',
    "universidad": '["amenity"="university"]',
    "hospital": '["amenity"~"hospital|clinic"]',
    "clinica": '["amenity"~"hospital|clinic"]',
    "banco": '["amenity"="bank"]',
    "bank": '["amenity"="bank"]',
    "cajero": '["amenity"="atm"]',
    "supermercado": '["shop"="supermarket"]',
    "supermarket": '["shop"="supermarket"]',
    "gasolinera": '["amenity"="fuel"]',
    "bencinera": '["amenity"="fuel"]',
    "fuel": '["amenity"="fuel"]',
    "cafe": '["amenity"="cafe"]',
    "cafeteria": '["amenity"="cafe"]',
    "restaurante": '["amenity"="restaurant"]',
    "cancha": '["leisure"~"pitch|sports_centre|stadium"]',
    "estadio": '["leisure"="stadium"]',
    "puente": '["bridge"="yes"]',
    "bridge": '["bridge"="yes"]',
    "bomberos": '["amenity"="fire_station"]',
    "comisaria": '["amenity"="police"]',
    "carabineros": '["amenity"="police"]',
    "policia": '["amenity"="police"]',
    "cementerio": '["landuse"="cemetery"]',
    "hotel": '["tourism"="hotel"]',
    "piscina": '["leisure"="swimming_pool"]',
    "torre": '["man_made"~"tower|mast"]',
    "antena": '["man_made"~"tower|mast"]',
    "ferrocarril": '["railway"="rail"]',
    "mall": '["shop"="mall"]',
    "panaderia": '["shop"="bakery"]',
    "gimnasio": '["leisure"="fitness_centre"]',
}

WMO_CODES_ES: dict[int, str] = {
    0: "Despejado (cielo limpio)",
    1: "Mayormente despejado",
    2: "Parcialmente nublado",
    3: "Nublado / cubierto",
    45: "Niebla",
    48: "Niebla con escarcha",
    51: "Llovizna ligera",
    53: "Llovizna moderada",
    55: "Llovizna densa",
    61: "Lluvia débil",
    63: "Lluvia moderada",
    65: "Lluvia fuerte",
    71: "Nieve débil",
    73: "Nieve moderada",
    75: "Nieve intensa",
    80: "Chubascos ligeros",
    81: "Chubascos moderados",
    82: "Chubascos violentos",
    95: "Tormenta eléctrica",
    96: "Tormenta con granizo leve",
    99: "Tormenta con granizo fuerte",
}


# ------------------------------------------------------------------ Cronolocalización Solar (NOAA)


def solar_position(lat_deg: float, lon_deg: float, dt_utc: dt.datetime) -> tuple[float, float]:
    """Calcula (azimut_deg, elevacion_deg) solar con ecuaciones NOAA. Azimut: 0=N, 90=E, 180=S, 270=O."""
    if dt_utc.tzinfo is not None:
        dt_utc = dt_utc.astimezone(dt.timezone.utc).replace(tzinfo=None)

    # Día Juliano
    a = (14 - dt_utc.month) // 12
    y = dt_utc.year + 4800 - a
    m = dt_utc.month + 12 * a - 3
    jdn = dt_utc.day + (153 * m + 2) // 5 + 365 * y + y // 4 - y // 100 + y // 400 - 32045
    frac = (dt_utc.hour - 12) / 24.0 + dt_utc.minute / 1440.0 + dt_utc.second / 86400.0
    jd = jdn + frac
    t = (jd - 2451545.0) / 36525.0  # siglos julianos desde J2000

    # Longitud media geométrica y anomalía media (grados)
    l0 = (280.46646 + t * (36000.76983 + t * 0.0003032)) % 360.0
    m_anom = 357.52911 + t * (35999.05029 - 0.0001537 * t)
    m_rad = math.radians(m_anom)
    ecc = 0.016708634 - t * (0.000042037 + 0.0000001267 * t)

    eq_center = (
        math.sin(m_rad) * (1.914602 - t * (0.004817 + 0.000014 * t))
        + math.sin(2 * m_rad) * (0.019993 - 0.000101 * t)
        + math.sin(3 * m_rad) * 0.000289
    )
    true_long = l0 + eq_center
    omega = 125.04 - 1934.136 * t
    app_long = true_long - 0.00569 - 0.00478 * math.sin(math.radians(omega))

    obliq0 = 23.0 + (26.0 + (21.448 - t * (46.815 + t * (0.00059 - t * 0.001813))) / 60.0) / 60.0
    obliq = obliq0 + 0.00256 * math.cos(math.radians(omega))

    sin_dec = math.sin(math.radians(obliq)) * math.sin(math.radians(app_long))
    dec_rad = math.asin(max(-1.0, min(1.0, sin_dec)))

    y_eot = math.tan(math.radians(obliq / 2.0)) ** 2
    l0_rad = math.radians(l0)
    eot_min = 4.0 * math.degrees(
        y_eot * math.sin(2 * l0_rad)
        - 2 * ecc * math.sin(m_rad)
        + 4 * ecc * y_eot * math.sin(m_rad) * math.cos(2 * l0_rad)
        - 0.5 * y_eot * y_eot * math.sin(4 * l0_rad)
        - 1.25 * ecc * ecc * math.sin(2 * m_rad)
    )

    utc_minutes = dt_utc.hour * 60.0 + dt_utc.minute + dt_utc.second / 60.0
    tst = (utc_minutes + eot_min + 4.0 * lon_deg) % 1440.0
    ha_deg = tst / 4.0 - 180.0
    if ha_deg < -180.0:
        ha_deg += 360.0

    lat_rad = math.radians(lat_deg)
    ha_rad = math.radians(ha_deg)

    cos_zen = math.sin(lat_rad) * math.sin(dec_rad) + math.cos(lat_rad) * math.cos(dec_rad) * math.cos(ha_rad)
    cos_zen = max(-1.0, min(1.0, cos_zen))
    zen_rad = math.acos(cos_zen)
    elev_deg = 90.0 - math.degrees(zen_rad)

    # Azimut
    denom = math.cos(lat_rad) * math.sin(zen_rad)
    if abs(denom) < 1e-9:
        az_deg = 180.0 if lat_deg >= 0 else 0.0
    else:
        cos_az = (math.sin(lat_rad) * cos_zen - math.sin(dec_rad)) / denom
        cos_az = max(-1.0, min(1.0, cos_az))
        az_part = math.degrees(math.acos(cos_az))
        az_deg = (az_part + 180.0) % 360.0 if ha_deg > 0 else (540.0 - az_part) % 360.0

    return round(az_deg, 2), round(elev_deg, 2)


def _ang_diff(a: float, b: float) -> float:
    d = abs(a - b) % 360.0
    return min(d, 360.0 - d)


def chronolocate_solar(
    lat: float,
    lon: float,
    date_str: str,
    tz_offset: float = -3.0,
    shadow_azimuth: float | None = None,
    shadow_ratio: float | None = None,
) -> dict[str, Any]:
    """Calcula curva solar del día y, si se da dirección o proporción de sombra, estima la hora exacta."""
    base_date = dt.date.fromisoformat(date_str)
    hourly = []
    for hour in range(5, 22):
        local_dt = dt.datetime(base_date.year, base_date.month, base_date.day, hour, 0)
        utc_dt = local_dt - dt.timedelta(hours=tz_offset)
        az, el = solar_position(lat, lon, utc_dt)
        sh_az = round((az + 180.0) % 360.0, 1)
        sh_ratio = round(1.0 / math.tan(math.radians(el)), 2) if el > 2.0 else None
        if el > -2.0:
            hourly.append({
                "local_time": f"{hour:02d}:00",
                "sun_azimuth": az,
                "sun_elevation": el,
                "shadow_azimuth": sh_az,
                "shadow_ratio": sh_ratio,
            })

    matches = []
    if shadow_azimuth is not None or shadow_ratio is not None:
        # Barrido cada 5 minutos
        for mins in range(5 * 60, 22 * 60, 5):
            h, m = divmod(mins, 60)
            local_dt = dt.datetime(base_date.year, base_date.month, base_date.day, h, m)
            utc_dt = local_dt - dt.timedelta(hours=tz_offset)
            az, el = solar_position(lat, lon, utc_dt)
            if el < 3.0:
                continue
            sh_az = (az + 180.0) % 360.0
            sh_ratio = 1.0 / math.tan(math.radians(el))
            err = 0.0
            if shadow_azimuth is not None:
                err += _ang_diff(sh_az, shadow_azimuth) / 10.0
            if shadow_ratio is not None and shadow_ratio > 0:
                err += abs(sh_ratio - shadow_ratio) / max(0.3, shadow_ratio) * 2.5
            matches.append({
                "local_time": f"{h:02d}:{m:02d}",
                "error_score": round(err, 3),
                "sun_azimuth": az,
                "sun_elevation": el,
                "shadow_azimuth": round(sh_az, 1),
                "shadow_ratio": round(sh_ratio, 2),
            })
        matches.sort(key=lambda x: x["error_score"])
        matches = matches[:6]

    return {
        "lat": lat,
        "lon": lon,
        "date": date_str,
        "tz_offset": tz_offset,
        "hourly": hourly,
        "best_time_matches": matches,
    }


def chronolocate_year_dates(
    lat: float,
    lon: float,
    local_time_hhmm: str,
    tz_offset: float = -3.0,
    shadow_azimuth: float | None = None,
    shadow_ratio: float | None = None,
    year: int = 2026,
) -> dict[str, Any]:
    """Dada la hora y una sombra medida, busca qué fechas del año coinciden con ese ángulo/largo de sombra."""
    hh, mm = (int(x) for x in local_time_hhmm.split(":")[:2])
    start = dt.date(year, 1, 1)
    hits = []
    for day_off in range(365):
        d = start + dt.timedelta(days=day_off)
        local_dt = dt.datetime(d.year, d.month, d.day, hh, mm)
        utc_dt = local_dt - dt.timedelta(hours=tz_offset)
        az, el = solar_position(lat, lon, utc_dt)
        if el < 3.0:
            continue
        sh_az = (az + 180.0) % 360.0
        sh_ratio = 1.0 / math.tan(math.radians(el))
        err = 0.0
        if shadow_azimuth is not None:
            err += _ang_diff(sh_az, shadow_azimuth) / 10.0
        if shadow_ratio is not None and shadow_ratio > 0:
            err += abs(sh_ratio - shadow_ratio) / max(0.3, shadow_ratio) * 2.5
        hits.append({
            "date": d.isoformat(),
            "error_score": round(err, 3),
            "shadow_azimuth": round(sh_az, 1),
            "shadow_ratio": round(sh_ratio, 2),
            "sun_elevation": el,
        })
    hits.sort(key=lambda x: x["error_score"])
    return {"lat": lat, "lon": lon, "local_time": local_time_hhmm, "best_dates": hits[:10]}


# ------------------------------------------------------------------ Clima Histórico (Open-Meteo, $0)


async def historical_weather(lat: float, lon: float, date_str: str) -> dict[str, Any]:
    target = dt.date.fromisoformat(date_str)
    today = dt.date.today()
    days_ago = (today - target).days
    url = (
        "https://api.open-meteo.com/v1/forecast"
        if days_ago <= 5
        else "https://archive-api.open-meteo.com/v1/archive"
    )
    params = {
        "latitude": lat,
        "longitude": lon,
        "start_date": date_str,
        "end_date": date_str,
        "daily": "weather_code,temperature_2m_max,temperature_2m_min,precipitation_sum,wind_speed_10m_max,sunrise,sunset",
        "timezone": "auto",
    }
    async with httpx.AsyncClient(timeout=12.0, headers={"User-Agent": USER_AGENT}) as client:
        r = await client.get(url, params=params)
        if r.status_code != 200:
            return {"error": f"Open-Meteo respondió {r.status_code}"}
        j = r.json()
    daily = j.get("daily") or {}
    if not daily.get("time"):
        return {"error": "Sin datos climáticos para esa fecha/coordenada"}
    wcode = int((daily.get("weather_code") or [0])[0] or 0)
    return {
        "date": date_str,
        "lat": lat,
        "lon": lon,
        "timezone": j.get("timezone", ""),
        "weather_code": wcode,
        "condition": WMO_CODES_ES.get(wcode, f"Código WMO {wcode}"),
        "temp_min_c": (daily.get("temperature_2m_min") or [None])[0],
        "temp_max_c": (daily.get("temperature_2m_max") or [None])[0],
        "precipitation_mm": (daily.get("precipitation_sum") or [None])[0],
        "wind_max_kmh": (daily.get("wind_speed_10m_max") or [None])[0],
        "sunrise": (daily.get("sunrise") or [""])[0],
        "sunset": (daily.get("sunset") or [""])[0],
    }


# ------------------------------------------------------------------ Triangulación visual OSM (Overpass, $0)


def _clue_to_osm_filter(clue: str) -> str | None:
    c = clue.strip().lower()
    if not c:
        return None
    if "=" in c and not c.startswith("["):
        k, v = c.split("=", 1)
        return f'["{k.strip()}"="{v.strip()}"]'
    if c.startswith("[") and c.endswith("]"):
        return c
    # Normalizar tildes básicas
    norm = c.translate(str.maketrans("áéíóúñ", "aeioun"))
    return OSM_CLUE_MAP.get(norm)


async def geocode_area(place: str) -> dict[str, Any] | None:
    async with httpx.AsyncClient(timeout=10.0, headers={"User-Agent": USER_AGENT}) as client:
        r = await client.get(
            "https://nominatim.openstreetmap.org/search",
            params={"q": place, "format": "json", "limit": 1},
        )
        if r.status_code == 200:
            arr = r.json()
            if arr:
                item = arr[0]
                bb = [float(x) for x in item.get("boundingbox", [])]
                return {
                    "display_name": item.get("display_name", place),
                    "lat": float(item["lat"]),
                    "lon": float(item["lon"]),
                    "bbox": bb,  # [south, north, west, east]
                }
    return None


async def osm_visual_triangulate(
    clues: list[str],
    place: str = "",
    lat: float | None = None,
    lon: float | None = None,
    search_radius_km: float = 8.0,
    max_dist_m: int = 200,
) -> dict[str, Any]:
    """Busca en OpenStreetMap (Overpass) puntos donde coexisten 2–4 pistas visuales dentro de max_dist_m."""
    filters = []
    resolved = []
    for raw in clues:
        f = _clue_to_osm_filter(raw)
        if f:
            filters.append(f)
            resolved.append({"clue": raw, "osm": f})
    if len(filters) < 2:
        return {
            "error": "Indica al menos 2 pistas válidas (ej: farmacia, metro, parque, iglesia, hospital, banco, colegio, o tag OSM key=value).",
            "supported_clues": sorted(set(OSM_CLUE_MAP.keys())),
        }

    area_label = place
    if lat is None or lon is None:
        if not place.strip():
            return {"error": "Indica una ciudad/zona o coordenadas lat/lon."}
        geo = await geocode_area(place.strip())
        if not geo:
            return {"error": f"No se pudo geocodificar «{place}»."}
        lat, lon = geo["lat"], geo["lon"]
        area_label = geo["display_name"]

    radius_m = int(max(500, min(35000, search_radius_km * 1000)))
    dist_m = int(max(20, min(2000, max_dist_m)))

    # Construir Overpass QL encadenando intersecciones (around:dist_m)
    lines = ["[out:json][timeout:25];"]
    lines.append(f'nwr{filters[0]}(around:{radius_m},{lat:.5f},{lon:.5f})->.c0;')
    prev = ".c0"
    for idx, f in enumerate(filters[1:], start=1):
        cur = f".c{idx}"
        lines.append(f"nwr{f}(around.{prev}:{dist_m})->{cur};")
        prev = cur
    lines.append(f"{prev} out center 40;")
    ql = "\n".join(lines)

    endpoints = [
        "https://overpass-api.de/api/interpreter",
        "https://overpass.kumi.systems/api/interpreter",
    ]
    data = None
    last_err = ""
    async with httpx.AsyncClient(timeout=28.0, headers={"User-Agent": USER_AGENT}) as client:
        for ep in endpoints:
            try:
                r = await client.post(ep, data={"data": ql})
                if r.status_code == 200:
                    data = r.json()
                    break
                last_err = f"{ep} → HTTP {r.status_code}"
            except Exception as exc:
                last_err = str(exc)

    if data is None:
        return {"error": f"Overpass API no respondió ({last_err}). Reintenta en unos segundos.", "query": ql}

    candidates = []
    seen = set()
    for el in data.get("elements", []):
        elat = el.get("lat") or (el.get("center") or {}).get("lat")
        elon = el.get("lon") or (el.get("center") or {}).get("lon")
        if elat is None or elon is None:
            continue
        key = (round(float(elat), 4), round(float(elon), 4))
        if key in seen:
            continue
        seen.add(key)
        tags = el.get("tags") or {}
        name = tags.get("name") or tags.get("brand") or tags.get("amenity") or tags.get("leisure") or "Punto candidato"
        addr = " ".join(x for x in (tags.get("addr:street"), tags.get("addr:housenumber"), tags.get("addr:city")) if x)
        candidates.append({
            "name": name,
            "address": addr,
            "lat": round(float(elat), 6),
            "lon": round(float(elon), 6),
            "google_maps": f"https://www.google.com/maps?q={elat},{elon}",
            "street_view": f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={elat},{elon}",
            "osm": f"https://www.openstreetmap.org/?mlat={elat}&mlon={elon}#map=18/{elat}/{elon}",
        })

    return {
        "area": area_label,
        "center": {"lat": lat, "lon": lon, "radius_km": search_radius_km},
        "max_dist_m": dist_m,
        "clues_resolved": resolved,
        "total": len(candidates),
        "candidates": candidates[:35],
    }
