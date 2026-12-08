from __future__ import annotations

import base64
import hashlib
import io
import math
import re
import struct
from collections import Counter, defaultdict
from typing import Any

import numpy as np
from PIL import Image, ImageDraw, ImageFilter

SOFTWARE_SIGNATURES = [
    (b"Adobe Photoshop", "Adobe Photoshop"),
    (b"Photoshop", "Adobe Photoshop"),
    (b"GIMP", "GIMP"),
    (b"Canva", "Canva"),
    (b"Photopea", "Photopea"),
    (b"Snapseed", "Snapseed"),
    (b"Lightroom", "Adobe Lightroom"),
    (b"Pixelmator", "Pixelmator"),
    (b"Affinity", "Affinity Photo"),
    (b"Paint.NET", "Paint.NET"),
    (b"Midjourney", "IA: Midjourney"),
    (b"Stable Diffusion", "IA: Stable Diffusion"),
    (b"ComfyUI", "IA: ComfyUI"),
    (b"AUTOMATIC1111", "IA: Stable Diffusion WebUI"),
    (b"DALL-E", "IA: DALL-E"),
    (b"C2PA", "Content Credentials (C2PA)"),
    (b"Lavc", "FFmpeg / Lavc frame"),
    (b"WhatsApp", "WhatsApp (recompresión)"),
]


def _img_to_b64_png(im: Image.Image, max_side: int = 720) -> str:
    w, h = im.size
    if max(w, h) > max_side:
        scale = max_side / max(w, h)
        im = im.resize((max(1, int(w * scale)), max(1, int(h * scale))), Image.LANCZOS)
    buf = io.BytesIO()
    im.save(buf, format="PNG", optimize=True)
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def _ela_analysis(im_rgb: Image.Image, quality: int = 90, scale: int = 18) -> dict[str, Any]:
    buf = io.BytesIO()
    im_rgb.save(buf, format="JPEG", quality=quality)
    buf.seek(0)
    recomp = Image.open(buf).convert("RGB")

    a = np.asarray(im_rgb, dtype=np.int16)
    b = np.asarray(recomp, dtype=np.int16)
    diff = np.abs(a - b).astype(np.float32)

    mean_err = float(diff.mean())
    max_err = float(diff.max())

    # Mapa de calor amplificado
    amp = np.clip(diff * scale, 0, 255).astype(np.uint8)
    # Mejora visual tipo heatmap cálido sobre canal de intensidad máxima por píxel
    mag = amp.max(axis=2)
    heat = np.zeros_like(amp)
    heat[:, :, 0] = np.clip(mag * 1.4, 0, 255).astype(np.uint8)
    heat[:, :, 1] = np.clip((mag.astype(np.int16) - 90) * 1.8, 0, 255).astype(np.uint8)
    heat[:, :, 2] = np.clip((mag.astype(np.int16) - 180) * 3.0, 0, 255).astype(np.uint8)
    ela_img = Image.fromarray(heat, mode="RGB")

    # Análisis por cuadrícula 8x8 para detectar zonas con error anómalamente alto
    h, w, _ = diff.shape
    gh, gw = max(1, h // 8), max(1, w // 8)
    grid_means = []
    hotspots = []
    for r in range(8):
        for c in range(8):
            patch = diff[r * gh : (r + 1) * gh, c * gw : (c + 1) * gw]
            if patch.size:
                m = float(patch.mean())
                grid_means.append(m)
                if mean_err > 0.5 and m > mean_err * 2.35 and m > 4.5:
                    hotspots.append({"row": r + 1, "col": c + 1, "error": round(m, 2)})

    std_grid = float(np.std(grid_means)) if grid_means else 0.0
    if len(hotspots) >= 3 or (mean_err > 1.0 and max_err > 48 and std_grid > 3.2):
        verdict = "Sospechosa: zonas con compresión marcadamente distinta (posible edición o texto pegado)"
        risk = "alto"
    elif len(hotspots) >= 1 or std_grid > 1.8:
        verdict = "Moderada: ligeras diferencias de compresión local (puede ser edición puntual o bordes de alto contraste)"
        risk = "medio"
    else:
        verdict = "Uniforme: niveles de compresión consistentes en toda la imagen"
        risk = "bajo"

    return {
        "image": _img_to_b64_png(ela_img),
        "quality": quality,
        "mean_error": round(mean_err, 2),
        "max_error": round(max_err, 2),
        "grid_std": round(std_grid, 2),
        "hotspots": hotspots[:12],
        "risk": risk,
        "verdict": verdict,
    }


def _noise_analysis(im_rgb: Image.Image) -> dict[str, Any]:
    gray = im_rgb.convert("L")
    blurred = gray.filter(ImageFilter.BoxBlur(2))
    g = np.asarray(gray, dtype=np.float32)
    b = np.asarray(blurred, dtype=np.float32)
    residual = np.abs(g - b)

    # Normalización robusta con percentil 98 para visualización clara
    p98 = float(np.percentile(residual, 98)) or 1.0
    norm = np.clip((residual / p98) * 255.0, 0, 255).astype(np.uint8)
    noise_im = Image.fromarray(norm, mode="L").convert("RGB")

    # Varianza por bloques 8x8 para detectar empalmes de distinta cámara/sensor
    h, w = residual.shape
    bh, bw = max(1, h // 8), max(1, w // 8)
    stds = []
    for r in range(8):
        for c in range(8):
            patch = residual[r * bh : (r + 1) * bh, c * bw : (c + 1) * bw]
            if patch.size:
                stds.append(float(patch.std()))
    med_std = float(np.median(stds)) if stds else 0.0
    max_std = max(stds) if stds else 0.0
    ratio = round(max_std / max(med_std, 0.25), 2)

    return {
        "image": _img_to_b64_png(noise_im),
        "median_noise": round(med_std, 2),
        "max_block_noise": round(max_std, 2),
        "anomaly_ratio": ratio,
        "note": "Un ratio alto (>4.5) suele indicar recortes pegados con distinto ruido de sensor o zonas suavizadas artificialmente.",
    }


def _clone_detection(im_rgb: Image.Image) -> dict[str, Any]:
    """Detección Copy-Move por bloques 16x16 normalizados y clustering por vector de desplazamiento (dx, dy)."""
    w0, h0 = im_rgb.size
    max_side = 440
    scale = min(1.0, max_side / max(w0, h0))
    w, h = max(32, int(w0 * scale)), max(32, int(h0 * scale))
    small = im_rgb.resize((w, h), Image.LANCZOS)
    gray = np.asarray(small.convert("L"), dtype=np.float32)

    bsize = 16
    stride = 8
    feats = []
    coords = []
    for y in range(0, h - bsize + 1, stride):
        for x in range(0, w - bsize + 1, stride):
            patch = gray[y : y + bsize, x : x + bsize]
            std = float(patch.std())
            if std < 14.0:  # descartar cielos, fondos lisos y bloques planos
                continue
            # Submuestreo 4x4 (16 valores) normalizado por media y desviación + cuantizado
            sub = patch.reshape(4, 4, 4, 4).mean(axis=(1, 3))
            q = np.round(((sub - sub.mean()) / (std + 1e-5)) * 4.0).astype(np.int8).flatten()
            feats.append(tuple(int(v) for v in q))
            coords.append((x, y))

    if len(feats) < 4:
        return {"image": _img_to_b64_png(small), "clusters": 0, "matched_blocks": 0, "verdict": "Sin bloques suficientes con textura para detectar clonado."}

    # Orden lexicográfico para encontrar pares casi idénticos en O(N log N)
    order = sorted(range(len(feats)), key=lambda i: feats[i])
    shift_bins: dict[tuple[int, int], list[tuple[tuple[int, int], tuple[int, int]]]] = defaultdict(list)

    window = 6
    for idx in range(len(order)):
        i = order[idx]
        fi = feats[i]
        xi, yi = coords[i]
        for k in range(1, window + 1):
            if idx + k >= len(order):
                break
            j = order[idx + k]
            fj = feats[j]
            # Distancia L1 sobre vector cuantizado
            l1 = sum(abs(a - b) for a, b in zip(fi, fj))
            if l1 > 6:
                continue
            xj, yj = coords[j]
            dist = math.hypot(xj - xi, yj - yi)
            if dist < 28:
                continue
            # Normalizar dirección del vector (dx, dy)
            dx, dy = xj - xi, yj - yi
            if dx < 0 or (dx == 0 and dy < 0):
                dx, dy = -dx, -dy
                p1, p2 = (xj, yj), (xi, yi)
            else:
                p1, p2 = (xi, yi), (xj, yj)
            # Agrupar en buckets de ±4px
            key = (round(dx / 4) * 4, round(dy / 4) * 4)
            shift_bins[key].append((p1, p2))

    # Sólo clusters con >= 3 bloques desplazados exactamente igual cuentan como copy-move real
    strong_clusters = [(k, v) for k, v in shift_bins.items() if len(v) >= 3]
    strong_clusters.sort(key=lambda item: -len(item[1]))

    overlay = small.copy()
    draw = ImageDraw.Draw(overlay)
    total_blocks = 0
    for shift, pairs in strong_clusters[:6]:
        total_blocks += len(pairs)
        for (x1, y1), (x2, y2) in pairs[:25]:
            draw.rectangle([x1, y1, x1 + bsize, y1 + bsize], outline=(255, 65, 54), width=2)
            draw.rectangle([x2, y2, x2 + bsize, y2 + bsize], outline=(255, 195, 0), width=2)
            draw.line([x1 + 8, y1 + 8, x2 + 8, y2 + 8], fill=(255, 122, 26), width=1)

    if strong_clusters:
        verdict = f"Alerta: {len(strong_clusters)} región(es) clonadas detectadas ({total_blocks} bloques con desplazamiento idéntico)"
    else:
        verdict = "Sin clonaciones copy-move evidentes"

    return {
        "image": _img_to_b64_png(overlay),
        "clusters": len(strong_clusters),
        "matched_blocks": total_blocks,
        "top_shifts": [{"dx": k[0], "dy": k[1], "blocks": len(v)} for k, v in strong_clusters[:5]],
        "verdict": verdict,
    }


def _luminance_gradient(im_rgb: Image.Image) -> str:
    gray = np.asarray(im_rgb.convert("L"), dtype=np.float32)
    gx = np.zeros_like(gray)
    gy = np.zeros_like(gray)
    gx[:, 1:-1] = gray[:, 2:] - gray[:, :-2]
    gy[1:-1, :] = gray[2:, :] - gray[:-2, :]
    # Codificar dirección (R=gx, G=gy, B=magnitud) para inspeccionar coherencia de iluminación
    r = np.clip(gx * 2.5 + 128, 0, 255).astype(np.uint8)
    g = np.clip(gy * 2.5 + 128, 0, 255).astype(np.uint8)
    mag = np.clip(np.hypot(gx, gy) * 1.5, 0, 255).astype(np.uint8)
    out = Image.fromarray(np.stack([r, g, mag], axis=2), mode="RGB")
    return _img_to_b64_png(out)


def _binary_and_stego(data: bytes, im: Image.Image) -> dict[str, Any]:
    findings: list[str] = []
    software: list[str] = []
    for sig, label in SOFTWARE_SIGNATURES:
        if sig in data and label not in software:
            software.append(label)

    # Detección de bytes anexados tras EOF real (JPEG FF D9 / PNG IEND)
    trailing_bytes = 0
    trailing_preview = ""
    embedded_magic: list[str] = []
    tail = b""

    if data.startswith(b"\xff\xd8"):
        eoi = data.rfind(b"\xff\xd9")
        if eoi != -1 and eoi + 2 < len(data):
            tail = data[eoi + 2 :]
            trailing_bytes = len(tail)
    elif data.startswith(b"\x89PNG\r\n\x1a\n"):
        iend = data.find(b"IEND")
        if iend != -1 and iend + 8 < len(data):
            tail = data[iend + 8 :]
            trailing_bytes = len(tail)

    if trailing_bytes > 0:
        findings.append(f"Datos ocultos anexados al final del archivo: {trailing_bytes} bytes tras EOF")
        for magic, kind in ((b"PK\x03\x04", "Archivo ZIP"), (b"%PDF", "Documento PDF"), (b"\xff\xd8\xff", "JPEG embebido"), (b"\x89PNG", "PNG embebido"), (b"Rar!", "Archivo RAR")):
            if magic in tail:
                embedded_magic.append(kind)
        strs = re.findall(rb"[ -~]{5,120}", tail[:4096])
        trailing_preview = " | ".join(s.decode("ascii", "ignore") for s in strs[:10])

    # Chunks PNG / metadatos texto / XMP
    png_texts: dict[str, str] = {}
    if isinstance(im.info, dict):
        for k, v in im.info.items():
            if isinstance(v, (str, bytes)) and k.lower() not in ("icc_profile", "exif"):
                val = v.decode("utf-8", "ignore") if isinstance(v, bytes) else v
                if val.strip():
                    png_texts[str(k)] = val[:400]

    # XMP embebido en crudo
    xmp_tools: list[str] = []
    m_xmp = re.search(rb"<x:xmpmeta.*?</x:xmpmeta>", data, re.S)
    if m_xmp:
        xmp_txt = m_xmp.group(0).decode("utf-8", "ignore")
        for tag in ("CreatorTool", "SoftwareAgent", "HistorySoftwareAgent", "ModifyDate", "CreateDate"):
            for hit in re.findall(rf"{tag}[^>]*>([^<]+)<|{tag}=\"([^\"]+)\"", xmp_txt):
                val = (hit[0] or hit[1]).strip()
                if val:
                    xmp_tools.append(f"{tag}: {val}")

    # Entropía LSB en canal rojo (estego LSB simple tiende a 1.000 exacto)
    arr = np.asarray(im.convert("RGB"), dtype=np.uint8)
    lsb = (arr[:, :, 0] & 1).flatten()
    p1 = float(lsb.mean())
    p0 = 1.0 - p1
    lsb_entropy = 0.0
    if 0 < p1 < 1:
        lsb_entropy = -(p1 * math.log2(p1) + p0 * math.log2(p0))
    if abs(p1 - 0.5) < 0.002 and lsb.size > 50000 and data.startswith(b"\x89PNG"):
        findings.append("Distribución LSB sospechosamente uniforme (50.0% ±0.2% en PNG — posible esteganografía LSB)")

    # Tablas de cuantización JPEG (si existen)
    dqt_count = len(im.quantization) if hasattr(im, "quantization") and im.quantization else 0

    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "format": im.format or "Desconocido",
        "dimensions": f"{im.size[0]}×{im.size[1]}",
        "software_markers": software,
        "xmp_history": xmp_tools[:12],
        "text_chunks": png_texts,
        "jpeg_dqt_tables": dqt_count,
        "trailing_bytes": trailing_bytes,
        "embedded_files": embedded_magic,
        "trailing_strings": trailing_preview,
        "lsb_ratio_ones": round(p1, 4),
        "lsb_entropy": round(lsb_entropy, 4),
        "findings": findings,
    }


def analyze_image_forensics(data: bytes, filename: str = "imagen", ela_quality: int = 90) -> dict[str, Any]:
    im = Image.open(io.BytesIO(data))
    im.seek(0)
    im_rgb = im.convert("RGB")

    # Limitar resolución de análisis a 1600px para rapidez (<1s) manteniendo precisión
    w, h = im_rgb.size
    if max(w, h) > 1600:
        s = 1600 / max(w, h)
        work = im_rgb.resize((int(w * s), int(h * s)), Image.LANCZOS)
    else:
        work = im_rgb

    ela = _ela_analysis(work, quality=max(50, min(98, int(ela_quality))))
    noise = _noise_analysis(work)
    clone = _clone_detection(work)
    grad = _luminance_gradient(work)
    binary = _binary_and_stego(data, im)

    # Resumen global de alertas
    alerts: list[str] = []
    if ela["risk"] == "alto":
        alerts.append(ela["verdict"])
    if clone["clusters"] > 0:
        alerts.append(clone["verdict"])
    if noise["anomaly_ratio"] > 4.5:
        alerts.append(f"Ruido heterogéneo entre bloques (ratio {noise['anomaly_ratio']})")
    alerts.extend(binary["findings"])
    for sw in binary["software_markers"]:
        if any(k in sw for k in ("Photoshop", "GIMP", "Canva", "Photopea", "IA:")):
            alerts.append(f"Firma de edición/generación detectada: {sw}")

    return {
        "filename": filename,
        "original_preview": _img_to_b64_png(work, max_side=560),
        "ela": ela,
        "noise": noise,
        "clone": clone,
        "luminance_gradient": grad,
        "binary": binary,
        "alerts": alerts,
    }
