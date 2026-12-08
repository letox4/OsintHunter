from __future__ import annotations

from typing import Any

from .config import DATA_DIR, settings
from .evidence import save_evidence


async def capture_url(case_id: int, entity_id: str, url: str) -> dict[str, Any]:
    try:
        from playwright.async_api import async_playwright  # type: ignore
    except ImportError:
        return {"ok": False, "error": "Playwright no instalado"}

    try:
        async with async_playwright() as p:
            if settings.get("playwright_profile"):
                prof_dir = DATA_DIR / "browser_profile"
                prof_dir.mkdir(parents=True, exist_ok=True)
                ctx = await p.chromium.launch_persistent_context(
                    str(prof_dir), headless=True, viewport={"width": 1280, "height": 800}
                )
                page = ctx.pages[0] if ctx.pages else await ctx.new_page()
                browser = None
            else:
                browser = await p.chromium.launch(headless=True)
                ctx = await browser.new_context(viewport={"width": 1280, "height": 800})
                page = await ctx.new_page()

            await page.goto(url, wait_until="domcontentloaded", timeout=25000)
            title = await page.title()
            png_bytes = await page.screenshot(full_page=False)
            html_str = await page.content()

            ev_png = save_evidence(case_id, entity_id, "screenshot", "capture.png", png_bytes, {"url": url, "title": title})
            ev_html = save_evidence(
                case_id, entity_id, "html", "capture.html", html_str.encode("utf-8"), {"url": url, "title": title}
            )

            await ctx.close()
            if browser:
                await browser.close()
            return {"ok": True, "title": title, "evidence": [ev_png, ev_html]}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


async def render_pdf(html: str) -> bytes | None:
    try:
        from playwright.async_api import async_playwright  # type: ignore
    except ImportError:
        return None
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            page = await browser.new_page()
            await page.set_content(html, wait_until="load")
            pdf_bytes = await page.pdf(format="A4", print_background=True)
            await browser.close()
            return pdf_bytes
    except Exception:
        return None
