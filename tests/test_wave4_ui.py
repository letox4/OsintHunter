import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent


class Wave4UiTests(unittest.TestCase):
    def test_playwright_ui_and_screenshots(self):
        try:
            from playwright.sync_api import sync_playwright  # type: ignore
        except ImportError:
            self.skipTest("playwright no está instalado en este entorno")

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            env = os.environ.copy()
            env["OSINT_DATA_DIR"] = td
            proc = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
                cwd=str(ROOT),
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                for _ in range(30):
                    try:
                        r = httpx.get(f"http://127.0.0.1:{port}/api/meta", timeout=2.0)
                        if r.status_code == 200:
                            break
                    except Exception:
                        time.sleep(0.3)

                shot_dir = Path(td) / "shots"
                shot_dir.mkdir(parents=True, exist_ok=True)
                page_errors = []
                console_errors = []

                with sync_playwright() as p:
                    browser = None
                    last_exc = None
                    for kwargs in ({"headless": True}, {"headless": True, "channel": "msedge"}, {"headless": True, "channel": "chrome"}):
                        try:
                            browser = p.chromium.launch(**kwargs)
                            break
                        except Exception as exc:
                            last_exc = exc
                    if browser is None:
                        self.skipTest(f"Navegador Playwright no disponible: {last_exc}")
                    page = browser.new_page(viewport={"width": 1440, "height": 900})
                    page.on("pageerror", lambda err: page_errors.append(str(err)))
                    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)

                    page.goto(f"http://127.0.0.1:{port}/", wait_until="domcontentloaded")
                    page.wait_for_timeout(800)

                    # Screenshot 1440x900
                    page.screenshot(path=str(shot_dir / "ui_1440.png"))

                    # Exercise 3 dropdowns
                    for trig in page.locator(".menu-trigger").all():
                        trig.click()
                        page.wait_for_timeout(100)

                    # Exercise all 6 calm nav-rail spaces + sub-pills + 7 Lab tabs
                    for view in ("list", "map", "global", "lab", "ai", "graph"):
                        page.locator(f'#navRail .rail-btn[data-view="{view}"]').click()
                        page.wait_for_timeout(120)
                        if view == "lab":
                            for ltab in ("dossier", "ids", "img", "doc", "geoint", "intel", "opsec"):
                                page.locator(f'#labTabs [data-ltab="{ltab}"]').click()
                                page.wait_for_timeout(80)

                    # Open Settings and switch tabs
                    page.locator("#settingsBtn").click()
                    page.wait_for_timeout(150)
                    for stab in ("net", "ai", "alerts", "keys", "general"):
                        page.locator(f'#settingsTabs .dlg-tab[data-stab="{stab}"]').click()
                        page.wait_for_timeout(80)
                    page.keyboard.press("Escape")

                    # Open Ctrl+K
                    page.keyboard.press("Control+k")
                    page.wait_for_timeout(150)
                    page.keyboard.press("Escape")

                    # Screenshot 1080x800
                    page.set_viewport_size({"width": 1080, "height": 800})
                    page.wait_for_timeout(300)
                    page.screenshot(path=str(shot_dir / "ui_1080.png"))

                    browser.close()

                self.assertEqual(page_errors, [], f"Page errors: {page_errors}")
                self.assertEqual(console_errors, [], f"Console errors: {console_errors}")
            finally:
                proc.terminate()
                proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
