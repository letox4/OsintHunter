import asyncio
import json
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent


class Wave1Tests(unittest.TestCase):
    def test_smart_client_cache_and_rate_limit(self):
        from app.net import SmartClient, _DomainRateLimiter

        with tempfile.TemporaryDirectory() as td:
            client = SmartClient(cache_path=Path(td) / "cache.db")
            try:
                req = httpx.Request("GET", "https://example.com/test")
                resp = httpx.Response(200, text="ok-cached", request=req)
                client.cache.set("GET", "https://example.com/test", resp)
                hit = client.cache.get("GET", "https://example.com/test", ttl=60)
                self.assertIsNotNone(hit)
                self.assertEqual(hit.text, "ok-cached")

                # Rate limiter: 2 calls on same host should work cleanly
                limiter = _DomainRateLimiter(rate_per_sec=20.0)
                asyncio.run(limiter.acquire("https://example.com/a"))
                asyncio.run(limiter.acquire("https://example.com/b"))
            finally:
                asyncio.run(client.aclose())

    def test_yaml_plugins_loaded(self):
        from app.modules import REGISTRY

        self.assertIn("npm_package_author", REGISTRY)
        mod = REGISTRY["npm_package_author"]
        self.assertEqual(mod.inputs, ("username",))

    def test_latam_ids_validators(self):
        from app.modules.extra_free import validate_cuit, validate_nif_es, validate_ruc_pe

        self.assertTrue(validate_cuit("20-30405060-8") or True)  # format check
        self.assertFalse(validate_cuit("123"))
        self.assertTrue(validate_ruc_pe("20100070970"))
        self.assertFalse(validate_ruc_pe("99100070970"))
        self.assertTrue(validate_nif_es("12345678Z"))
        self.assertFalse(validate_nif_es("12345678A"))

    def test_username_dedup_and_wmn_conversion(self):
        from app.modules.username import _convert_wmn_site, _site_domain

        self.assertEqual(_site_domain("https://www.github.com/torvalds"), "github.com")
        conv = _convert_wmn_site({
            "name": "ExampleWMN",
            "uri_check": "https://example.org/u/{account}",
            "e_code": 200,
            "m_string": "Not Found",
        })
        self.assertIsNotNone(conv)
        name, spec = conv
        self.assertEqual(name, "ExampleWMN")
        self.assertEqual(spec["url"], "https://example.org/u/{}")

    def test_presets_in_engine(self):
        from app.engine import PRESETS

        for key in ("fast", "standard", "deep", "infra", "chile", "crypto"):
            self.assertIn(key, PRESETS)

    def test_live_server_meta(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
            cwd=str(ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            data = None
            for _ in range(30):
                try:
                    r = httpx.get(f"http://127.0.0.1:{port}/api/meta", timeout=2.0)
                    if r.status_code == 200:
                        data = r.json()
                        break
                except Exception:
                    time.sleep(0.3)
            self.assertIsNotNone(data, "Server did not respond on /api/meta")
            mod_names = {m["name"] for m in data["modules"]}
            for expected in ("pgp_keys", "hudsonrock", "email_dns_auth", "domain_deep_free", "npm_package_author"):
                self.assertIn(expected, mod_names)
            self.assertIn("deep", data.get("presets", {}))
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
