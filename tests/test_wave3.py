import asyncio
import io
import json
import tempfile
import unittest
from pathlib import Path


class Wave3Tests(unittest.TestCase):
    def setUp(self):
        from app.db import db
        self.db = db
        self.cid = db.create_case("Wave3 Test Case")["id"]

    def tearDown(self):
        self.db.delete_case(self.cid)

    def test_local_ai_status(self):
        from app.local_ai import local_ai_status

        st = local_ai_status()
        for key in ("rapidocr", "faster_whisper", "playwright", "duckdb", "curl_cffi", "ollama", "tor", "cuda"):
            self.assertIn(key, st)

    def test_multi_hash_cropped_photo(self):
        from PIL import Image, ImageDraw
        from app.local_ai import compute_photo_hashes

        img = Image.new("RGB", (200, 200), (240, 240, 240))
        draw = ImageDraw.Draw(img)
        draw.rectangle([50, 50, 150, 150], fill=(30, 80, 160))
        b1 = io.BytesIO()
        img.save(b1, format="PNG")
        h1 = compute_photo_hashes(b1.getvalue())

        cropped = img.crop((10, 10, 190, 190))
        b2 = io.BytesIO()
        cropped.save(b2, format="PNG")
        h2 = compute_photo_hashes(b2.getvalue())

        self.assertEqual(len(h1["dhash"]), 16)
        self.assertEqual(len(h1["phash"]), 16)
        self.assertEqual(len(h1["center_dhash"]), 16)
        self.assertEqual(len(h2["center_dhash"]), 16)

    def test_rapidocr_on_generated_png(self):
        from PIL import Image, ImageDraw
        from app.local_ai import extract_text_ocr

        img = Image.new("RGB", (400, 100), (255, 255, 255))
        draw = ImageDraw.Draw(img)
        draw.text((20, 40), "Contact: ocrtest@example.com", fill=(0, 0, 0))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        txt = extract_text_ocr(buf.getvalue())
        self.assertIsInstance(txt, str)

    def test_ai_suggest_and_ner(self):
        from app.local_ai import ai_ner, ai_suggest

        self.db.upsert_entity(self.cid, "username", "w3_user", {"Bio": "Reach me at juan [at] ejemplo [dot] com"})
        sug = asyncio.run(ai_suggest(self.cid))
        self.assertGreaterEqual(len(sug["suggestions"]), 1)

        ner = asyncio.run(ai_ner(self.cid, apply=True))
        self.assertTrue(any(e["email"] == "juan@ejemplo.com" for e in ner["obfuscated_emails"]))

    def test_watchlist_crud(self):
        wl = self.db.upsert_watchlist(self.cid, interval_hours=12.0, enabled=True)
        self.assertEqual(wl["case_id"], self.cid)
        self.assertEqual(wl["enabled"], 1)
        self.db.delete_watchlist(self.cid)
        self.assertIsNone(self.db.get_watchlist(self.cid))

    def test_cli_search_and_export(self):
        from app.cli import main as cli_main

        self.db.upsert_entity(self.cid, "username", "cli_target_w3", {})
        self.assertEqual(cli_main(["search", "cli_target_w3"]), 0)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out.csv"
            self.assertEqual(cli_main(["export", str(self.cid), "csv", "--out", str(out)]), 0)
            self.assertTrue(out.exists())

    def test_mcp_server(self):
        from app.mcp_server import handle_request

        r1 = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertIn("protocolVersion", r1["result"])

        r2 = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        names = {t["name"] for t in r2["result"]["tools"]}
        self.assertIn("osint_list_cases", names)

        r3 = handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "osint_list_cases", "arguments": {}}})
        cases = json.loads(r3["result"]["content"][0]["text"])
        self.assertIsInstance(cases, list)


if __name__ == "__main__":
    unittest.main()
