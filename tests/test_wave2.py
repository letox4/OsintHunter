import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path


class Wave2Tests(unittest.TestCase):
    def setUp(self):
        from app.db import db
        self.db = db
        self.c1 = db.create_case("Wave2 Test Case 1")["id"]
        self.c2 = db.create_case("Wave2 Test Case 2")["id"]

    def tearDown(self):
        self.db.delete_case(self.c1)
        self.db.delete_case(self.c2)

    def test_db_v3_fts_history_meta_merge(self):
        self.assertGreaterEqual(self.db.schema_version(), 3)
        e1, created = self.db.upsert_entity(self.c1, "username", "alice_w2", {"Bio": "OSINT analyst in Santiago"})
        self.assertTrue(created)
        # Update to trigger history diff
        self.db.upsert_entity(self.c1, "username", "alice_w2", {"Bio": "Updated bio", "Role": "Lead"})
        hist = self.db.get_entity_history(self.c1, e1["id"])
        self.assertGreaterEqual(len(hist), 1)

        meta = self.db.set_entity_meta(self.c1, e1["id"], notes="VIP target", tags=["priority"], color="#ff7a1a")
        self.assertEqual(meta["notes"], "VIP target")
        self.assertIn(e1["id"], self.db.graph(self.c1)["meta"])

        res = self.db.global_search("alice_w2")
        self.assertTrue(any(r["entity_id"] == e1["id"] for r in res))

        e2, _ = self.db.upsert_entity(self.c2, "email", "bob_w2@example.com", {})
        merged = self.db.merge_cases(self.c1, self.c2)
        self.assertGreaterEqual(merged["entities"], 1)
        self.assertIsNotNone(self.db.get_entity(self.c1, e2["id"]))

    def test_graph_intel(self):
        from app.graph_intel import activity_heatmap, analyze_graph, compare_entities, shortest_path

        e1, _ = self.db.upsert_entity(self.c1, "person", "Alice W2", {"created_at": "2026-01-15T14:30:00Z"})
        e2, _ = self.db.upsert_entity(self.c1, "username", "alice_u", {"Bio": "Python OSINT developer"})
        e3, _ = self.db.upsert_entity(self.c1, "username", "alice_b", {"Bio": "Python OSINT researcher"})
        self.db.add_edge(self.c1, e1["id"], e2["id"], "usa", "test")
        self.db.add_edge(self.c1, e1["id"], e3["id"], "usa", "test")

        intel = analyze_graph(self.c1)
        self.assertEqual(intel["nodes"], 3)
        self.assertGreaterEqual(len(intel["communities"]), 1)

        sp = shortest_path(self.c1, e2["id"], e3["id"])
        self.assertTrue(sp["found"])
        self.assertEqual(len(sp["path"]), 3)

        hm = activity_heatmap(self.c1)
        self.assertEqual(hm["total_events"], 1)

        cmp = compare_entities(self.c1, e2["id"], e3["id"])
        self.assertGreater(cmp["bio_similarity"], 0.0)
        self.assertEqual(len(cmp["common_neighbors"]), 1)

    def test_ingest_eml_docx_zip(self):
        from app.ingest import ingest_file

        eml = (
            "From: sender@example.com\r\n"
            "To: receiver@example.com\r\n"
            "Subject: Test Wave 2\r\n"
            "Received: from mail.example.com (198.51.100.42)\r\n\r\n"
            "Contact me at ioc@example.org"
        ).encode("utf-8")
        res_eml = ingest_file(self.c1, "sample.eml", eml)
        self.assertEqual(res_eml["kind"], "eml")
        self.assertIn("198.51.100.42", res_eml["result"]["received_ips"])

        import docx  # type: ignore
        d = docx.Document()
        d.add_paragraph("Report for target@example.net and https://example.org/doc")
        buf = io.BytesIO()
        d.save(buf)
        res_doc = ingest_file(self.c1, "report.docx", buf.getvalue())
        self.assertEqual(res_doc["kind"], "document")
        self.assertGreaterEqual(res_doc["result"]["iocs"]["email"], 1)

        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("notes.txt", "zipped@example.com")
        res_zip = ingest_file(self.c1, "bundle.zip", zbuf.getvalue())
        self.assertEqual(res_zip["kind"], "zip")
        self.assertEqual(res_zip["files"], 1)

    def test_exports_all_formats(self):
        from app.exports import export_case_format

        self.db.upsert_entity(self.c1, "location", "Santiago", {"lat": -33.4489, "lon": -70.6693})
        for fmt in ("csv", "gexf", "kml", "geojson", "stix", "obsidian"):
            payload, media, fname = export_case_format(self.c1, fmt)
            self.assertGreater(len(payload), 10, f"Empty export for {fmt}")
            self.assertTrue(fname)

    def test_datasets_duckdb(self):
        from app.datasets import list_datasets, query_datasets

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "leaks_test.csv"
            p.write_text("email,username\nalice@example.com,alice_w2\nbob@example.com,bob_w2\n", encoding="utf-8")
            ds = list_datasets(Path(td))
            self.assertEqual(len(ds), 1)
            hits = query_datasets("alice_w2", base_dir=Path(td))
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["row"]["email"], "alice@example.com")

    def test_evidence_vault(self):
        from app.evidence import save_evidence, verify_evidence

        ev = save_evidence(self.c1, "username:alice_w2", "capture", "proof.txt", b"immutable evidence bytes")
        self.assertTrue(ev["sha256"])
        ver = verify_evidence(self.c1, ev["id"])
        self.assertTrue(ver["exists"])
        self.assertTrue(ver["valid"])


if __name__ == "__main__":
    unittest.main()
