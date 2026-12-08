import io
import os
import tempfile
import unittest
import zipfile

os.environ.setdefault("OSINT_DATA_DIR", tempfile.mkdtemp(prefix="osint_lab_test_"))

from PIL import Image, ImageDraw
from app.db import db
from app.forensics_img import analyze_image_forensics
from app.forensics_doc import diff_documents, inspect_document_forensics, stylometry_analyze
from app.geoint import chronolocate_solar, chronolocate_year_dates, solar_position
from app.intel_advanced import analyze_copresence, analyze_financial_csv, evaluate_ach, find_fuzzy_duplicates
from app.opsec import decrypt_case_vault, encrypt_case_vault, export_redacted_case, scan_case_with_rules


class LabForensicsTests(unittest.TestCase):
    def test_image_forensics_ela_clone_and_stego(self):
        im = Image.new("RGB", (320, 240), (40, 45, 50))
        d = ImageDraw.Draw(im)
        # Crear textura rica y clonarla exactamente a otro lugar (copy-move)
        for y in range(20, 84, 4):
            for x in range(20, 84, 4):
                c = ((x * 7 + y * 13) % 200) + 30
                d.rectangle([x, y, x + 3, y + 3], fill=(c, (c * 2) % 255, 180))
        patch = im.crop((20, 20, 84, 84))
        im.paste(patch, (180, 120))

        buf = io.BytesIO()
        im.save(buf, format="JPEG", quality=85)
        raw = buf.getvalue() + b"SECRET_PAYLOAD_AFTER_EOF_12345"

        res = analyze_image_forensics(raw, "evidence.jpg", ela_quality=90)
        self.assertTrue(res["ela"]["image"].startswith("data:image/png;base64,"))
        self.assertTrue(res["noise"]["image"].startswith("data:image/png;base64,"))
        self.assertTrue(res["luminance_gradient"].startswith("data:image/png;base64,"))
        self.assertGreater(res["clone"]["clusters"], 0)
        self.assertEqual(res["binary"]["trailing_bytes"], len(b"SECRET_PAYLOAD_AFTER_EOF_12345"))
        self.assertIn("SECRET_PAYLOAD_AFTER_EOF_12345", res["binary"]["trailing_strings"])

    def test_document_forensics_diff_and_stylometry(self):
        # DOCX con texto borrado en Tracked Changes y ruta local filtrada
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("docProps/core.xml", '<cp:coreProperties xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"><dc:creator>Juan</dc:creator><cp:lastModifiedBy>Pedro</cp:lastModifiedBy></cp:coreProperties>')
            zf.writestr("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:del w:author="Juan"><w:r><w:delText>MONTO ORIGINAL OCULTO 9999</w:delText></w:r></w:del></w:p></w:body></w:document>')
            zf.writestr("word/_rels/document.xml.rels", '<Relationships><Relationship Target="file:///C:\\Users\\juan_sospechoso\\Desktop\\secreto.docx"/></Relationships>')
        fdoc = inspect_document_forensics("contrato.docx", zbuf.getvalue())
        self.assertTrue(any("MONTO ORIGINAL OCULTO 9999" in x for x in fdoc["deleted_tracked_text"]))
        self.assertTrue(any("juan_sospechoso" in p for p in fdoc["leaked_paths"]))

        # Diff con cifras alteradas
        diff = diff_documents("v1.txt", b"Contrato por 1.500.000 pesos el 2026-01-10", "v2.txt", b"Contrato por 9.500.000 pesos el 2026-01-10")
        self.assertIn("1.500.000", diff["changed_numbers"]["only_in_a"])
        self.assertIn("9.500.000", diff["changed_numbers"]["only_in_b"])

        # Estilometría
        a_style = "Hola!! Como estas?? Yo siempre pienso que la verdad sale a la luz... pero bueno, hay que esperar porque todo llega cuando corresponde!! 😊"
        b_style = "En consecuencia, resulta pertinente señalar que los antecedentes técnicos permiten verificar la consistencia documental conforme a los criterios establecidos."
        unk = "Mira!! Yo creo que la verdad siempre sale a la luz... pero bueno, hay que tener paciencia porque todo llega!! 😊"
        st = stylometry_analyze(unk, [{"name": "Autor A", "text": a_style}, {"name": "Autor B", "text": b_style}])
        self.assertEqual(st["ranking"][0]["name"], "Autor A")

    def test_geoint_solar_chronolocation(self):
        import datetime as dt
        # Santiago, Chile a las 15:00 local (18:00 UTC) el 2026-11-20
        az, el = solar_position(-33.4489, -70.6693, dt.datetime(2026, 11, 20, 18, 0))
        self.assertGreater(el, 40.0)
        sh_az = (az + 180.0) % 360.0
        import math
        sh_ratio = 1.0 / math.tan(math.radians(el))
        res = chronolocate_solar(-33.4489, -70.6693, "2026-11-20", tz_offset=-3.0, shadow_azimuth=sh_az, shadow_ratio=sh_ratio)
        self.assertEqual(res["best_time_matches"][0]["local_time"], "15:00")
        yr = chronolocate_year_dates(-33.4489, -70.6693, "15:00", tz_offset=-3.0, shadow_azimuth=sh_az, shadow_ratio=sh_ratio, year=2026)
        self.assertGreater(len(yr["best_dates"]), 0)

    def test_ach_finint_fuzzy_and_copresence(self):
        # ACH
        ach = {
            "hypotheses": [{"id": "H1", "title": "Misma persona"}, {"id": "H2", "title": "Homónimo"}],
            "evidences": [
                {"id": "E1", "text": "Misma foto original", "credibility": 3},
                {"id": "E2", "text": "Mismo alias", "credibility": 1},
            ],
            "ratings": {"E1": {"H1": "++", "H2": "--"}, "E2": {"H1": "+", "H2": "+"}},
        }
        ev = evaluate_ach(ach)
        self.assertEqual(ev["leading_hypothesis"]["id"], "H1")
        self.assertEqual(ev["decisive_evidence"][0]["id"], "E1")

        # FININT CSV: ciclo + pitufeo + mula
        csv_data = (
            "origen,destino,monto,fecha\n"
            "Alfa,Beta,9500,2026-05-01\n"
            "Alfa,Beta,9400,2026-05-02\n"
            "Alfa,Beta,9600,2026-05-03\n"
            "Beta,Gamma,28000,2026-05-04\n"
            "Gamma,Alfa,27500,2026-05-05\n"
        )
        fin = analyze_financial_csv(csv_data, smurf_threshold=10000.0)
        self.assertGreaterEqual(fin["summary"]["cycles_found"], 1)
        self.assertGreaterEqual(fin["summary"]["smurfing_alerts"], 1)
        self.assertGreaterEqual(fin["summary"]["mule_candidates"], 1)

        # Fuzzy + Co-presencia en BD
        c = db.create_case("Intel Test Case")
        db.upsert_entity(c["id"], "organization", "Inversiones Los Robles SpA", {"Creada": "2026-06-10 10:00"})
        db.upsert_entity(c["id"], "organization", "Inversiones Los Roblez Ltda", {"Creada": "2026-06-10 14:00"})
        l1, _ = db.upsert_entity(c["id"], "location", "Valparaiso Centro", {"_lat": -33.0472, "_lon": -71.6127})
        l2, _ = db.upsert_entity(c["id"], "location", "Vina del Mar", {"_lat": -33.0245, "_lon": -71.5518})
        a1, _ = db.upsert_entity(c["id"], "account", "https://example.com/u1", {"Plataforma": "X", "Usuario": "u1"})
        a2, _ = db.upsert_entity(c["id"], "account", "https://example.com/u2", {"Plataforma": "IG", "Usuario": "u2"})
        db.add_edge(c["id"], a1["id"], l1["id"], "ubicado en", "test")
        db.add_edge(c["id"], a2["id"], l2["id"], "ubicado en", "test")

        fuz = find_fuzzy_duplicates(c["id"], threshold=0.75)
        self.assertGreaterEqual(fuz["total"], 1)
        cop = analyze_copresence(c["id"], window_hours=24, radius_km=20)
        self.assertGreaterEqual(len(cop["spatial_coincidences"]), 1)
        self.assertGreaterEqual(len(cop["temporal_coincidences"]), 1)

    def test_opsec_redact_vault_and_rules(self):
        c = db.create_case("Caso Secreto Juan")
        db.upsert_entity(c["id"], "person", "Juan Perez Soto", {"Nota": "Contacto juan@secreto.example"})
        db.upsert_entity(c["id"], "email", "juan@secreto.example", {})
        db.update_case(c["id"], notes="Transferencia urgente al Banco Patagonia")

        # Redaction
        red = export_redacted_case(c["id"])
        self.assertNotIn("juan@secreto.example", red["redacted_markdown"])
        self.assertIn("[EMAIL-1]", red["redacted_markdown"])

        # AES-256-GCM Vault
        blob, fname = encrypt_case_vault(c["id"], "ClaveMaestra2026!")
        self.assertTrue(fname.endswith(".osintenc"))
        with self.assertRaises(ValueError):
            decrypt_case_vault(blob, "ClaveIncorrecta")
        dec = decrypt_case_vault(blob, "ClaveMaestra2026!")
        self.assertIn("(descifrado)", dec["name"])

        # Custom Rules Engine
        rule = db.add_opsec_rule("Alerta Banco", "Banco Patagonia", kind="keyword", severity="alta")
        scan = scan_case_with_rules(c["id"])
        self.assertGreaterEqual(scan["total_hits"], 1)
        db.delete_opsec_rule(rule["id"])

    def test_carbon_id_decoder_and_dossier(self):
        from app.forensics_ids import decode_forensic_id
        from app.dossier import build_case_dossier

        # Discord Snowflake -> 2016-04-30
        d1 = decode_forensic_id("175928847299117063")
        self.assertTrue(any("Discord" in f["kind"] and "2016-04-30" in f.get("timestamp_utc", "") for f in d1["findings"]))

        # UUIDv1 -> MAC address extraction
        d2 = decode_forensic_id("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
        self.assertEqual(d2["findings"][0]["mac_address"], "00:c0:4f:d4:30:c8")

        # MongoDB ObjectId -> 2012-10-17
        d3 = decode_forensic_id("507f1f77bcf86cd799439011")
        self.assertIn("2012-10-17", d3["findings"][0]["timestamp_utc"])

        # Dossier con cadena de prueba
        c = db.create_case("Dossier Caso")
        u, _ = db.upsert_entity(c["id"], "username", "nyxaluna", {}, root=True)
        g, _ = db.upsert_entity(c["id"], "account", "https://github.com/nyxaluna", {"Plataforma": "GitHub", "Confianza": 85})
        ig, _ = db.upsert_entity(c["id"], "account", "https://instagram.com/nyxa.lun4", {"Plataforma": "Instagram", "Confianza": 92})
        db.add_edge(c["id"], u["id"], g["id"], "cuenta", "test")
        db.add_edge(c["id"], g["id"], ig["id"], "misma foto", "test")

        dos = build_case_dossier(c["id"])
        self.assertEqual(len(dos["confirmed_accounts"]), 2)
        ig_item = next(a for a in dos["confirmed_accounts"] if "Instagram" in a["label"])
        self.assertIn("──[misma foto]──▶", ig_item["chain"])


if __name__ == "__main__":
    unittest.main()
