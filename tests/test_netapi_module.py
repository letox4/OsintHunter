import asyncio
import unittest

from app.modules.base import Skip
from app.modules.web import NetApiCompromised


class FakeCtx:
    def __init__(self, etype, value, status=200, data=None, key=None):
        self.entity = {"type": etype, "value": value}
        self.value = value
        self._answer = (status, data)
        self._key = key
        self.calls = []
        self.enriched = None
        self.message = ""

    def key(self, name):
        return self._key if name == "netapi" else None

    async def get_json(self, url, **kw):
        self.calls.append((url, kw))
        return self._answer

    def enrich(self, attrs, eid=None, replace=False):
        self.enriched = attrs


def run(ctx):
    asyncio.run(NetApiCompromised().run(ctx))
    return ctx


LISTED_IP = {
    "value": "100.0.0.7", "type": "ip", "listed_now": True, "listed_ever": True,
    "matched_value": "100.0.0.7", "first_seen": "2026-11-21", "last_seen": "2026-12-09 03:23:23 UTC",
    "block_reason": "NetAPI network sensors: web exploit", "threat_type": None,
    "lists": {"page": "https://netapi.com/compromised-ips/"},
}


class NetApiModuleTests(unittest.TestCase):
    def test_listed_ip(self):
        ctx = run(FakeCtx("ip", "100.0.0.7", data=LISTED_IP))
        url, kw = ctx.calls[0]
        self.assertEqual(url, "https://netapi.com/api-json/")
        self.assertEqual(kw["params"], {"method": "compromised-check", "value": "100.0.0.7"})
        self.assertEqual(kw["headers"], {})
        self.assertEqual(ctx.enriched["NetAPI: en la lista"], "Ahora")
        self.assertEqual(ctx.enriched["NetAPI: motivo"], "NetAPI network sensors: web exploit")
        self.assertIsNone(ctx.enriched["NetAPI: coincide con"])
        self.assertEqual(ctx.enriched["_links"], [["NetAPI", "https://netapi.com/compromised-ips/"]])

    def test_url_sends_only_the_host_and_shows_the_parent(self):
        data = {"listed_now": True, "listed_ever": True, "matched_value": "phish.example",
                "block_reason": "hole.cert.pl", "lists": {"page": "https://netapi.com/compromised-urls/"}}
        ctx = run(FakeCtx("url", "https://Login.Phish.Example/reset?token=s3cr3t", data=data))
        self.assertEqual(ctx.calls[0][1]["params"]["value"], "login.phish.example")
        self.assertNotIn("s3cr3t", str(ctx.calls))
        self.assertEqual(ctx.enriched["NetAPI: coincide con"], "phish.example")

    def test_key_is_sent_when_set(self):
        ctx = run(FakeCtx("domain", "phish.example", data={"listed_now": False, "listed_ever": False}, key="k1"))
        self.assertEqual(ctx.calls[0][1]["headers"], {"Authorization": "Bearer k1"})

    def test_past_and_unlisted(self):
        past = run(FakeCtx("ip", "100.0.0.8", data={"listed_now": False, "listed_ever": True}))
        self.assertEqual(past.enriched["NetAPI: en la lista"], "Antes")
        none = run(FakeCtx("ip", "100.0.0.9", data={"listed_now": False, "listed_ever": False}))
        self.assertIsNone(none.enriched)
        self.assertEqual(none.message, "No figura en las listas de NetAPI")

    def test_errors(self):
        with self.assertRaises(Skip):
            run(FakeCtx("ip", "100.0.0.7", status=429, data={}))
        bad = run(FakeCtx("ip", "100.0.0.7", status=500, data=None))
        self.assertIsNone(bad.enriched)
        self.assertEqual(bad.message, "NetAPI respondió 500")
        odd = run(FakeCtx("ip", "100.0.0.7", data={"error": "x"}))
        self.assertIsNone(odd.enriched)

    def test_private_ip_and_url_without_host_are_not_sent(self):
        for etype, value in (("ip", "192.168.1.10"), ("url", "https:///x")):
            ctx = FakeCtx(etype, value, data=LISTED_IP)
            with self.assertRaises(Skip):
                run(ctx)
            self.assertEqual(ctx.calls, [])


if __name__ == "__main__":
    unittest.main()
