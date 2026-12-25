import asyncio
import unittest

GENESIS = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"
BURN = "nano_1111111111111111111111111111111111111111111111111111hifc8npp"


class _Resp:
    def __init__(self, data, status=200):
        self._data = data
        self.status_code = status

    def json(self):
        return self._data


class _Http:
    def __init__(self, replies):
        self.replies = replies
        self.calls = []

    async def post(self, url, json=None, **kw):
        self.calls.append((url, json))
        return _Resp(self.replies[json["action"]])


class _Ctx:
    def __init__(self, replies):
        self.http = _Http(replies)
        self.enriched = {}
        self.added = []

    def enrich(self, attrs, eid=None, replace=False):
        self.enriched.update({k: v for k, v in attrs.items() if v not in (None, "", [], {})})

    def add(self, etype, value, attrs=None, rel="", pivot=True):
        self.added.append((etype, value, attrs, rel, pivot))


class NanoCryptoTests(unittest.TestCase):
    def test_nano_addresses_are_detected(self):
        from app.models import crypto_chain, detect_type

        for a in (GENESIS, BURN, "xrb_" + GENESIS[5:]):
            self.assertEqual(crypto_chain(a), "xno", a)
            self.assertEqual(detect_type(a), "crypto", a)
        # wrong length, a character outside the Nano alphabet (l, 0, 2, v) and a missing prefix are not Nano
        self.assertIsNone(crypto_chain(GENESIS[:-1]))
        self.assertIsNone(crypto_chain(GENESIS[:-1] + "l"))
        self.assertIsNone(crypto_chain(GENESIS[5:]))

    def test_raw_to_xno(self):
        from app.modules.misc import nano_raw_to_xno

        self.assertEqual(nano_raw_to_xno(10 ** 30), "1.000000")
        self.assertEqual(nano_raw_to_xno("325586539664609129644855132177"), "0.325586")
        self.assertEqual(nano_raw_to_xno(0), "0.000000")

    def test_wallet_module_reads_account_and_counterparties(self):
        from app.modules.misc import EXPLORERS, CryptoWallet

        other = "nano_1ipx847tk8o46pwxt5qjdbncjqcbwcc1rrmqnkztrfjy5k7z4imsrata9est"
        ctx = _Ctx({
            "account_info": {"balance": str(2 * 10 ** 30), "receivable": str(5 * 10 ** 29), "block_count": "44",
                             "representative": GENESIS, "modified_timestamp": "1598514077"},
            "account_history": {"history": [
                {"type": "send", "account": BURN}, {"type": "send", "account": other},
                {"type": "receive", "account": other}, {"type": "send", "account": GENESIS},
            ]},
        })
        asyncio.run(CryptoWallet()._xno(ctx, GENESIS))
        self.assertEqual(ctx.enriched["Saldo"], "2.000000 XNO")
        self.assertEqual(ctx.enriched["Pendiente de recibir"], "0.500000 XNO")
        self.assertEqual(ctx.enriched["Bloques"], "44")
        self.assertEqual(ctx.enriched["Última actividad"], "2020-08-27")
        self.assertEqual([a[1] for a in ctx.added], [other, BURN])  # sorted by count, own account skipped
        self.assertEqual(ctx.added[0][2]["_links"][0][1], EXPLORERS["xno"].format(other))
        self.assertEqual(ctx.http.calls[0][1]["action"], "account_info")

    def test_wallet_module_stops_on_rpc_error(self):
        from app.modules.misc import CryptoWallet

        ctx = _Ctx({"account_info": {"error": "Account not found"},
                    "account_balance": {"error": "Bad account number"}, "account_history": {}})
        asyncio.run(CryptoWallet()._xno(ctx, BURN))
        self.assertEqual(ctx.enriched, {})
        self.assertEqual([c[1]["action"] for c in ctx.http.calls], ["account_info", "account_balance"])

    def test_unopened_account_shows_xno_waiting_to_be_received(self):
        from app.modules.misc import CryptoWallet

        # account_info has no account yet; account_balance still reports what was sent to it (> 2^53 raw)
        ctx = _Ctx({"account_info": {"error": "Account not found"},
                    "account_balance": {"balance": "0", "receivable": "1234567890123456789012345678901"},
                    "account_history": {}})
        asyncio.run(CryptoWallet()._xno(ctx, BURN))
        self.assertEqual(ctx.enriched["Saldo"], "0.000000 XNO")
        self.assertEqual(ctx.enriched["Pendiente de recibir"], "1.234567 XNO")
        self.assertEqual([c[1]["action"] for c in ctx.http.calls], ["account_info", "account_balance"])


if __name__ == "__main__":
    unittest.main()
