# SPDX-License-Identifier: MIT
"""Recipe tests (offline, no network, no secrets):

- the free developer key goes only into the Authorization header of the SafeToCall call,
  and never into repr(), decision_record() or send_record();
- the 28 psch/0.1 conformance vectors (integrations/pre-send-guard/vectors/vectors.json) through
  review_and_cosign with the real check_contract and a stubbed transport: allow -> sign,
  ask_human / block -> refuse (a co-signer has nobody to ask);
- stop / caution / no_flags_found / timeout / partial answers;
- send_record() is a safetocall-send/0.1 record.

Run from the recipe folder:  python -m unittest discover -s tests -v
"""
import json
import os
import sys
import time
import unittest
from unittest import mock

import requests
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import guard  # noqa: E402
from guard import (GuardPolicy, SafeToCallAnswer, decision_record,  # noqa: E402
                   review_and_cosign, send_record)

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "..", "..", "pre-send-guard", "vectors", "vectors.json")
WALLET_URL = "https://api.privy.io/v1/wallets/testwallet0/rpc"
TEST_KEY = "stc_free_" + "T" * 43          # test value, not a real key
TARGET = "0x2222222222222222222222222222222222222222"
NC = ["business logic (this is not an audit)"]
GUARD_KEY = ec.generate_private_key(ec.SECP256R1())


def privy_request(tx):
    t = {"value": "0x0", "data": "0x", "type": 2, "nonce": 0, "gas_limit": 100000,
         "max_fee_per_gas": 100000000, "max_priority_fee_per_gas": 1000000}
    t.update(tx)
    return {"method": "POST", "url": WALLET_URL,
            "body": {"method": "eth_signTransaction", "params": {"transaction": t}},
            "headers": {"privy-app-id": "test-app",
                        "privy-request-expiry": str(int(time.time() * 1000) + 300_000)}}


class FakeResponse:
    def __init__(self, answer, status=200):
        self.status_code = status
        self.headers = {"content-type": "application/json"}
        self.text = json.dumps({"jsonrpc": "2.0", "id": 1,
                                "result": {"content": [{"type": "text", "text": json.dumps(answer)}]}})

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


def transport(table):
    """A stand-in for requests.post: answers from a table keyed by lower-case address."""
    seen = []

    def post(url, json=None, timeout=None, headers=None):  # noqa: A002 (requests' own name)
        seen.append({"url": url, "json": json, "headers": dict(headers or {})})
        addr = json["params"]["arguments"]["address"].lower()
        spec = table.get(addr) or table.get("*")
        if spec is None:
            raise requests.ConnectionError("no stub")
        if spec.get("delay_ms") and spec["delay_ms"] / 1000 > timeout:
            raise requests.Timeout("stub: slower than the timeout")
        if spec.get("timeout"):
            raise requests.Timeout("stub timeout")
        if spec.get("error"):
            if spec["error"] == "rate_limited":
                return FakeResponse({"error": "rate limited"}, status=429)
            raise requests.ConnectionError(spec["error"])
        return FakeResponse(spec["answer"])
    return post, seen


class FreeKey(unittest.TestCase):
    def run_with(self, table, policy, tx):
        post, seen = transport(table)
        with mock.patch.object(guard.requests, "post", post):
            d = review_and_cosign(privy_request(tx), GUARD_KEY, policy)
        return d, seen

    def test_key_in_authorization_header_only(self):
        answer = {"verdict": "no_flags_found", "reason": "x", "not_checked": NC}
        d, seen = self.run_with({"*": {"answer": answer}}, GuardPolicy(api_key=TEST_KEY),
                                {"to": TARGET, "chain_id": 8453})
        self.assertTrue(d.sign, d.reason)
        self.assertEqual(seen[0]["headers"]["authorization"], f"Bearer {TEST_KEY}")
        self.assertEqual(seen[0]["headers"]["user-agent"], "safetocall-recipe-privy/0.1.0 (recipe safetocall)")
        self.assertEqual(seen[0]["json"]["params"]["arguments"], {"chain_id": 8453, "address": TARGET})
        self.assertNotIn(TEST_KEY, repr(GuardPolicy(api_key=TEST_KEY)))
        self.assertNotIn(TEST_KEY, json.dumps(decision_record(d)))
        self.assertNotIn(TEST_KEY, json.dumps(send_record(d, privy_request({"to": TARGET, "chain_id": 8453}))))

    def test_key_from_environment_and_no_key(self):
        answer = {"verdict": "no_flags_found", "reason": "x", "not_checked": NC}
        with mock.patch.dict(os.environ, {"SAFETOCALL_API_KEY": TEST_KEY}):
            _, seen = self.run_with({"*": {"answer": answer}}, GuardPolicy(), {"to": TARGET, "chain_id": 8453})
        self.assertEqual(seen[0]["headers"]["authorization"], f"Bearer {TEST_KEY}")
        with mock.patch.dict(os.environ, {}, clear=True):
            _, seen = self.run_with({"*": {"answer": answer}}, GuardPolicy(), {"to": TARGET, "chain_id": 8453})
        self.assertNotIn("authorization", seen[0]["headers"])

    def test_malformed_key_refuses_without_echo(self):
        d, seen = self.run_with({"*": {"answer": {}}}, GuardPolicy(api_key="sk_wrong_secret_value"),
                                {"to": TARGET, "chain_id": 8453})
        self.assertFalse(d.sign)
        self.assertEqual(seen, [])
        self.assertNotIn("sk_wrong_secret_value", d.reason)


class Rules(unittest.TestCase):
    """stop / caution / no_flags_found / timeout / partial, default policy (refuse caution)."""

    def decide(self, spec, policy=None):
        post, _ = transport({TARGET: spec})
        with mock.patch.object(guard.requests, "post", post), mock.patch.object(guard.time, "sleep", lambda s: None):
            return review_and_cosign(privy_request({"to": TARGET, "chain_id": 8453}), GUARD_KEY,
                                     policy or GuardPolicy(api_key=TEST_KEY))

    def test_stop_refuses(self):
        d = self.decide({"answer": {"verdict": "stop", "reason": "upgraded < 24 h", "not_checked": NC}})
        self.assertFalse(d.sign)
        self.assertEqual(send_record(d)["situation"], "stop")

    def test_caution_refuses_by_default_signs_when_set(self):
        a = {"answer": {"verdict": "caution", "reason": "single key", "not_checked": NC}}
        d = self.decide(a)
        self.assertFalse(d.sign)
        self.assertEqual(send_record(d)["rule"], "sign_on_caution=False")
        d = self.decide(a, GuardPolicy(api_key=TEST_KEY, sign_on_caution=True))
        self.assertTrue(d.sign)
        self.assertEqual(send_record(d)["action"], "send")

    def test_no_flags_signs(self):
        d = self.decide({"answer": {"verdict": "no_flags_found", "reason": "x", "not_checked": NC}})
        self.assertTrue(d.sign)
        r = send_record(d, privy_request({"to": TARGET, "chain_id": 8453}))
        self.assertEqual((r["schema"], r["situation"], r["action"], r["chain_id"], r["to"]),
                         ("safetocall-send/0.1", "no_flags_found", "send", 8453, TARGET))
        self.assertEqual(r["not_checked"], NC)

    def test_timeout_rate_limit_and_partial_refuse(self):
        for spec in ({"timeout": True}, {"error": "rate_limited"}, {"error": "network"},
                     {"answer": {"verdict": "no_flags_found", "reason": "so far", "not_checked": NC,
                                 "complete": False, "pending": {"retry_after_s": 30}}},
                     {"answer": {"error": "the 100 free checks of today are used for this key"}}):
            d = self.decide(spec)
            self.assertFalse(d.sign, spec)
            r = send_record(d)
            self.assertEqual((r["situation"], r["rule"]), ("unverified", "fail closed"), spec)
            self.assertTrue(r["not_checked"])
            if spec.get("answer", {}).get("complete") is False:
                self.assertTrue(all(v["complete"] is not True for v in r["verdicts"]), r["verdicts"])


@unittest.skipUnless(os.path.exists(VECTORS), "pre-send-guard vectors not next to recipes_1213")
class PschVectors(unittest.TestCase):
    def test_vectors(self):
        with open(VECTORS, encoding="utf-8") as f:
            doc = json.load(f)
        self.assertEqual(len(doc["vectors"]), 28)
        for v in doc["vectors"]:
            pol = v.get("policy", {})
            budget = pol.get("timeout_s", doc["default_policy"]["timeout_s"])
            policy = GuardPolicy(api_key=TEST_KEY, sign_on_caution=pol.get("on_caution") == "allow",
                                 max_wait_s=budget, request_timeout_s=budget)
            post, _ = transport(v["provider"])
            req = dict(v["request"])
            with mock.patch.object(guard.requests, "post", post), \
                    mock.patch.object(guard.time, "sleep", lambda s: None):
                d = review_and_cosign(privy_request(req), GUARD_KEY, policy)
            want = v["expect"]["decision"] == "allow"
            self.assertEqual(d.sign, want, f"{v['id']}: expected {'sign' if want else 'refuse'}: {d.reason}")


if __name__ == "__main__":
    unittest.main()
