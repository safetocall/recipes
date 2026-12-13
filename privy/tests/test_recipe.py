# SPDX-License-Identifier: MIT
"""Recipe tests (offline, no network, no secrets):

- the free developer key goes only into the Authorization header of the SafeToCall call,
  and never into repr(), decision_record() or send_record();
- the 28 psch/0.1 conformance vectors (integrations/pre-send-guard/vectors/vectors.json) through
  review_and_cosign with the real check_contract and a stubbed transport: allow -> sign,
  ask_human / block -> refuse (a co-signer has nobody to ask);
- stop / caution / no_flags_found / timeout / partial answers;
- caution: the gate rules (default) for a oneshot vs an exposure action, the exact-approval rule, strict=True;
- gate/0.5: a Universal Router call is read at an official deployment of its chain (elsewhere: exposure);
  the addresses inside a batch are checked like `to` (a stop or no answer refuses; a caution follows the same
  rule; at most 8);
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
BASE_UR = "0x6ff5693b99212da76ad316178a184ab56d299b43"   # Universal Router 2.0 on Base (Uniswap's published list)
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
    """stop / caution / no_flags_found / timeout / partial, default policy (caution: the gate rules)."""

    def decide(self, spec, policy=None):
        post, _ = transport({TARGET: spec})
        with mock.patch.object(guard.requests, "post", post), mock.patch.object(guard.time, "sleep", lambda s: None):
            return review_and_cosign(privy_request({"to": TARGET, "chain_id": 8453}), GUARD_KEY,
                                     policy or GuardPolicy(api_key=TEST_KEY))

    def test_stop_refuses(self):
        d = self.decide({"answer": {"verdict": "stop", "reason": "upgraded < 24 h", "not_checked": NC}})
        self.assertFalse(d.sign)
        self.assertEqual(send_record(d)["situation"], "stop")

    def test_caution_without_texts_refuses_strict_keeps_010_signs_when_set(self):
        a = {"answer": {"verdict": "caution", "reason": "single key", "not_checked": NC}}
        d = self.decide(a)                         # default: the gate rules; no texts listed -> held
        self.assertFalse(d.sign)
        self.assertEqual(send_record(d)["rule"], "gate=held (oneshot)")
        self.assertEqual(d.gate[0]["triggers"][0]["code"], "signals_not_listed")
        d = self.decide(a, GuardPolicy(api_key=TEST_KEY, strict=True))
        self.assertFalse(d.sign)
        self.assertEqual(d.reason, "refused: verdict caution and sign_on_caution=False")
        self.assertEqual(send_record(d)["rule"], "sign_on_caution=False")
        d = self.decide(a, GuardPolicy(api_key=TEST_KEY, sign_on_caution=True))
        self.assertTrue(d.sign)
        self.assertEqual(send_record(d)["action"], "send")
        self.assertEqual(send_record(d)["rule"], "sign_on_caution=True")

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


SPENDER = "0x4444444444444444444444444444444444444444"
STANDING = {"verdict": "caution", "reason": "upgrade authority is a single key", "not_checked": NC,
            "verdict_signals": ["upgrade authority 0x5555555555555555555555555555555555555555 ends in a single key"]}
CHANGE = {"verdict": "caution", "reason": "code changed recently", "not_checked": NC,
          "verdict_signals": ["code changed 3.0 h ago (implementation 0x6666666666666666666666666666666666666666)"]}


def approve_data(amount):
    return "0x095ea7b3" + "0" * 24 + SPENDER[2:] + format(amount, "064x")


def ur_swap_data():
    """A Universal Router swap: execute(bytes commands, bytes[] inputs, uint256 deadline) with one command,
    V3_SWAP_EXACT_IN (0x00), input abi.encode(recipient, amountIn, amountOutMin, path, payerIsUser). The gate
    rules read the command list (gate/0.4): a swap command is oneshot, when the call goes to an official Universal
    Router deployment of the chain (gate/0.5: BASE_UR on Base; elsewhere the call is exposure)."""
    w = lambda n: format(n, "064x")  # noqa: E731
    path = "33" * 20 + "0001f4" + "88" * 20                     # tokenIn, fee 500, tokenOut (43 bytes)
    swap = "0" * 24 + "55" * 20 + w(10 ** 6) + w(1) + w(5 * 32) + w(1) + w(len(path) // 2) + path.ljust(128, "0")
    commands = w(1) + "00".ljust(64, "0")
    inputs = w(1) + w(32) + w(len(swap) // 2) + swap
    return "0x3593564c" + w(96) + w(96 + len(commands) // 2) + w(2 ** 40) + commands + inputs


class GateRules(unittest.TestCase):
    """The caution decision with the gate rules: oneshot vs exposure, read from the calldata."""

    def decide(self, answer, data="0x", policy=None, to=TARGET):
        post, seen = transport({"*": {"answer": answer}})
        with mock.patch.object(guard.requests, "post", post):
            d = review_and_cosign(privy_request({"to": to, "chain_id": 8453, "data": data}), GUARD_KEY,
                                  policy or GuardPolicy(api_key=TEST_KEY))
        return d

    def test_vendored_rules(self):
        import safetocall_gate
        self.assertEqual(safetocall_gate.GATE_VERSION, "gate/0.5")
        self.assertEqual(safetocall_gate.ACTION_HINTS, ("oneshot", "exposure"))

    def test_oneshot_standing_fact_signs(self):
        for data in ("0x", "0xa9059cbb" + "0" * 24 + "77" * 20 + format(5, "064x"), ur_swap_data()):
            to = BASE_UR if data.startswith("0x3593564c") else TARGET
            d = self.decide(STANDING, data, to=to)
            self.assertTrue(d.sign, (data[:10], d.reason))
            r = send_record(d, privy_request({"to": to, "chain_id": 8453, "data": data}))
            self.assertEqual((r["situation"], r["rule"], r["action"]), ("caution", "gate=pass (oneshot)", "send"))
            self.assertEqual(r["gate"][0]["action_hint"], "oneshot")
            self.assertEqual(decision_record(d)["gate"][0]["action"], "pass")
        self.assertIn("1 Universal Router command(s) read", guard.gate_action_of(
            {"to": BASE_UR, "chain_id": 8453, "data": ur_swap_data()}, GuardPolicy(api_key=TEST_KEY))["why"])

    def test_router_elsewhere_or_on_another_chain_is_exposure(self):
        """gate/0.5: the commands are read at an official deployment of the transaction's chain; elsewhere the
        call is exposure."""
        d = self.decide(STANDING, ur_swap_data(), to=TARGET)
        self.assertFalse(d.sign)
        self.assertEqual(d.rule, "gate=held (exposure)")
        self.assertIn("not an official Universal Router deployment on chain 8453", d.gate_action["why"])
        why = guard.gate_action_of({"to": BASE_UR, "chain_id": 1, "data": ur_swap_data()},
                                   GuardPolicy(api_key=TEST_KEY))["why"]
        self.assertIn("on chain 1:", why)

    def test_exposure_unlimited_approve_refused(self):
        d = self.decide(STANDING, approve_data(2 ** 256 - 1))
        self.assertFalse(d.sign)
        self.assertEqual(d.rule, "gate=held (exposure)")
        self.assertEqual(d.gate_action["call"], "approve")
        self.assertIn("long exposure", d.reason)
        self.assertEqual([g["role"] for g in d.gate], ["to", "spender"])
        r = send_record(d)
        self.assertEqual((r["situation"], r["rule"], r["action"]), ("caution", "gate=held (exposure)", "block"))
        self.assertEqual(r["gate"][0]["trigger_codes"], ["single_key_authority"])

    def test_exposure_calls(self):
        for data in ("0xa22cb465" + "0" * 24 + SPENDER[2:] + format(1, "064x"),       # setApprovalForAll(true)
                     "0x6e553f65" + format(10 ** 6, "064x") + "0" * 24 + "11" * 20,    # ERC-4626 deposit
                     "0x5c19a95c" + "0" * 24 + SPENDER[2:]):                           # delegate
            d = self.decide(STANDING, data)
            self.assertFalse(d.sign, data[:10])
            self.assertEqual(d.gate_action["action_hint"], "exposure", data[:10])

    def test_exact_approval_counts_as_oneshot(self):
        pol = GuardPolicy(api_key=TEST_KEY, approval_need=lambda tx: 10 ** 6)
        d = self.decide(STANDING, approve_data(10 ** 6), pol)
        self.assertTrue(d.sign, d.reason)
        self.assertTrue(d.gate_action["why"].startswith("exact approval"))
        self.assertFalse(self.decide(STANDING, approve_data(10 ** 6 + 1), pol).sign)
        self.assertFalse(self.decide(STANDING, approve_data(10 ** 6)).sign)             # need not given
        boom = GuardPolicy(api_key=TEST_KEY, approval_need=lambda tx: 1 / 0)
        self.assertFalse(self.decide(STANDING, approve_data(10 ** 6), boom).sign)       # error = not given
        self.assertTrue(self.decide(STANDING, approve_data(0)).sign)                    # revoke = oneshot

    def test_change_risk_refused_for_every_action(self):
        d = self.decide(CHANGE)
        self.assertFalse(d.sign)
        self.assertEqual(d.rule, "gate=held (oneshot)")
        self.assertEqual(d.gate[0]["triggers"][0]["code"], "code_changed_24h")

    def test_strict_gate_action_and_bad_value(self):
        d = self.decide(STANDING, policy=GuardPolicy(api_key=TEST_KEY, strict=True))
        self.assertFalse(d.sign)
        self.assertEqual(send_record(d)["rule"], "sign_on_caution=False")
        d = self.decide(STANDING, policy=GuardPolicy(api_key=TEST_KEY, gate_action="exposure"))
        self.assertFalse(d.sign)
        self.assertEqual(d.rule, "gate=held (exposure)")
        d = self.decide(STANDING, policy=GuardPolicy(api_key=TEST_KEY, gate_action="oneshot"))
        self.assertFalse(d.sign)
        self.assertIn("gate_action must be", d.reason)


MULTICALL3 = "0xca11bde05977b3631167028862be2a173976ca11"
TOKEN = "0x3333333333333333333333333333333333333333"
PERSON = "0x5555555555555555555555555555555555555555"
NO_FLAGS = {"verdict": "no_flags_found", "reason": "x", "not_checked": NC}
STOP = {"verdict": "stop", "reason": "upgraded < 24 h", "not_checked": NC}


def _w(n):
    return format(n, "064x")


def _bytes(h):
    h = h[2:] if h.startswith("0x") else h
    return _w(len(h) // 2) + h.ljust((len(h) + 63) // 64 * 64, "0")


def aggregate3(*calls):
    """Multicall3 aggregate3((address target, bool allowFailure, bytes callData)[])."""
    items = []
    for to, data in calls:
        items.append("0" * 24 + to[2:].lower() + _w(0) + _w(96) + _bytes(data))
    heads, off = "", 32 * len(items)
    for it in items:
        heads += _w(off)
        off += len(it) // 2
    return "0x82ad56cb" + _w(32) + _w(len(items)) + heads + "".join(items)


def transfer_data(to, amount=1):
    return "0xa9059cbb" + "0" * 24 + to[2:] + _w(amount)


def safe_exec(delegate, txs):
    """Safe execTransaction(delegate, 0, multiSend(packed txs), operation 1 = delegatecall, ...)."""
    packed = "".join("00" + to[2:] + _w(0) + _w((len(data) - 2) // 2) + data[2:] for to, data in txs)
    ms = "0x8d80ff0a" + _w(32) + _bytes(packed)
    zero = "0" * 64
    sig = "11" * 65
    head = ("0" * 24 + delegate[2:] + _w(0) + _w(320) + _w(1) + zero + zero + zero + zero + zero
            + _w(320 + 32 + (len(ms) - 2 + 63) // 64 * 32))
    return "0x6a761202" + head + _bytes(ms) + _bytes(sig)


class InsideTheBatch(unittest.TestCase):
    """gate/0.5: the addresses inside a batch are checked like `to`, in parallel, inside the same time budget."""

    def decide(self, table, data, policy=None, to=MULTICALL3):
        post, seen = transport(table)
        with mock.patch.object(guard.requests, "post", post), mock.patch.object(guard.time, "sleep", lambda s: None):
            d = review_and_cosign(privy_request({"to": to, "chain_id": 8453, "data": data}), GUARD_KEY,
                                  policy or GuardPolicy(api_key=TEST_KEY))
        return d, seen

    def test_stop_inside_refuses_with_sign_on_caution(self):
        d, seen = self.decide({MULTICALL3: {"answer": NO_FLAGS}, TOKEN: {"answer": NO_FLAGS},
                               SPENDER: {"answer": STOP}},
                              aggregate3((TOKEN, approve_data(10 ** 6))),
                              GuardPolicy(api_key=TEST_KEY, sign_on_caution=True))
        self.assertFalse(d.sign)
        self.assertEqual([(x["address"], x["roles"], x["action"]) for x in d.inner],
                         [(TOKEN, ["to"], "pass"), (SPENDER, ["spender"], "block")])
        r = send_record(d)
        self.assertEqual((r["situation"], r["rule"], r["action"]), ("stop", "stop (inside the batch)", "block"))
        self.assertEqual(len(seen), 3)
        self.assertEqual(decision_record(d)["inner"][1]["verdict"], "stop")

    def test_no_answer_inside_refuses(self):
        for spec in ({"timeout": True}, {"error": "rate_limited"}, {"error": "network"},
                     {"answer": {"verdict": "no_flags_found", "reason": "so far", "not_checked": NC,
                                 "complete": False, "pending": {"retry_after_s": 30}}},
                     {"answer": {"verdict": "safe", "reason": "x", "not_checked": NC}},
                     {"answer": {"verdict": "no_flags_found", "reason": "x", "not_checked": []}}):
            d, _ = self.decide({MULTICALL3: {"answer": NO_FLAGS}, TOKEN: spec},
                               aggregate3((TOKEN, transfer_data(PERSON))),
                               GuardPolicy(api_key=TEST_KEY, sign_on_caution=True, max_wait_s=2.0))
            self.assertFalse(d.sign, spec)
            r = send_record(d)
            self.assertEqual((r["situation"], r["rule"]), ("unverified", "inner check fail closed"), spec)
            self.assertTrue(d.inner[0]["unverified"], spec)
        d, seen = self.decide({"*": {"answer": NO_FLAGS}}, "0x82ad56cb" + _w(32))       # cut short: not read
        self.assertFalse(d.sign)
        self.assertIn("calls inside the batch not checked", d.reason)
        self.assertEqual(seen, [])

    def test_at_most_eight_addresses_inside(self):
        tokens = ["0x" + format(0xa0 + i, "x") * 20 for i in range(9)]
        d, seen = self.decide({"*": {"answer": NO_FLAGS}},
                              aggregate3(*[(t, transfer_data(PERSON)) for t in tokens[:8]]))
        self.assertTrue(d.sign, d.reason)
        self.assertEqual((len(d.inner), len(seen)), (8, 9))
        self.assertIn("and 8 inside the batch", d.reason)
        d, seen = self.decide({"*": {"answer": NO_FLAGS}}, aggregate3(*[(t, transfer_data(PERSON)) for t in tokens]))
        self.assertFalse(d.sign)
        self.assertIn("batch too large to check (9 distinct addresses; at most 8)", d.reason)
        self.assertEqual(seen, [])

    def test_caution_inside_follows_the_caution_rule(self):
        table = {MULTICALL3: {"answer": NO_FLAGS}, "*": {"answer": STANDING}}
        d, _ = self.decide(table, aggregate3((TOKEN, approve_data(2 ** 256 - 1))))
        self.assertFalse(d.sign)
        self.assertEqual(d.rule, "gate=held (inside the batch)")
        self.assertEqual([(x["address"], x["hint"], x["action"]) for x in d.inner],
                         [(TOKEN, "exposure", "hold"), (SPENDER, "exposure", "hold")])
        self.assertEqual(send_record(d)["situation"], "caution")
        need = GuardPolicy(api_key=TEST_KEY, approval_need=lambda tx: 10 ** 6)
        d, _ = self.decide(table, aggregate3((TOKEN, approve_data(10 ** 6))), need)
        self.assertTrue(d.sign, d.reason)
        self.assertEqual((d.rule, d.verdict), ("gate=pass (inside the batch)", "caution"))
        self.assertEqual(send_record(d)["rule"], "gate=pass (inside the batch)")
        d, _ = self.decide(table, aggregate3((TOKEN, approve_data(10 ** 6))),
                           GuardPolicy(api_key=TEST_KEY, approval_need=lambda tx: 10 ** 6, strict=True))
        self.assertFalse(d.sign)
        self.assertEqual(send_record(d)["rule"], "sign_on_caution=False")
        d, _ = self.decide(table, aggregate3((TOKEN, approve_data(10 ** 6))),
                           GuardPolicy(api_key=TEST_KEY, approval_need=lambda tx: 10 ** 6, gate_action="exposure"))
        self.assertFalse(d.sign, "gate_action=exposure: every address inside is gated as exposure")

    def test_router_inside_a_batch(self):
        table = {MULTICALL3: {"answer": NO_FLAGS}, "*": {"answer": STANDING}}
        d, _ = self.decide(table, aggregate3((BASE_UR, ur_swap_data())))
        self.assertTrue(d.sign, d.reason)
        self.assertEqual([(x["address"], x["hint"]) for x in d.inner], [(BASE_UR, "oneshot")])
        d, _ = self.decide(table, aggregate3((TARGET, ur_swap_data())))
        self.assertFalse(d.sign)
        self.assertEqual([(x["address"], x["hint"], x["action"]) for x in d.inner], [(TARGET, "exposure", "hold")])
        self.assertIn("commands not read", d.inner[0]["calls"][0])

    def test_nested_safe_multisend_is_unwrapped_with_the_chain_id(self):
        safe = "0x" + "99" * 20
        ms = "0x40a2accbd92bca938b02010e17a5b8929b49130d"   # Safe MultiSendCallOnly 1.3.0, official on Base
        table = {"*": {"answer": NO_FLAGS}, SPENDER: {"answer": STOP}}
        d, _ = self.decide(table, safe_exec(ms, [(TOKEN, approve_data(10 ** 6))]), to=safe)
        self.assertFalse(d.sign)
        self.assertEqual(send_record(d)["rule"], "stop (inside the batch)")
        self.assertEqual([x["address"] for x in d.inner], [TOKEN, SPENDER, ms])
        self.assertIn("Safe execTransaction > Safe multiSend > approve", d.inner[1]["calls"][0])
        d, _ = self.decide(table, safe_exec(MULTICALL3, [(TOKEN, approve_data(10 ** 6))]), to=safe)
        self.assertNotIn(SPENDER, [x["address"] for x in d.inner])     # another delegate: its calls are not read

    def test_inner_checks_run_in_parallel(self):
        calls = []

        def slow(chain_id, address, policy, max_wait_s=None):
            calls.append(address)
            time.sleep(0.3)
            return dict(NO_FLAGS), 300, 1
        data = aggregate3(*[("0x" + format(0xa0 + i, "x") * 20, transfer_data(PERSON)) for i in range(4)])
        t0 = time.monotonic()
        d = review_and_cosign(privy_request({"to": MULTICALL3, "chain_id": 8453, "data": data}), GUARD_KEY,
                              GuardPolicy(api_key=TEST_KEY), checker=slow)
        self.assertTrue(d.sign, d.reason)
        self.assertEqual(len(calls), 5)
        self.assertLess(time.monotonic() - t0, 1.0)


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
