# SPDX-License-Identifier: MIT
"""Try the guard without a Privy account: build the Privy request an agent would send, let the guard
review it, print the decision and its safetocall-send/0.1 record. Nothing is sent to Privy and nothing is
signed on chain; the guard key is a throwaway P-256 key made in memory.

  python example.py --offline stop|caution|no_flags_found|timeout     # stubbed SafeToCall answer, no network
  python example.py <chain_id> <to> [data]                             # real SafeToCall check (SAFETOCALL_API_KEY from env)
"""
import json
import sys
import time
from unittest import mock

import requests
from cryptography.hazmat.primitives.asymmetric import ec

import guard
from guard import GuardPolicy, review_and_cosign, send_record

PLACEHOLDER_WALLET = "https://api.privy.io/v1/wallets/examplewalletid/rpc"
PLACEHOLDER_TO = "0x2222222222222222222222222222222222222222"
NC = ["business logic (this is not an audit)"]


def privy_request(chain_id, to, data="0x"):
    return {"method": "POST", "url": PLACEHOLDER_WALLET,
            "body": {"method": "eth_signTransaction", "params": {"transaction": {
                "to": to, "value": "0x0", "data": data, "chain_id": chain_id, "type": 2, "nonce": 0,
                "gas_limit": 100000, "max_fee_per_gas": 100000000, "max_priority_fee_per_gas": 1000000}}},
            "headers": {"privy-app-id": "example-app",
                        "privy-request-expiry": str(int(time.time() * 1000) + 300_000)}}


def offline_post(kind):
    answers = {"stop": {"verdict": "stop", "reason": "the code was upgraded less than 24 h ago", "not_checked": NC},
               "caution": {"verdict": "caution", "reason": "upgrade authority is a single key", "not_checked": NC},
               "no_flags_found": {"verdict": "no_flags_found", "reason": "no warning signal in the checks that ran",
                                  "not_checked": NC}}
    dumps = json.dumps

    def post(url, json=None, timeout=None, headers=None):  # noqa: A002 (requests' own name)
        if kind == "timeout":
            raise requests.Timeout("example: no answer in time")

        class R:
            status_code = 200
            headers = {"content-type": "application/json"}
            text = dumps({"jsonrpc": "2.0", "id": 1, "result": {
                "content": [{"type": "text", "text": dumps(answers[kind])}]}})

            def raise_for_status(self):
                pass
        return R()
    return post


def main(argv):
    guard_key = ec.generate_private_key(ec.SECP256R1())   # throwaway, never saved
    policy = GuardPolicy()                                # caution: the gate rules; key from SAFETOCALL_API_KEY if set
    if len(argv) >= 2 and argv[0] == "--offline":
        req = privy_request(8453, PLACEHOLDER_TO)
        with mock.patch.object(guard.requests, "post", offline_post(argv[1])):
            d = review_and_cosign(req, guard_key, policy)
    elif len(argv) >= 2:
        req = privy_request(int(argv[0]), argv[1], argv[2] if len(argv) > 2 else "0x")
        d = review_and_cosign(req, guard_key, policy)
    else:
        print(__doc__)
        return 2
    rec = send_record(d, req)
    print(json.dumps({"sign": d.sign, "reason": d.reason, "safetocall_ms": d.safetocall_ms,
                      "record": {k: rec[k] for k in ("schema", "situation", "action", "rule", "reason")},
                      "not_checked_count": len(rec["not_checked"])}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
