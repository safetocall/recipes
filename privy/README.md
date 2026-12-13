# Privy: a SafeToCall co-signer key in a 2-of-2 key quorum

Privy server wallets can be owned by a **key quorum**: several P-256 authorization keys and a threshold. With two
keys and threshold 2, a request to sign a transaction needs both signatures. This recipe gives the second key to a
small guard that you run: it reads the exact Privy request the agent wants to send, asks SafeToCall about every
contract it touches, and adds its signature only when the shared rules allow. Without the guard's signature Privy
refuses the request.

The guard runs on **your** machine and the guard key never leaves it. SafeToCall never holds a key, never signs and
never sends anything. MIT licence. Python 3.10+.

SafeToCall is a read-only check of an EVM contract or token. It is not an audit. A guard signature means "no
flags found in the checks that ran"; every answer lists what it did not check (`not_checked`).

The guard was run against Privy itself on 2026-12-11 (dev app, value 0, nothing broadcast): both signatures 200,
agent alone 401, stop refused 401, a guard signature reused for a changed request 401. Code and run log:
<https://github.com/AvrahamAdvisory/safetocall-privy-guard>. This folder is that guard with the free developer key
and the shared record added (diff below).

## The Privy hook (docs read 2026-12-13)

- **Create a key quorum**: <https://docs.privy.io/controls/key-quorum/create> - `POST https://api.privy.io/v1/key_quorums`
  with `public_keys` ("base64-encoded, DER-formatted P-256 public keys"), `authorization_threshold` ("The minimum
  number of signatures required to authorize an action. If left unset, the default is all keys."), `display_name`.
- **Sign with a quorum**: <https://docs.privy.io/controls/key-quorum/sign> - "Pass the signatures as a
  comma-delimited string in the `privy-authorization-signature` header".
- **Overview**: <https://docs.privy.io/controls/key-quorum/overview> - a quorum is "a set of authorization keys and/or
  users that control a resource (such as a wallet or policy)"; m-of-n of the keys must sign.

## 5-minute setup

1. **Free SafeToCall key** (100 checks a day, no account): `curl -s -X POST https://safetocall.xyz/v1/keys/free`,
   copy `api_key` (`stc_free_...`, shown once) into the environment as `SAFETOCALL_API_KEY`.
2. **Install**: `pip install -r requirements.txt` (requests, cryptography, eth-abi, eth-utils).
3. **Try it without Privy** (no account, nothing signed on chain, throwaway key in memory):

   ```sh
   python example.py --offline stop            # refused
   python example.py --offline caution         # refused (a caution without its texts; see "caution" below)
   python example.py --offline no_flags_found  # signed
   python example.py 8453 0x<contract>         # a real SafeToCall check with your key
   ```

4. **Make the quorum** (in your Privy app): generate two P-256 keys, keep the agent key with the agent and the guard
   key with the guard, create a key quorum with both public keys and `authorization_threshold: 2`, and make it the
   wallet's owner. The measured demo script that does this is in the repository above (`run_demo.py`).
5. **Put the guard in the path**: the agent builds and signs its Privy request, hands
   `{method, url, body, headers}` to the guard, and sends it to Privy with both signatures:

   ```python
   from guard import GuardPolicy, review_and_cosign, send_record, precheck
   policy = GuardPolicy()                       # caution: the gate rules; key from SAFETOCALL_API_KEY
   precheck(8453, tx, policy)                   # optional, early: warms the check of a new contract
   d = review_and_cosign(request, guard_key, policy)
   log(send_record(d, request))                 # safetocall-send/0.1 record for your audit log
   if d.sign:
       request["headers"]["privy-authorization-signature"] = f"{agent_sig},{d.signature}"
   ```

## Settings

| Setting | Default | What it does |
|---|---|---|
| `SAFETOCALL_API_KEY` (env) or `GuardPolicy(api_key=...)` | none | Sent as `Authorization: Bearer` on the SafeToCall MCP call: full signed answer, the key's limits. Without a key: the free MCP route (small limit per caller). Never shown in `repr()` or in a record. |
| `sign_on_caution` | `False` | `True` signs every caution and logs the reason. |
| `strict` | `False` | `True` refuses every caution (the 0.1.0 rule). `False`: the gate rules decide each caution. |
| `gate_action` | `"auto"` | `"auto"` reads oneshot / exposure from the calldata; `"exposure"` treats every request as exposure. |
| `approval_need` | `None` | `approval_need(tx) -> int`: the token amount the transaction needs. An approval of at most this counts as oneshot (exact approval). |
| `max_wait_s` | `10` | Sign-time budget; then refuse. |
| `max_expiry_s` | `600` | `privy-request-expiry` must be at most this far ahead (limits replay of a signed request). |
| `allowed_rpc_methods` | `("eth_signTransaction",)` | Anything else is refused. |
| `refuse_unknown_calldata` | `False` | `True` refuses calldata that is not an approval call. |

## What the guard decides

| Situation | Guard |
|---|---|
| Any address `stop` | refuse |
| Any address `caution` | the gate rules (`safetocall_gate.py`): sign when no caution answer carries a trap, change risk or material gap for the transaction's action (oneshot / exposure, read from the calldata); else refuse. `strict=True`: refuse; `sign_on_caution=True`: sign and log |
| Every address `no_flags_found`, with `not_checked` | sign |
| Timeout, rate limit, HTTP or network error, answer with no verdict or no `not_checked`, check not finished within `max_wait_s`, malformed key | refuse |
| Approval calldata that does not decode | refuse |
| Request not a Privy wallet RPC `POST`, method not allowed, expiry missing / past / too far, no `to` | refuse |

These are the shared rules (stop always refuses; caution follows the gate rules; no answer refuses). The tests run the
28 `psch/0.1` conformance vectors through `review_and_cosign`: every "allow" vector signs, every other vector refuses.

## What is checked / not checked

Checked: the transaction's `to`; the spender / operator / token in `approve`, `increaseAllowance`, ERC-2612 and DAI
`permit`, `setApprovalForAll`, Permit2 `approve` / `permit`; inside a batch the rules read (Multicall3, `multicall`,
a Safe transaction to the chain's official MultiSend, a Universal Router at an official deployment), every distinct
target and spender of the calls inside (0.5: a stop or no answer inside refuses, a caution inside follows the
caution rule; see the main README). SafeToCall receives the chain id and the address, nothing else.

Not checked: logic bugs and the rest of each answer's `not_checked` (not an audit); the pools and tokens a swap
names and the contracts a target calls on its own; the calls inside a batch format the rules do not read (the
transaction then counts as exposure); the recipient of a transfer; typed-data signatures and messages (the guard allows
`eth_signTransaction` by default); phishing sites and stolen keys.

## Limits

- Free key: 100 checks a day (cached answer 1, fresh 2.5), 10 calls a minute; past that the guard refuses.
- Calls inside a batch: one more check per distinct address inside, at most 8 per transaction (more refuses before
  any check). They run in parallel with the other checks, within `max_wait_s`; `precheck(chain_id, tx, policy)`
  warms them too.
- With a key, an answer for a contract nobody asked about recently can take up to ~25 s, longer than `max_wait_s`:
  the guard refuses. Call `precheck()` while the agent plans, so the sign-time call meets a finished answer.
- Privy accepted an exact replay of an already-signed request until its `privy-request-expiry` (measured 12-11).
  Keep the expiry short; the guard enforces at most 600 s.

## Changes from the 12-11 demo repository

- `GuardPolicy.api_key` (default: `SAFETOCALL_API_KEY` from the environment) sent as `Authorization: Bearer` on the
  MCP call, plus a `User-Agent` naming this recipe; a malformed key refuses without echoing it.
- `send_record(decision, request)`: the decision as a `safetocall-send/0.1` record, the record the other recipes
  and the SafeToCall send wrappers write.
- `example.py` and `tests/test_recipe.py` (free key, rules, psch vectors). `privy_sign.py` and the existing
  `tests/test_guard.py` are unchanged.

## Tests

```sh
python -m unittest discover -s tests -v      # no network, no secrets
```

MIT licence. Not affiliated with or endorsed by Privy.
