# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Shahar Avraham
"""Customer-run guard for a Privy 2-of-2 key quorum.

The wallet is owned by a quorum {agent key, guard key}, threshold 2.
The agent builds and signs a Privy request. Before the guard adds the second
signature it asks SafeToCall (public; it reads and never writes) about every
address the exact request body touches: the `to` address, plus the spender
(and token) of approve / increaseAllowance / permit / setApprovalForAll /
Permit2 approve+permit calldata.

  any address "stop"          -> refuse (no signature)
  any address "caution"       -> the gate rules (safetocall_gate.py, default): sign when no caution
                                 answer carries a trap, a change risk or a material gap for this
                                 transaction's action; refuse otherwise. The action is read from the
                                 calldata: an approval above the need (policy.approval_need) or
                                 unlimited, setApprovalForAll, Permit2 approve, a deposit / supply /
                                 mint into a vault or pool, a delegation = "exposure" (then a
                                 single-key or unidentified upgrade authority also refuses); anything
                                 else = "oneshot". strict=True: refuse every caution (the 0.1.0
                                 behavior). sign_on_caution=True: sign every caution and log it.
  all "no_flags_found"        -> sign
  error / timeout / rate limit / no verdict / no not_checked /
  check not finished in time  -> refuse ("fail closed")

Calls inside a batch (gate/0.5): when the calldata is a batch the gate rules
read (Multicall3, multicall, Safe execTransaction / MultiSend at the chain's
official MultiSend, an account execute, a Universal Router at its official
deployment), every distinct target and spender of the calls inside is asked
the same check, in parallel with the addresses above and inside the same time
budget (policy.max_wait_s). A stop inside refuses; no answer, an error, a
timeout or a partial answer inside refuses (fail closed); a caution inside
follows the caution rule above, with the action of the calls it appears in.
More than MAX_INNER_ADDRESSES (8) distinct addresses inside, a batch that does
not read, or a call inside that does not decode: refuse before any check.

The gate rules read the caution texts (verdict_signals). With an API key the
MCP call returns the full answer; without one the free answer lists no texts,
and every caution is refused as before.

The guard also refuses requests without a short privy-request-expiry, so its
signature cannot be replayed for long.

For contracts SafeToCall has not seen recently the initial answer can take
~10-25 s. The guard does not hang at sign time: it refuses with
"check not finished, retry". Call precheck() before building the transaction
so the sign-time call meets a warm answer.

The guard key never leaves the customer's machine. SafeToCall never sees it,
never signs, and never sends anything.

Audit: every Decision keeps the full SafeToCall answer for each address it
checked (Decision.answers), as the raw JSON text received from the MCP tool,
including any signature fields. decision_record(decision) returns a dict a
caller can append to a JSON-lines audit log next to the signing decision, so a
signed caution (or any other verdict) can be replayed and re-verified later.
send_record(decision, request) returns the same decision as a
safetocall-send/0.1 record (the record of the SafeToCall send wrappers and
webhook recipes).

API key (recipe 2026-12-13): with SAFETOCALL_API_KEY set (a free developer
key, POST https://safetocall.xyz/v1/keys/free, 100 checks a day; or a
check-pack key) the guard sends it as "Authorization: Bearer" on the same MCP
call and gets the full signed answer with that key's limits. Without a key it
uses the free, rate-limited MCP route as before. The key is never logged,
never put in a record and never shown in repr(GuardPolicy).
"""
import datetime as _dt
import hashlib
import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import wait as wait_futures
from dataclasses import dataclass, field

import requests
from eth_abi import decode as abi_decode
from eth_utils import keccak

import safetocall_gate as gate_rules
from privy_sign import build_payload, canonical_json, sign_payload

SAFETOCALL_MCP = "https://safetocall.xyz/mcp"
CLIENT = "safetocall-recipe-privy/0.1.0"
SEND_RECORD_SCHEMA = "safetocall-send/0.1"
API_KEY_ENV = "SAFETOCALL_API_KEY"
API_KEY_RE = re.compile(r"^stc_(live|test|free)_[A-Za-z0-9_-]{43,86}$")
VERDICTS = {"no_flags_found", "caution", "stop"}
ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
RPC_URL_RE = re.compile(r"^https://api\.privy\.io/v1/wallets/[A-Za-z0-9]+/rpc$")
MAX_INNER_ADDRESSES = 8                          # most distinct addresses inside a batch (gate/0.5); more = refuse


@dataclass
class GuardPolicy:
    sign_on_caution: bool = False                # True: sign every caution and log it (overrides the gate rules)
    strict: bool = False                         # True: refuse every caution (0.1.0); False: the gate rules decide
    gate_action: str = "auto"                    # "auto": action read from the calldata; "exposure": every request
    approval_need: object = None                 # optional approval_need(tx) -> int | None: the token amount this
                                                 # transaction needs; an approval of at most this = oneshot
    allowed_rpc_methods: tuple = ("eth_signTransaction",)
    request_timeout_s: float = 10.0              # one HTTP call to SafeToCall
    max_wait_s: float = 10.0                     # sign time: total budget, then refuse
    precheck_max_wait_s: float = 45.0            # precheck(): may wait for a cold check
    max_expiry_s: int = 600                      # privy-request-expiry must be <= now + this
    refuse_unknown_calldata: bool = False        # True: refuse calldata we cannot decode
    endpoint: str = SAFETOCALL_MCP
    before_call: object = None                   # optional hook (e.g. client-side pacing)
    # SafeToCall API key; None = read SAFETOCALL_API_KEY from the environment at
    # call time; "" = no key (free MCP route). Never shown in repr().
    api_key: str | None = field(default=None, repr=False)


@dataclass
class Decision:
    sign: bool
    signature: str | None
    verdict: str | None                          # worst verdict over checked addresses
    reason: str
    checked: list = field(default_factory=list)  # [(role, address, verdict, ms, calls)]
    not_checked_count: int = 0
    safetocall_ms: int = 0
    safetocall_calls: int = 0
    notes: list = field(default_factory=list)
    # One entry per distinct address for which SafeToCall returned an answer:
    #   {"chain_id": int, "address": str, "answer": str, "checked_at": str}
    # "answer" is the raw JSON text exactly as received from the MCP tool
    # (signature fields included, if present); "checked_at" is UTC ISO-8601.
    answers: list = field(default_factory=list)
    # SHA-256 (hex) of the canonical Privy payload of the reviewed request,
    # set once the request shape was accepted; binds the answers to the request.
    request_sha256: str | None = None
    # The caution rule that decided ("gate=pass (oneshot)", "gate=held (exposure)",
    # "sign_on_caution=True", "sign_on_caution=False"); None when no caution was found.
    rule: str | None = None
    # Gate rules only: the rules' result per caution answer, and the action used.
    gate: list = field(default_factory=list)
    gate_action: dict | None = None
    # gate/0.5: one entry per distinct address inside a batch the request makes:
    #   {"address", "hint", "roles", "calls", "verdict", "action" (pass | hold | block), "unverified", "reason",
    #    "gate" (the gate rules' result for a caution, when they ran)}
    inner: list = field(default_factory=list)


class SafeToCallAnswer(dict):
    """The parsed answer (a dict, used as before) plus .raw: the exact JSON
    text the MCP tool returned."""
    raw: str | None = None


def _utc_now_iso():
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def decision_record(decision: "Decision") -> dict:
    """A JSON-serialisable record of a Decision for an audit log (one JSON
    object per line). It holds the raw SafeToCall answers, not the guard key.
    The guard signature itself is not stored (just its SHA-256), so the log
    cannot be used to resend the request."""
    d = decision
    return {
        "recorded_at": _utc_now_iso(),
        "sign": d.sign,
        "verdict": d.verdict,
        "reason": d.reason,
        "request_sha256": d.request_sha256,
        "signature_sha256": (hashlib.sha256(d.signature.encode()).hexdigest()
                             if d.signature else None),
        "checked": [{"role": r, "address": a, "verdict": v, "ms": ms, "calls": c}
                    for r, a, v, ms, c in d.checked],
        "not_checked_count": d.not_checked_count,
        "safetocall_ms": d.safetocall_ms,
        "safetocall_calls": d.safetocall_calls,
        "notes": list(d.notes),
        "rule": d.rule,
        "gate_action": d.gate_action,
        "gate": [{"role": g["role"], "address": g["address"], "action": g["action"],
                  "action_hint": g.get("action_hint"), "reason": g["reason"],
                  "trigger_codes": [t["code"] for t in g.get("triggers") or []]} for g in d.gate],
        "answers": [dict(x) for x in d.answers],
        "inner": [dict(x) for x in d.inner],
    }


class CheckNotFinished(Exception):
    def __init__(self, address, retry_after_s):
        super().__init__(f"check not finished for {address}; retry in ~{retry_after_s:.0f} s "
                         f"or run precheck() beforehand")
        self.retry_after_s = retry_after_s


# ---------------------------------------------------------------- calldata
def _sel(sig):
    return keccak(text=sig)[:4].hex()


# selector -> (name, abi types, extractor(decoded) -> [(role, address)])
APPROVAL_CALLS = {
    _sel("approve(address,uint256)"):
        ("approve", ["address", "uint256"], lambda d: [("spender", d[0])]),
    _sel("increaseAllowance(address,uint256)"):
        ("increaseAllowance", ["address", "uint256"], lambda d: [("spender", d[0])]),
    _sel("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"):
        ("permit (ERC-2612)", ["address", "address", "uint256", "uint256", "uint8", "bytes32", "bytes32"],
         lambda d: [("spender", d[1])]),
    _sel("permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)"):
        ("permit (DAI-style)", ["address", "address", "uint256", "uint256", "bool", "uint8", "bytes32", "bytes32"],
         lambda d: [("spender", d[1])]),
    _sel("setApprovalForAll(address,bool)"):
        ("setApprovalForAll", ["address", "bool"], lambda d: [("operator", d[0])]),
    _sel("approve(address,address,uint160,uint48)"):
        ("Permit2 approve", ["address", "address", "uint160", "uint48"],
         lambda d: [("token", d[0]), ("spender", d[1])]),
    _sel("permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)"):
        ("Permit2 permit (single)", ["address", "((address,uint160,uint48,uint48),address,uint256)", "bytes"],
         lambda d: [("token", d[1][0][0]), ("spender", d[1][1])]),
    _sel("permit(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)"):
        ("Permit2 permit (batch)", ["address", "((address,uint160,uint48,uint48)[],address,uint256)", "bytes"],
         lambda d: [("token", x[0]) for x in d[1][0]] + [("spender", d[1][1])]),
}


def addresses_to_check(tx: dict):
    """Returns ([(role, address)], note). Raises ValueError if calldata with a
    known approval selector cannot be decoded (the guard then refuses)."""
    out = [("to", tx["to"])]
    data = (tx.get("data") or "0x").lower()
    if data in ("0x", ""):
        return out, "no calldata"
    sel = data[2:10]
    if sel not in APPROVAL_CALLS:
        return out, f"calldata selector 0x{sel} is not an approval call; `to` checked"
    name, types, extract = APPROVAL_CALLS[sel]
    try:
        decoded = abi_decode(types, bytes.fromhex(data[10:]))
        extra = extract(decoded)
    except Exception as e:
        raise ValueError(f"{name} calldata did not decode: {e}") from e
    for role, a in extra:
        out.append((role, a))
    return out, f"decoded {name}: " + ", ".join(f"{r}={a}" for r, a in extra)


def _approval_roles(data):
    """[(role, address)] of one approval call (APPROVAL_CALLS); [] for any other call. Raises ValueError when calldata
    with a known approval selector does not decode."""
    data = data.lower() if isinstance(data, str) else "0x"
    sel = data[2:10]
    if sel not in APPROVAL_CALLS:
        return []
    name, types, extract = APPROVAL_CALLS[sel]
    try:
        return list(extract(abi_decode(types, bytes.fromhex(data[10:]))))
    except Exception as e:
        raise ValueError(f"{name} calldata did not decode: {e}") from e


def _need_of(tx, policy):
    try:
        return policy.approval_need(tx) if callable(policy.approval_need) else None
    except Exception:  # noqa: BLE001 - not given: an approval then counts as exposure
        return None


def _chain_of(tx):
    try:
        return int(tx.get("chain_id"))
    except (TypeError, ValueError):
        return None


def inner_plan(tx: dict, policy: GuardPolicy, outer=()):
    """gate/0.5: the distinct targets and spenders of the calls inside a batch the gate rules read
    (gate_rules.read_calls), without the addresses in `outer` (already checked) -> (held, [{address, hint, roles,
    calls}]). held = why the calls inside cannot be checked (the guard then refuses), or None. Never raises."""
    reading = gate_rules.read_calls(tx.get("data") or "0x", need=_need_of(tx, policy), to=tx.get("to"),
                                    chain_id=_chain_of(tx))
    if not reading["batch"]:
        return None, []
    if not reading["complete"]:
        return reading["why"], []
    skip = {a.lower() for a in outer if isinstance(a, str)}
    force = policy.gate_action == gate_rules.EXPOSURE
    by = {}

    def add(address, role, hint, where):
        a = address.lower()
        if a in skip:
            return
        e = by.setdefault(a, {"address": a, "hint": hint, "roles": [], "calls": []})
        if hint == gate_rules.EXPOSURE:
            e["hint"] = gate_rules.EXPOSURE
        if role not in e["roles"]:
            e["roles"].append(role)
        if where not in e["calls"]:
            e["calls"].append(where)

    for c in reading["calls"]:
        hint = gate_rules.EXPOSURE if force else c["action_hint"]
        where = c.get("call") or "call"
        if c.get("to"):
            add(c["to"], "to", hint, where)
        try:
            roles = _approval_roles(c.get("data"))
        except ValueError as e:
            return f"a call inside the batch does not decode ({where}): {e}", []
        for role, a in roles:
            add(a, role, hint, where)
    return None, list(by.values())


def _no_code(ans) -> bool:
    """The answer says the address has no contract code (an EIP-7702 delegated account has code: not this)."""
    acc = ans.get("account") if isinstance(ans, dict) else None
    t = acc.get("type") if isinstance(acc, dict) else None
    return isinstance(t, str) and re.match(r"^eoa(?:$|-or-empty)", t) is not None


def _inner_line(x):
    return f"{x['address']} ({', '.join(x['calls'])}): {x['reason']}"


# ---------------------------------------------------------------- SafeToCall
def _api_key(policy) -> str | None:
    key = policy.api_key if policy.api_key is not None else os.environ.get(API_KEY_ENV, "")
    key = (key or "").strip()
    if not key:
        return None
    if not API_KEY_RE.match(key):
        # never echo the value
        raise ValueError(f"{API_KEY_ENV} does not look like a SafeToCall API key (stc_free_... or stc_live_...)")
    return key


def _mcp_call(endpoint, chain_id, address, timeout_s, api_key=None):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "check_contract_before_send",
                       "arguments": {"chain_id": chain_id, "address": address}}}
    headers = {"content-type": "application/json",
               "accept": "application/json, text/event-stream",
               "user-agent": f"{CLIENT} (recipe safetocall)"}
    if api_key:
        headers["authorization"] = f"Bearer {api_key}"
    r = requests.post(endpoint, json=body, timeout=timeout_s, headers=headers)
    r.raise_for_status()
    text = r.text
    if "text/event-stream" in r.headers.get("content-type", ""):
        data = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        text = data[-1] if data else ""
    msg = json.loads(text)
    if "error" in msg:
        raise RuntimeError(f"MCP error: {msg['error']}")
    raw = msg["result"]["content"][0]["text"]
    ans = json.loads(raw)
    if isinstance(ans, dict):
        ans = SafeToCallAnswer(ans)
        ans.raw = raw
    return ans


def check_contract(chain_id: int, address: str, policy: GuardPolicy, max_wait_s=None):
    """Ask SafeToCall; retry while it says the check is still running, within
    max_wait_s. Returns (answer, elapsed_ms, calls). Raises CheckNotFinished,
    TimeoutError or any network/JSON error. Time spent in policy.before_call
    (client-side pacing) is not counted."""
    budget = policy.max_wait_s if max_wait_s is None else max_wait_s
    key = _api_key(policy)
    t0, paused, calls = time.monotonic(), 0.0, 0
    while True:
        if policy.before_call:
            paused += policy.before_call() or 0.0
        left = budget - (time.monotonic() - t0 - paused)
        if left <= 0:
            raise TimeoutError("SafeToCall gave no answer within the time budget")
        calls += 1
        ans = _mcp_call(policy.endpoint, chain_id, address, min(policy.request_timeout_s, left), key)
        elapsed = time.monotonic() - t0 - paused
        pending = ans.get("pending") or ans.get("complete") is False
        if not pending:
            return ans, int(elapsed * 1000), calls
        wait = float((ans.get("pending") or {}).get("retry_after_s", 3))
        if elapsed + wait >= budget:
            raise CheckNotFinished(address, wait)
        time.sleep(wait)


def precheck(chain_id: int, tx_or_addresses, policy: GuardPolicy):
    """Agent-side warm-up, run before building/signing. Waits up to
    policy.precheck_max_wait_s per address.
    Returns {address: (verdict or error text, ms, calls)}."""
    if isinstance(tx_or_addresses, dict):
        addrs = [a for _, a in addresses_to_check(tx_or_addresses)[0]]
        addrs += [x["address"] for x in inner_plan(tx_or_addresses, policy, addrs)[1]]
    else:
        addrs = list(tx_or_addresses)
    out = {}
    for a in dict.fromkeys(x.lower() for x in addrs):
        try:
            ans, ms, calls = check_contract(chain_id, a, policy, policy.precheck_max_wait_s)
            out[a] = (ans.get("verdict") or f"error: {ans.get('error')}", ms, calls)
        except Exception as e:
            out[a] = (f"error: {type(e).__name__}: {e}", None, None)
    return out


# ---------------------------------------------------------------- the guard
def gate_action_of(tx: dict, policy: GuardPolicy) -> dict:
    """The action hint for the gate rules: the stricter of policy.gate_action and the calldata."""
    if policy.gate_action == gate_rules.EXPOSURE:
        return {"action_hint": gate_rules.EXPOSURE, "call": None, "why": "gate_action is exposure"}
    # gate/0.5: `to` and the chain id let the rules read a Universal Router at its official deployment and a Safe
    # delegatecall to the chain's official MultiSend; anywhere else such a call is exposure
    return gate_rules.infer_action(tx.get("data") or "0x", need=_need_of(tx, policy), to=tx.get("to"),
                                   chain_id=_chain_of(tx))


def review_and_cosign(request: dict, guard_key, policy: GuardPolicy,
                      checker=check_contract) -> Decision:
    """request = {"method", "url", "body", "headers"} exactly as it will be
    sent to Privy. Returns a Decision; .signature is None unless allowed."""
    # 1. Refuse any request shape we do not understand.
    if policy.gate_action not in ("auto", gate_rules.EXPOSURE):
        return Decision(False, None, None, "refused: policy.gate_action must be 'auto' or 'exposure'")
    try:
        if request["method"].upper() != "POST" or not RPC_URL_RE.match(request["url"]):
            return Decision(False, None, None, "refused: not a Privy wallet RPC request")
        body = request["body"]
        if body.get("method") not in policy.allowed_rpc_methods:
            return Decision(False, None, None,
                            f"refused: rpc method {body.get('method')!r} not allowed by policy")
        exp = request["headers"].get("privy-request-expiry")
        now_ms = int(time.time() * 1000)
        if exp is None or not (now_ms < int(exp) <= now_ms + policy.max_expiry_s * 1000):
            return Decision(False, None, None, "refused: privy-request-expiry missing, "
                            f"past, or more than {policy.max_expiry_s} s ahead")
        tx = body["params"]["transaction"]
        to, chain_id = tx.get("to"), int(tx.get("chain_id"))
        if not isinstance(to, str) or not ADDR_RE.match(to):
            return Decision(False, None, None, "refused: transaction has no valid 'to'")
        targets, cd_note = addresses_to_check(tx)
    except (KeyError, TypeError, ValueError) as e:
        return Decision(False, None, None, f"refused: malformed request ({e})")

    d = Decision(False, None, None, "")
    try:
        d.request_sha256 = hashlib.sha256(canonical_json(build_payload(
            request["method"], request["url"], request["body"], request["headers"]))).hexdigest()
    except (TypeError, ValueError):
        d.request_sha256 = None   # unchanged behaviour: step 4 handles it as before
    d.notes.append(cd_note)
    if "not an approval call" in cd_note and policy.refuse_unknown_calldata:
        d.reason = "refused: calldata not decoded and refuse_unknown_calldata=True"
        return d

    # 1b. gate/0.5: the addresses inside a batch; refused before any check when they cannot be checked
    held, inner = inner_plan(tx, policy, [a for _, a in targets])
    if held is None and len(inner) > MAX_INNER_ADDRESSES:
        held = f"batch too large to check ({len(inner)} distinct addresses; at most {MAX_INNER_ADDRESSES})"
    if held is not None:
        d.rule = "inner check fail closed"
        d.reason = f"refused (fail closed): calls inside the batch not checked: {held}"
        return d
    # they are asked in parallel with the addresses below, inside the same time budget
    deadline = time.monotonic() + policy.max_wait_s + 0.25
    pool = ThreadPoolExecutor(max_workers=len(inner)) if inner else None
    futures = [pool.submit(checker, chain_id, x["address"], policy) for x in inner] if pool else []

    def end(decision):
        """Leave no check running after a refusal (each one ends by the time budget)."""
        if pool:
            wait_futures(futures, timeout=max(0.0, deadline - time.monotonic()))
            pool.shutdown(wait=False, cancel_futures=True)
        return decision

    # 2. Ask SafeToCall about every address in the signed body.
    rank = {"no_flags_found": 0, "caution": 1, "stop": 2}
    worst = "no_flags_found"
    seen = {}
    cautions = []                                 # (role, address, answer) for the gate rules
    for role, addr in targets:
        key = addr.lower()
        if key in seen:
            d.checked.append((role, addr, seen[key], 0, 0))
            continue
        try:
            ans, ms, calls = checker(chain_id, addr, policy)
        except CheckNotFinished as e:
            d.reason = f"refused (fail closed): {role} {e}"
            return end(d)
        except Exception as e:  # network error, timeout, bad JSON, MCP error
            msg = f"{type(e).__name__}: {e}"
            d.reason = f"refused (fail closed): {role} check failed: " + (
                msg if len(msg) < 120 else msg[:117] + "...")
            return end(d)
        d.safetocall_ms += ms
        d.safetocall_calls += calls
        raw = getattr(ans, "raw", None)
        if raw is None:   # e.g. a custom checker that returns a plain dict
            try:
                raw = json.dumps(ans)
            except (TypeError, ValueError):
                raw = repr(ans)
        d.answers.append({"chain_id": chain_id, "address": addr, "answer": raw,
                          "checked_at": _utc_now_iso()})
        verdict = ans.get("verdict") if isinstance(ans, dict) else None
        not_checked = ans.get("not_checked") if isinstance(ans, dict) else None
        if verdict not in VERDICTS:
            err = ans.get("error") if isinstance(ans, dict) else None
            d.reason = (f"refused (fail closed): {role} answer has no verdict"
                        + (f" (SafeToCall said: {err})" if err else f" (got {verdict!r})"))
            return end(d)
        if not isinstance(not_checked, list) or not not_checked:
            d.reason = f"refused (fail closed): {role} answer has no not_checked list"
            return end(d)
        seen[key] = verdict
        d.checked.append((role, addr, verdict, ms, calls))
        d.not_checked_count += len(not_checked)
        if rank[verdict] > rank[worst]:
            worst = verdict
        if verdict == "caution":
            d.notes.append(f"CAUTION on {role} {addr}: {ans.get('reason')}")
            cautions.append((role, addr, ans))
        if verdict == "stop":
            d.verdict = "stop"
            d.reason = f"refused: {role} {addr} verdict stop ({ans.get('reason')})"
            return end(d)
    d.verdict = worst

    # 2b. gate/0.5: the answers for the addresses inside the batch (a stop refuses; no answer refuses, fail closed)
    inner_cautions = []
    if pool:
        done, _ = wait_futures(futures, timeout=max(0.0, deadline - time.monotonic()))
        pool.shutdown(wait=False, cancel_futures=True)
        for x, fut in zip(inner, futures):
            rec = {**x, "verdict": None, "action": "hold", "unverified": True, "reason": ""}
            d.inner.append(rec)
            if fut not in done:
                rec["reason"] = f"no answer within the time budget ({policy.max_wait_s:g} s)"
                continue
            try:
                ans, ms, calls = fut.result()
            except Exception as e:  # noqa: BLE001 - CheckNotFinished, network error, timeout, bad JSON, MCP error
                msg = f"{type(e).__name__}: {e}"
                rec["reason"] = "check failed: " + (msg if len(msg) < 120 else msg[:117] + "...")
                continue
            d.safetocall_ms += ms
            d.safetocall_calls += calls
            raw = getattr(ans, "raw", None)
            if raw is None:
                try:
                    raw = json.dumps(ans)
                except (TypeError, ValueError):
                    raw = repr(ans)
            d.answers.append({"chain_id": chain_id, "address": x["address"], "answer": raw,
                              "checked_at": _utc_now_iso()})
            verdict = ans.get("verdict") if isinstance(ans, dict) else None
            not_checked = ans.get("not_checked") if isinstance(ans, dict) else None
            if verdict not in VERDICTS:
                rec["reason"] = f"answer has no verdict (got {verdict!r})"
                continue
            rec["verdict"] = verdict
            if not isinstance(not_checked, list) or not not_checked:
                rec["reason"] = "answer has no not_checked list"
                continue
            d.not_checked_count += len(not_checked)
            rec["unverified"] = False
            if verdict == "stop":
                rec["action"], rec["reason"] = "block", f"verdict stop ({ans.get('reason')})"
            elif verdict == "caution" and all(r == "to" for r in x["roles"]) and _no_code(ans):
                rec["action"], rec["reason"] = "pass", "no contract code: a call target that is not a contract"
            elif verdict == "caution":
                rec["reason"] = f"caution: {ans.get('reason')}"
                inner_cautions.append((rec, ans))
            else:
                rec["action"], rec["reason"] = "pass", "no flags found"
        stops = [r for r in d.inner if r["action"] == "block"]
        missing = [r for r in d.inner if r["unverified"]]
        if stops:
            d.verdict, d.rule = "stop", "stop (inside the batch)"
            d.reason = ("refused: verdict stop inside the batch: " + "; ".join(map(_inner_line, stops)))[:600]
            return d
        if missing:
            d.rule = "inner check fail closed"
            d.reason = ("refused (fail closed): inside the batch: " + "; ".join(map(_inner_line, missing)))[:600]
            return d
        if inner_cautions:
            d.verdict = "caution"                 # worst over every address; step 3 below reads the outer ones

    # 3. Policy.
    if worst == "caution":
        if policy.sign_on_caution:
            d.rule = "sign_on_caution=True"
            d.notes.append("caution logged above; signing per policy sign_on_caution=True")
        elif policy.strict:
            d.rule = "sign_on_caution=False"
            d.reason = "refused: verdict caution and sign_on_caution=False"
            return d
        else:
            d.gate_action = gate_action_of(tx, policy)
            hint = d.gate_action["action_hint"]
            d.gate = [{"role": r, "address": a, **gate_rules.evaluate(dict(ans), action_hint=hint)}
                      for r, a, ans in cautions]
            held = [g for g in d.gate if g["action"] != "pass"]
            act = hint + (f" ({d.gate_action['call']})" if d.gate_action.get("call") else "")
            if held:
                d.rule = f"gate=held ({hint})"
                d.reason = (f"refused: caution held by the gate rules (action {act}): "
                            + "; ".join(f"{g['role']} {g['address']}: {g['reason']}" for g in held))[:600]
                return d
            d.rule = f"gate=pass ({hint})"
            d.notes.append(f"caution passed the gate rules (action {act}): no trap, change risk or material gap")

    # 3b. gate/0.5: a caution inside the batch follows the same rule, with the action of the calls it appears in
    if inner_cautions:
        if policy.sign_on_caution:
            for rec, _ans in inner_cautions:
                rec["action"] = "pass"
            d.rule = d.rule or "sign_on_caution=True"
            d.notes.append("caution inside the batch logged above; signing per policy sign_on_caution=True")
        elif policy.strict:
            for rec, _ans in inner_cautions:
                rec["reason"] = f"{rec['reason']} (sign_on_caution=False)"
            d.rule = "sign_on_caution=False"
            d.reason = ("refused: verdict caution inside the batch and sign_on_caution=False: "
                        + "; ".join(_inner_line(r) for r, _a in inner_cautions))[:600]
            return d
        else:
            held_inner = []
            for rec, ans in inner_cautions:
                g = gate_rules.evaluate(dict(ans), action_hint=rec["hint"])
                rec["gate"] = {"action": g["action"], "action_hint": g.get("action_hint"), "reason": g["reason"],
                               "trigger_codes": [t["code"] for t in g.get("triggers") or []]}
                rec["reason"] = f"{g['reason']} [action {rec['hint']}]"
                if g["action"] == "pass":
                    rec["action"] = "pass"
                else:
                    held_inner.append(rec)
            if held_inner:
                d.rule = "gate=held (inside the batch)"
                d.reason = ("refused: caution held by the gate rules inside the batch: "
                            + "; ".join(map(_inner_line, held_inner)))[:600]
                return d
            d.rule = f"{d.rule} + gate=pass (inside the batch)" if d.rule else "gate=pass (inside the batch)"
            d.notes.append("caution inside the batch passed the gate rules: no trap, change risk or material gap")

    # 4. Co-sign the exact request.
    payload = build_payload(request["method"], request["url"], request["body"], request["headers"])
    d.signature = sign_payload(payload, guard_key)
    d.sign = True
    d.reason = (f"signed: worst verdict {d.verdict} over {len(seen)} address(es)"
                + (f" and {len(d.inner)} inside the batch" if d.inner else "") + (f"; {d.rule}" if d.rule else ""))
    return d


# ---------------------------------------------------------------- shared record
def send_record(decision: "Decision", request: dict | None = None) -> dict:
    """The decision as a safetocall-send/0.1 record, the record the SafeToCall
    send wrappers (npm / PyPI `safetocall`) and the webhook recipes write.
    No key and no signature is put in it (only the raw SafeToCall answers)."""
    d = decision
    tx, chain_id, to, call = {}, None, None, None
    try:
        tx = request["body"]["params"]["transaction"]
        chain_id = int(tx.get("chain_id"))
        to = tx.get("to")
    except (KeyError, TypeError, ValueError, AttributeError):
        pass
    try:
        sel = (tx.get("data") or "0x").lower()[2:10]
        call = APPROVAL_CALLS[sel][0] if sel in APPROVAL_CALLS else None
    except AttributeError:
        call = None
    if d.sign:
        situation = "caution" if d.verdict == "caution" else "no_flags_found"
        rule = (d.rule or "sign_on_caution=True") if d.verdict == "caution" else "no_flags_found"
    elif d.verdict == "stop":
        situation, rule = "stop", d.rule or "stop"
    elif d.reason.startswith("refused (fail closed)"):
        situation, rule = "unverified", d.rule or "fail closed"
    elif d.verdict == "caution" or d.reason.startswith("refused: verdict caution"):
        situation, rule = "caution", d.rule or "sign_on_caution=False"
    else:
        situation, rule = "unverified", "fail closed"
    not_checked, complete = [], {}
    for a in d.answers:
        try:
            parsed = json.loads(a["answer"]) or {}
            if isinstance(parsed.get("complete"), bool):
                complete[str(a.get("address", "")).lower()] = parsed["complete"]
            for item in parsed.get("not_checked") or []:
                if isinstance(item, str) and item not in not_checked:
                    not_checked.append(item)
        except (TypeError, ValueError, AttributeError):
            pass
    if not not_checked:
        not_checked = [f"everything: no check was run ({d.reason[:160]})"] if not d.answers else \
            ["no answer listed what it did not check: treat every check as not done"]
    return {
        "schema": SEND_RECORD_SCHEMA,
        "client": CLIENT,
        "at": _utc_now_iso(),
        "method": "privy:key-quorum-cosign",
        "chain_id": chain_id,
        "to": to if isinstance(to, str) else None,
        "call": call,
        "targets": [{"role": r, "address": a} for r, a, _v, _ms, _c in d.checked],
        "checked": bool(d.answers),
        "situation": situation,
        "action": "send" if d.sign else "block",
        "rule": rule,
        "reason": d.reason,
        "not_checked": not_checked,
        "verdicts": [{"role": r, "address": a, "verdict": v, "complete": complete.get(str(a).lower()),
                      "error": None if v else "no verdict"}
                     for r, a, v, _ms, _c in d.checked],
        "psch": None,
        "request_sha256": d.request_sha256,
        **({"gate": [{"role": g["role"], "address": g["address"], "action": g["action"],
                      "action_hint": g.get("action_hint"), "reason": g["reason"],
                      "trigger_codes": [t["code"] for t in g.get("triggers") or []]} for g in d.gate],
            "gate_action": d.gate_action} if d.gate else {}),
        **({"inner": [dict(x) for x in d.inner]} if d.inner else {}),
        "answers": [dict(x) for x in d.answers],
    }
