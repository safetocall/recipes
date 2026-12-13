"""Gate mode (PROPOSAL gate_mode_1213, opt-in; the default answer is never changed by this module).

A wallet or agent platform that turns SafeToCall on by default cannot interrupt every second DeFi action. Gate mode
reads a finished public answer and returns ONE action for an automatic gate:

    block  the answer says stop (unchanged rule: every stop blocks)
    hold   a trap, a change risk, or a material gap in the checks the gate relies on (ask a human / wait)
    pass   none of the above; the standing facts (for example "a single key can upgrade") are listed in gate.info

Each verdict signal is sorted into one category (CODES.md has the full table):

    TRAP              a buy / sell / transfer test failed, was taxed, or behaves differently over time or by sender;
                      or a switch that can turn a sell block on after you buy (transfer code that asks changeable or
                      outside code, a pool hook, an owner trading switch) on a token whose main pool is NOT large and
                      established
    CHANGE            code changed recently, the contract is new, a queued / voted change, a watched value changed
    STATIC            a standing power fact (single key, 1-of-N multisig, owner powers, unlocked liquidity on a large
                      pool, unverified source of code that cannot be swapped ...): information, never a trigger
    UNKNOWN-COVERAGE  a check did not finish or could not decide. Material (= hold) when it is a check the gate itself
                      relies on: the change checks (queue read, upgrade history, unfinished answer), the trading tests
                      on a token that is not large and established, an address with no contract code, or a signal
                      this version does not know. Not material (= listed in gate.info) when it only says WHO holds a
                      standing power (authority not identified, liquidity owner not read ...).

Action hint (how long the funds stay reachable after the transaction; MEASURED.md s.7):

    oneshot   a swap, a plain call, an x402 payment, a transfer, an approval of at most what this transaction needs:
              the funds are exposed for seconds. The rules above, unchanged.
    exposure  an approval above the need or unlimited, setApprovalForAll, Permit2 approve, a deposit / supply / mint
              into a vault or pool, a delegation: the funds stay reachable for days. Also a hold: an upgrade or admin
              authority that ends in a single key or a 1-of-N multisig, or one that could not be identified.
              DEFAULT: an action that is not stated counts as exposure (unknown -> the stricter side).

infer_action(calldata, need=, to=, chain_id=) and infer_action_typed(typed_data, need=) read the hint from what is
about to be sent or signed. The calls inside a known batch (Multicall3, Safe MultiSend / execTransaction, smart-account
execute / executeBatch, ERC-7579 execute, multicall(bytes[]), the Universal Router's command list) are read one by one:
one exposure call makes the batch exposure. A delegatecall is read when it goes to the chain's official Safe
MultiSend, and the Universal Router's commands when the call goes to an official Universal Router deployment of the
chain (both need `to` and `chain_id`); any other delegatecall, a router call elsewhere, a router command not read,
and anything not readable, counts as exposure (holds more, never less). read_calls(...) lists the calls inside a batch so that a send wrapper can check their targets and
spenders like the transaction's own `to`. The hint never relaxes a oneshot rule.

Invariants (tested): stop -> block; no_flags_found -> pass; the gate never passes a caution answer that carries a
TRAP, CHANGE or material UNKNOWN-COVERAGE signal; an unrecognised signal holds (fail closed); a malformed or partial
answer holds. Works on the full answer and on a text-only answer (verdict + verdict_signals); without the token
section a token is treated as not established (holds more, never less).

Pure functions, no I/O, no engine imports: the same file ships in the Python client (safetocall.gate) and is ported
1:1 to TypeScript (gate.ts). Public wording: no "safe", "guarantee", "first", "only", "best", "#1".
"""
from __future__ import annotations

import re
from typing import Any

GATE_VERSION = "gate/0.5"
TRAP, CHANGE, STATIC, UNKNOWN = "TRAP", "CHANGE", "STATIC", "UNKNOWN-COVERAGE"
# which check an UNKNOWN-COVERAGE code belongs to (decides materiality)
SCOPE_CHANGE, SCOPE_TRADE, SCOPE_POWER, SCOPE_ALL = "change", "trade", "power", "all"

# (code, category, scope, pattern). First match wins. Both wordings are matched: the engine wording up to release
# 20261211T090315Z and the neutral wording (answerwords.py) used since; texts are matched case-insensitively.
_RULES: list[tuple[str, str, str, str]] = [
    # ---------------------------------------------------------------- CHANGE
    ("code_changed_24h", CHANGE, "", r"^code changed [0-9.]+ h ago"),
    ("contract_fresh", CHANGE, "", r"^code changed [0-9.]+ days ago \(creation\)|^contract created [0-9.]+ h ago"),
    ("code_changed_recent", CHANGE, "", r"^code changed [0-9.]+ days ago"),
    ("queued_change_due", CHANGE, "", r"^queued (?:code|power) change "),
    ("queued_change", CHANGE, "", r"^queued change "),
    ("queued_call_undecoded", CHANGE, "", r"^queued call .* to this contract"),
    ("queued_controller_action", CHANGE, "", r"^queued governance action on a controller"),
    ("governance_pending", CHANGE, "", r"^governance (?:vote/queue in progress|action on a controller of this contract awaiting)"),
    ("watched_value_changed", CHANGE, "", r"watched value on this contract changed"),
    ("safe_logic_replaced", CHANGE, "", r"^safe wallet proxy points to a contract that is not a safe"),
    ("pool_fresh", CHANGE, "", r"^main pool is [0-9]+ minutes old"),
    # ---------------------------------------------------------------- UNKNOWN-COVERAGE of the change checks
    ("queue_read_incomplete", UNKNOWN, SCOPE_CHANGE, r"^queued-change check incomplete"),
    ("upgrade_history_unavailable", UNKNOWN, SCOPE_CHANGE, r"^recent upgrade history not available"),
    ("answer_unfinished", UNKNOWN, SCOPE_ALL, r"^check not finished yet"),
    ("token_checks_unfinished", UNKNOWN, SCOPE_TRADE, r"^token checks could not finish"),
    ("no_contract_code", UNKNOWN, SCOPE_ALL, r"^address has no contract code"),
    ("source_verification_unknown", UNKNOWN, SCOPE_CHANGE, r"^source verification unknown"),
    # ---------------------------------------------------------------- TRAP: a test failed / was taxed
    ("token_paused_now", TRAP, "", r"^token transfers are paused right now"),
    ("buyers_not_selling", TRAP, "", r"wallets bought this token in its main pool"),
    ("sell_cooldown", TRAP, "", r"cannot sell (?:1 h|soon) after buying .*(?:7 days later|later) it can"),
    ("sell_fails", TRAP, "", r"simulated sell reverts|^a sell reverts|sell works now but reverts|"
                             r"cannot sell|can sell .*but not .*later|loses >= ?[0-9.]+% to the token"),
    ("tax_high", TRAP, "", r"^measured (?:sell|buy) tax|^buy-then-sell loses"),
    ("sell_tax_varies", TRAP, "", r"^sell tax (?:changes|is not constant)"),
    ("transfer_fails", TRAP, "", r"^transfer to a (?:fresh|new) wallet reverts|^a wallet-to-wallet transfer fails"),
    ("transfer_tax", TRAP, "", r"^wallet-to-wallet transfer tax"),
    ("sell_cooldown", TRAP, "", r"sell right after buy(?:ing)? reverts"),
    ("supply_mismatch", TRAP, "", r"the token's total supply|its own total supply"),
    # ---------------------------------------------------------------- TRAP switch (hold unless large + established)
    ("transfer_path_changeable", TRAP, "switch",
     r"^token (?:transfer|address|implementation) code calls .*(?:read from storage|can be changed after deployment)"),
    ("transfer_path_outside_code", TRAP, "switch", r"^token transfer code calls hard-coded outside contract"),
    ("transfer_path_sender_dependent", TRAP, "switch",
     r"^token transfer code (?:reads tx\.|reads block\.|can behave differently)|^token (?:address|implementation) code"),
    ("pool_hook", TRAP, "switch", r"pool is a uniswap v4 pool with a hook"),
    ("power_open_to_anyone", TRAP, "switch", r"^power function callable by anyone"),
    # ---------------------------------------------------------------- UNKNOWN-COVERAGE of the trading tests
    ("trade_test_not_run", UNKNOWN, SCOPE_TRADE, r"^buy/sell simulation could not run|^token: not all token checks ran"),
    ("trade_buy_failed", UNKNOWN, SCOPE_TRADE, r"^simulated buy reverted"),
    ("trade_test_inconclusive", UNKNOWN, SCOPE_TRADE, r"simulation inconclusive"),
    # ---------------------------------------------------------------- UNKNOWN-COVERAGE of WHO holds a standing power
    ("authority_not_determined", UNKNOWN, SCOPE_POWER, r"^upgradeable; upgrade authority not determined"),
    ("authority_not_classified", UNKNOWN, SCOPE_POWER,
     r"^upgrade authority (?:not understood|0x[0-9a-f]{40} is a contract of a type not identified)"),
    ("power_holder_named", STATIC, "", r": restricted to |: restricted \(reverts for other addresses\); the token's minter"),
    ("power_holder_not_determined", UNKNOWN, SCOPE_POWER,
     r"^privileged functions exist .*who controls them was not determined|^no owner\(\) found; these power functions|"
     r"^owner\(\) is renounced but these power functions|: restricted \(reverts for other addresses\)"),
    ("lp_owner_not_determined", UNKNOWN, SCOPE_POWER, r"^liquidity owner not determined"),
    ("pool_contract_not_priced", UNKNOWN, SCOPE_POWER, r"^pool contract: liquidity and price are not checked"),
    # ---------------------------------------------------------------- STATIC (standing facts: information)
    ("single_key_authority", STATIC, "", r"ends in a single key"),
    ("one_key_multisig", STATIC, "", r"one key can act alone"),
    ("timelock_no_real_delay", STATIC, "", r"delay is only [0-9]+ s|set the delay to 0 without waiting"),
    ("upgrade_executor_roles", STATIC, "", r"is an upgrade-executor contract"),
    ("token_owner_powers", STATIC, "", r"^token owner can still use:"),
    ("lp_single_key", STATIC, "", r"^liquidity can be pulled by a single key"),
    ("lp_unlocked_large_pool", STATIC, "", r"^liquidity is not locked - normal for large tokens"),
    ("unverified_source_upgradeable", STATIC, "", r"^source code not verified \(upgradeable\)"),
    ("unverified_source_fixed_code", STATIC, "", r"^source code not verified"),
    ("logic_swappable_outside_proxy", STATIC, "", r"code delegatecalls to an address"),
    ("untrusted_onchain_text", STATIC, "", r"^on-chain text contains instruction-like content"),
]
_COMPILED = [(c, cat, sc, re.compile(p, re.I)) for c, cat, sc, p in _RULES]

# the token-gap summary ("token: not all token checks passed - deep check recommended: A; B") is split into its gaps
_SUMMARY = re.compile(r"^token: (?:not all token checks passed - deep check recommended|deep check recommended \(deep=true\) - "
                      r"not every token check ran and passed): (.*)$", re.I | re.S)
_GAPS: list[tuple[str, str, str, str]] = [
    ("trade_test_not_run", UNKNOWN, SCOPE_TRADE, r"^buy/sell simulation did not run"),
    ("trade_test_not_passed", UNKNOWN, SCOPE_TRADE, r"^(?:buy/sell simulation|the buy/sell test) did not pass"),
    ("router_sell_not_passed", UNKNOWN, SCOPE_TRADE, r"^sell through the dex router .*did not run or did not pass"),
    ("router_sell_unexplained", UNKNOWN, SCOPE_TRADE, r"^a router sell reverted for a reason"),
    ("pool_size_not_read", UNKNOWN, SCOPE_TRADE, r"^pool sizes not read"),
    ("sell_fails", TRAP, "", r"^a real buyer of this token cannot sell"),
    ("token_owner_powers", STATIC, "", r"^owner powers are not ruled out"),
    ("lp_single_key", STATIC, "", r"^liquidity held by a single key"),
    ("lp_not_locked", STATIC, "", r"^liquidity lock/burn not proven"),
    ("stop_raised", STATIC, "", r"^a stop signal was raised"),
]
_GAPS_C = [(c, cat, sc, re.compile(p, re.I)) for c, cat, sc, p in _GAPS]
_POWERS_LIST = re.compile(r"^token owner can still use:\s*(.*)$", re.I)
# owner powers that work as a sell-block switch on a token (a single key can stop sells after you buy)
TRADING_SWITCH_POWERS = frozenset({"trading"})
VERDICTS = ("no_flags_found", "caution", "stop")
ACTIONS = ("pass", "hold", "block")
NON_TEXT_SIGNAL = "non-text signal"
_SUMMARY_CODE = "token_gaps"
ONESHOT, EXPOSURE = "oneshot", "exposure"
ACTION_HINTS = (ONESHOT, EXPOSURE)
# exposure only: a standing authority over the contract becomes a hold (variant I of MEASURED.md s.5)
EXPOSURE_TRIGGERS = frozenset({"single_key_authority", "one_key_multisig"})
EXPOSURE_MATERIAL = frozenset({"authority_not_determined", "authority_not_classified"})


def _obj(x: Any) -> dict:
    return x if isinstance(x, dict) else {}


def established_token(ans: dict) -> bool:
    """True only when the answer's own measurement says the main pool is large AND established (Settings
    large_pool_min_quote_reserve_eth / large_pool_min_age_days, echoed in token.large_pool_test). Missing = False."""
    tok = _obj(ans.get("token"))
    return _obj(tok.get("large_pool_test")).get("large_and_established") is True


def upgradeable(ans: dict) -> bool | None:
    prox = ans.get("proxy")
    if not isinstance(prox, dict):
        return None
    return bool(prox.get("is_proxy")) and prox.get("pattern") != "eip1167-minimal-clone"


def classify_signal(text: str) -> list[dict]:
    """One verdict signal -> one or more {code, category, scope, text} items (the token-gap summary gives one item per
    gap). A text no rule knows -> code "unclassified_signal", UNKNOWN-COVERAGE, scope "all" (holds: fail closed)."""
    t = str(text or "").strip()
    m = _SUMMARY.match(t)
    if m:
        out = []
        for gap in [g.strip() for g in m.group(1).split(";") if g.strip()]:
            for code, cat, sc, rx in _GAPS_C:
                if rx.search(gap):
                    out.append({"code": code, "category": cat, "scope": sc, "text": gap, "from": _SUMMARY_CODE})
                    break
            else:
                out.append({"code": "unclassified_signal", "category": UNKNOWN, "scope": SCOPE_ALL, "text": gap,
                            "from": _SUMMARY_CODE})
        return out
    for code, cat, sc, rx in _COMPILED:
        if rx.search(t):
            return [{"code": code, "category": cat, "scope": sc, "text": t}]
    return [{"code": "unclassified_signal", "category": UNKNOWN, "scope": SCOPE_ALL, "text": t}]


def _owner_switch(ans: dict, item: dict, switch_powers: frozenset) -> bool:
    """token_owner_powers is a trap switch when a live owner can use a sell-block power (trading by default)."""
    if item["code"] != "token_owner_powers" or item.get("from") == _SUMMARY_CODE:
        return False
    m = _POWERS_LIST.match(item["text"])
    listed = {p.strip().lower() for p in (m.group(1).split(",") if m else [])}
    found = set((_obj(_obj(_obj(ans.get("token")).get("owner_powers")).get("found"))).keys())
    return bool((listed | found) & switch_powers)


def _material(item: dict, ans: dict, est: bool, trade_not_run: str = "hold", exposure: bool = False) -> bool:
    if item["category"] != UNKNOWN:
        return False
    sc = item["scope"]
    if sc in (SCOPE_ALL, SCOPE_CHANGE):
        if item["code"] == "source_verification_unknown":
            return upgradeable(ans) is not False   # unverified + upgradeable would be a stop; unknown proxy = material
        return True
    if sc == SCOPE_TRADE:
        if item["code"] == "trade_test_not_run" and trade_not_run == "info":
            return False                           # owner option (RESULT.md): "no pool found, test did not run" = info
        return not est                             # trading tests matter on a token that is not large + established
    # SCOPE_POWER: who holds a standing power. Info, except an unidentified upgrade authority on a long exposure
    return exposure and item["code"] in EXPOSURE_MATERIAL


def evaluate(ans: Any, *, switch_powers: frozenset = TRADING_SWITCH_POWERS, trade_not_run: str = "hold",
             action_hint: str = EXPOSURE) -> dict:
    """-> the `gate` block for one public SafeToCall answer (full or text-only). Never raises on a bad answer.

    switch_powers  owner powers that count as a sell-block switch on a token that is not large + established
                   (default {"trading"}: the smallest set that keeps every labelled honeypot held, MEASURED.md s.5)
    trade_not_run  "hold" (default) or "info": what a buy/sell test that did not run (no pool found) does on a token
                   that is not large + established. Owner decision, measured in MEASURED.md s.5 (variant B).
    action_hint    "exposure" (default: an action that is not stated) or "oneshot" (see the module text). Any other
                   value counts as "exposure"."""
    hint = action_hint if action_hint in ACTION_HINTS else EXPOSURE
    exposure = hint == EXPOSURE
    out: dict = {"mode": "gate", "version": GATE_VERSION, "action": "hold", "reason": "", "verdict": None,
                 "action_hint": hint, "triggers": [], "info": []}
    if not isinstance(ans, dict):
        out["reason"] = "hold: the answer is not an object"
        return out
    v = ans.get("verdict")
    out["verdict"] = v if v in VERDICTS else None
    raw = ans.get("verdict_signals")
    # a non-text item is kept as an unknown signal (holds), never dropped: dropping it could turn a caution into a pass
    sigs = [x if isinstance(x, str) else NON_TEXT_SIGNAL for x in (raw if isinstance(raw, list) else [])]
    nc = ans.get("not_checked")
    if v not in VERDICTS:
        out["reason"] = "hold: verdict missing or not one of no_flags_found | caution | stop"
        return out
    if v == "stop":
        out["action"] = "block"
        out["reason"] = "block: " + str(ans.get("reason") or (sigs[0] if sigs else "stop"))[:300]
        out["triggers"] = classify_signal(sigs[0]) if sigs else []   # the engine lists the stop signal(s) first
        return out
    if not isinstance(nc, list) or not nc:
        out["reason"] = "hold: not_checked[] missing or empty (an answer that cannot say what it skipped is not used to pass)"
        return out
    if ans.get("complete") is False or ans.get("pending"):
        out["reason"] = "hold: the check has not finished (call again for the finished answer)"
        out["triggers"] = [{"code": "answer_unfinished", "category": UNKNOWN, "scope": SCOPE_ALL,
                            "text": "check not finished yet"}]
        return out
    if v == "no_flags_found":
        out["action"] = "pass"
        out["reason"] = "pass: no warning signal in the checks that ran; see not_checked"
        return out
    # ---- caution
    if not sigs:
        srv = _obj(ans.get("gate"))
        srv_hint = srv.get("action_hint") if srv.get("action_hint") in ACTION_HINTS else ONESHOT
        if (srv.get("action") in ACTIONS and str(srv.get("version") or "").startswith("gate/")
                and exposure and srv_hint != EXPOSURE and srv["action"] == "pass"):
            # the server passed it for a oneshot action; a long exposure needs the authority facts it did not list
            out["reason"] = ("hold: the server gate was computed for a oneshot action; for a long exposure ask with "
                             "mode=gate&action=exposure or read the full answer")
            out["source"] = "server"
            out["triggers"] = [{"code": "server_gate_oneshot", "category": UNKNOWN, "scope": SCOPE_ALL,
                                "text": "server gate computed for a oneshot action"}]
            return out
        if srv.get("action") in ACTIONS and str(srv.get("version") or "").startswith("gate/"):
            # a condensed answer (free MCP form: caution_signals_count, no texts) that carries the gate the server
            # computed on the full answer (asked with mode=gate; inside the same signature): use it
            out["action"] = srv["action"]
            out["reason"] = str(srv.get("reason") or "")[:400] or f"{srv['action']}: gate computed by the server"
            out["source"] = "server"
            codes = srv.get("trigger_codes")
            if not isinstance(codes, list) or not codes:
                trg = srv.get("triggers")
                codes = [t.get("code") for t in (trg if isinstance(trg, list) else []) if isinstance(t, dict)]
            out["triggers"] = [{"code": str(c), "category": "SERVER", "scope": "", "text": ""} for c in codes][:20]
            return out
        out["reason"] = ("hold: this answer does not list its signals (condensed answer); ask with mode=gate or "
                         "read the full answer")
        out["triggers"] = [{"code": "signals_not_listed", "category": UNKNOWN, "scope": SCOPE_ALL,
                            "text": f"{ans.get('caution_signals_count', '?')} caution signal(s) not listed"}]
        return out
    est = established_token(ans)
    for s in sigs:
        for it in classify_signal(s):
            if it["category"] == TRAP and it["scope"] == "switch":
                it = {**it, "established_token": est}
                (out["info"] if est else out["triggers"]).append(it)
            elif it["category"] == STATIC and _owner_switch(ans, it, switch_powers) and not est:
                out["triggers"].append({**it, "code": "owner_trading_switch", "category": TRAP, "scope": "switch",
                                        "established_token": est})
            elif it["category"] == STATIC and exposure and it["code"] in EXPOSURE_TRIGGERS:
                out["triggers"].append({**it, "exposure": True})
            elif it["category"] in (TRAP, CHANGE):
                out["triggers"].append(it)
            elif it["category"] == UNKNOWN:
                it = {**it, "material": _material(it, ans, est, trade_not_run, exposure)}
                (out["triggers"] if it["material"] else out["info"]).append(it)
            else:
                out["info"].append(it)
    for key in ("triggers", "info"):
        seen, kept = set(), []
        for t in out[key]:
            if (t["code"], t["text"]) not in seen:
                seen.add((t["code"], t["text"]))
                kept.append(t)
        out[key] = kept
    if out["triggers"]:
        first = out["triggers"][0]
        word = {TRAP: "trap", CHANGE: "change", UNKNOWN: "not checked",
                STATIC: "authority, long exposure"}.get(first["category"], "signal")
        out["reason"] = f"hold ({word}): {first['text'][:240]}"
        return out
    out["action"] = "pass"
    out["reason"] = ("pass: no trap, change or material gap found" +
                     ("; no single-key or unidentified upgrade authority" if exposure else "") +
                     "; the standing facts this answer lists are in gate.info and the default verdict is still caution")
    return out


def summary_codes(gate: dict) -> dict:
    """{category: [codes]} of the triggers (handy for logs and tests)."""
    out: dict = {}
    for t in gate.get("triggers") or []:
        out.setdefault(t["category"], []).append(t["code"])
    return out


# ------------------------------------------------------------------------------------------------ action hint readers
# selector -> (call, rule, word index, kind). Rules: "amount" (0 = revoke -> oneshot; at most the need -> oneshot; else
# exposure), "flag" (false = revoke -> oneshot; true -> exposure), "always" (exposure), "details" (Permit2 PermitBatch:
# one token -> by amount; several -> exposure). Selectors: keccak of the
# signature, checked in tests/test_gate_core.py. Any selector not listed here or in _BATCH_CALLS counts as oneshot (swap,
# transfer, payment, plain call).
_EXPOSURE_CALLS: dict[str, tuple[str, str, int, str]] = {
    "095ea7b3": ("approve", "amount", 1, "approval"),                      # approve(address,uint256)
    "39509351": ("increaseAllowance", "always", 1, "approval"),            # the allowance after it is not in the data
    "d505accf": ("permit (EIP-2612)", "amount", 2, "approval"),
    "8fcbaf0c": ("permit (DAI-style)", "flag", 4, "approval"),
    "a22cb465": ("setApprovalForAll", "flag", 1, "approval"),
    "87517c45": ("Permit2 approve", "amount", 2, "approval"),              # approve(address,address,uint160,uint48)
    "2b67b570": ("Permit2 permit (single)", "amount", 2, "approval"),
    "2a2d80d1": ("Permit2 permit (batch)", "details", 0, "approval"),     # one token: by amount; more: exposure
    "c04a8a10": ("approveDelegation", "amount", 1, "approval"),            # credit delegation (lending pools)
    "eecea000": ("setAuthorization", "flag", 1, "approval"),               # setAuthorization(address,bool)
    "5c19a95c": ("delegate", "always", 0, "delegation"),
    "c3cda520": ("delegateBySig", "always", 0, "delegation"),
    "6e553f65": ("deposit (ERC-4626)", "always", 0, "deposit"),            # deposit(uint256,address)
    "94bf804d": ("mint (ERC-4626)", "always", 0, "deposit"),               # mint(uint256,address)
    "617ba037": ("supply", "always", 0, "deposit"),                        # supply(address,uint256,address,uint16)
    "e8eda9df": ("deposit", "always", 0, "deposit"),                       # deposit(address,uint256,address,uint16)
    "f2b9fdb8": ("supply", "always", 0, "deposit"),                        # supply(address,uint256)
    "4232cd63": ("supplyTo", "always", 0, "deposit"),                      # supplyTo(address,address,uint256)
    "a99aad89": ("supply (market params)", "always", 0, "deposit"),
    "238d6579": ("supplyCollateral (market params)", "always", 0, "deposit"),
    "a0712d68": ("mint(uint256)", "always", 0, "deposit"),                 # lending-token mint; NFT mints share it
    "a1903eab": ("submit (stake)", "always", 0, "deposit"),                # submit(address)
    "d0e30db0": ("deposit()", "always", 0, "deposit"),
    "e7a050aa": ("depositIntoStrategy", "always", 0, "deposit"),
    "e8e33700": ("addLiquidity", "always", 0, "deposit"),
    "f305d719": ("addLiquidityETH", "always", 0, "deposit"),
    "88316456": ("mint (liquidity position)", "always", 0, "deposit"),
    "219f5d17": ("increaseLiquidity", "always", 0, "deposit"),
    "b95cac28": ("joinPool", "always", 0, "deposit"),
    "0b4c7e4d": ("add_liquidity", "always", 0, "deposit"),                 # add_liquidity(uint256[2],uint256)
    "4515cef3": ("add_liquidity", "always", 0, "deposit"),                 # add_liquidity(uint256[3],uint256)
    "b72df5de": ("add_liquidity", "always", 0, "deposit"),                 # add_liquidity(uint256[],uint256)
}
_STAYS = {"approval": "the approval stays after this transaction",
          "deposit": "the funds stay in the vault or pool after this transaction",
          "delegation": "the delegation stays after this transaction"}
_UNLIMITED = 2 ** 160 - 1          # Permit2 max (uint160); ERC-20 "unlimited" approvals are 2**256 - 1
_HEX = re.compile(r"0[xX](?:[0-9a-fA-F]{2})*")          # fullmatch
_UINT_TEXT = re.compile(r"0[xX][0-9a-fA-F]+|[0-9]+")      # fullmatch: a typed-data amount as text


def _hint(hint: str, call: str | None, why: str) -> dict:
    return {"action_hint": hint, "call": call, "why": why}


def _need(need: Any) -> int | None:
    return need if isinstance(need, int) and not isinstance(need, bool) and need >= 0 else None


def _by_amount(call: str, amount: int, need: int | None) -> dict:
    if amount == 0:
        return _hint(ONESHOT, call, "amount 0 (revokes)")
    if need is not None and amount <= need:
        return _hint(ONESHOT, call, f"exact approval: {amount} is at most the {need} this transaction needs")
    size = "unlimited approval" if amount >= _UNLIMITED else f"approval of {amount}"
    if need is None:
        return _hint(EXPOSURE, call, f"{size}; the amount this transaction needs was not given")
    return _hint(EXPOSURE, call, f"{size} is above the {need} this transaction needs")


# selector -> (name, layout, a, b). The calls inside a known batch are read one by one; one exposure call makes the
# batch exposure ("one held call holds all"). Layouts:
#   tuples      T[] at argument a; the calldata is field b of each tuple, the target is field 0
#   bytes_list  bytes[] at argument a: calls to the same contract (multicall)
#   addr_list   address[] at argument 0 (the targets) and bytes[] at argument a (the calls), the same length
#   call        one call: target at argument 0, bytes at argument a; b = the argument holding the operation (0 call,
#               1 delegatecall), -1 none
#   multisend   Safe MultiSend: packed (operation uint8, to, value, data length, data)...
#   erc7579     ERC-7579 execute(bytes32 mode, bytes executionCalldata): call type 0x00 single, 0x01 batch, 0xff
#               delegatecall; any other call type is not read
#   prefix      EntryPoint v0.7 executeUserOp: the account's own calldata follows the selector
#   ur          Universal Router execute(bytes commands, bytes[] inputs[, uint256 deadline]): one command byte per input
# A delegatecall is read like any batch only when it goes to an official Safe MultiSend / MultiSendCallOnly of the
# chain (table below) with multiSend calldata; every other delegatecall is exposure, and its target is a call to check.
# Selectors: keccak of the signature, checked in tests/test_gate_core.py.
_BATCH_CALLS: dict[str, tuple[str, str, int, int]] = {
    "252dba42": ("Multicall3 aggregate", "tuples", 0, 1),                    # aggregate((address,bytes)[])
    "c3077fa9": ("Multicall3 blockAndAggregate", "tuples", 0, 1),            # blockAndAggregate((address,bytes)[])
    "bce38bd7": ("Multicall3 tryAggregate", "tuples", 1, 1),                 # tryAggregate(bool,(address,bytes)[])
    "399542e9": ("Multicall3 tryBlockAndAggregate", "tuples", 1, 1),         # tryBlockAndAggregate(bool,(address,bytes)[])
    "82ad56cb": ("Multicall3 aggregate3", "tuples", 0, 2),                   # aggregate3((address,bool,bytes)[])
    "174dea71": ("Multicall3 aggregate3Value", "tuples", 0, 3),              # aggregate3Value((address,bool,uint256,bytes)[])
    "8d80ff0a": ("Safe multiSend", "multisend", 0, 0),                       # multiSend(bytes) (MultiSend, MultiSendCallOnly)
    "6a761202": ("Safe execTransaction", "call", 2, 3),                      # execTransaction(address,uint256,bytes,uint8,...)
    "b61d27f6": ("account execute", "call", 2, -1),                          # execute(address,uint256,bytes)
    "51945447": ("account execute (operation)", "call", 2, 3),               # execute(address,uint256,bytes,uint8)
    "7bb37428": ("Safe 4337 module executeUserOp", "call", 2, 3),            # executeUserOp(address,uint256,bytes,uint8)
    "541d63c8": ("Safe 4337 module executeUserOpWithErrorString", "call", 2, 3),
    "18dfb3c7": ("account executeBatch", "addr_list", 1, 0),                 # executeBatch(address[],bytes[])
    "47e1da2a": ("account executeBatch", "addr_list", 2, 0),                 # executeBatch(address[],uint256[],bytes[])
    "34fcd5be": ("account executeBatch", "tuples", 0, 2),                    # executeBatch((address,uint256,bytes)[])
    "e9ae5c53": ("ERC-7579 execute", "erc7579", 0, 0),                       # execute(bytes32,bytes)
    "8dd7712f": ("executeUserOp", "prefix", 0, 0),                           # executeUserOp(PackedUserOperation,bytes32)
    "ac9650d8": ("multicall", "bytes_list", 0, 0),                           # multicall(bytes[])
    "5ae401dc": ("multicall (deadline)", "bytes_list", 1, 0),                # multicall(uint256,bytes[])
    "1f0464d1": ("multicall (block hash)", "bytes_list", 1, 0),              # multicall(bytes32,bytes[])
    "3593564c": ("Universal Router execute", "ur", 0, 0),                    # execute(bytes,bytes[],uint256)
    "24856bc3": ("Universal Router execute", "ur", 0, 0),                    # execute(bytes,bytes[])
}
_MAX_DEPTH = 4                     # batches inside batches; deeper = exposure, and the calls are not checked
_MAX_CALLS = 64                    # calls read in one transaction; more = exposure, and the calls are not checked

# Universal Router commands. Source: Uniswap/universal-router contracts/libraries/Commands.sol, read at every tag
# (v1.0.0-beta.3 to 2.2.0, 17 tags) and main 96d0a4c00b9d (2026-12-08); checked in tests/test_gate_core.py. The
# command type mask is 0x1f in v1.0-v1.2, 0x3f in v1.4-2.0 and 0x7f from 2.1; when bits 0x20 and 0x40 are clear every
# version reads the same type, and types 0x00-0x10 below mean the same thing in all of them (0x10: V4_SWAP in v2, a
# Seaport purchase in v1, both one-time; 0x07 and 0x0e revert as unknown in versions that do not define them). Bit
# 0x80 (allow revert) does not change what a command does. Any other command (0x0f, 0x11 and up, or bit 0x20 / 0x40
# set: position-manager calls, sub-plans, APPROVE_ERC20, bridge deposits) is not read: exposure. V4_SWAP's own actions
# are not decoded (the command is a swap).
_UR_ONESHOT: dict[int, str] = {
    0x00: "V3_SWAP_EXACT_IN", 0x01: "V3_SWAP_EXACT_OUT", 0x02: "PERMIT2_TRANSFER_FROM", 0x04: "SWEEP",
    0x05: "TRANSFER", 0x06: "PAY_PORTION", 0x07: "PAY_PORTION_FULL_PRECISION", 0x08: "V2_SWAP_EXACT_IN",
    0x09: "V2_SWAP_EXACT_OUT", 0x0B: "WRAP_ETH", 0x0C: "UNWRAP_WETH", 0x0D: "PERMIT2_TRANSFER_FROM_BATCH",
    0x0E: "BALANCE_CHECK_ERC20", 0x10: "V4_SWAP",
}
# PERMIT2_PERMIT (0x0a) and PERMIT2_PERMIT_BATCH (0x03): the router calls Permit2 permit(owner, permit, signature);
# the gate reads that call (selector) like any Permit2 permit: by amount against the need.
_UR_PERMIT: dict[int, str] = {0x0A: "2b67b570", 0x03: "2a2d80d1"}

# Where the commands are read (gate/0.5): `to` must be an official Universal Router deployment of the chain. Source:
# Uniswap/sdks @ 6ce51181143c (2026-12-10), sdks/universal-router-sdk/src/utils/constants.ts, CHAIN_CONFIGS[chain]
# .routerConfigs (every version listed); generated by work/make_ur_table.py, which also cross-checks Uniswap/
# universal-router deploy-addresses @ 96d0a4c00b9d. The same selector anywhere else, or with no chain or no `to`, is
# not read: exposure, and the contract is checked like any call target.
_UR_DEPLOYMENTS: tuple[tuple[int, str], ...] = (  # (chain id, router address)
    (1, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"),  # V1_2
    (1, "0x66a9893cc07d91d95644aedd05d03f95e1dba8af"),  # V2_0
    (1, "0x4c82d1fbfe28c977cbb58d8c7ff8fcf9f70a2cca"),  # V2_1_1
    (1, "0x23617e59a5925b2a4bf75d73ff6711cd0b29de85"),  # V2_1_2
    (1, "0xab863e752bf67d8dcdd929eaae9be9dc83fb3bbb"),  # V2_2_0
    (5, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"),  # V1_2
    (5, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"),  # V2_0
    (11155111, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"),  # V1_2
    (11155111, "0x3a9d48ab9751398bbfa63ad67599bb04e4bdf98b"),  # V2_0
    (11155111, "0x7dfd4f31be6814d2906bde155c3e1b146eac1468"),  # V2_1_1
    (11155111, "0x7e4f6c5e954da5c61b3423d81e2277431ac043f3"),  # V2_1_2
    (11155111, "0x5093f1cded83d99ffed6602da6260672ae16787c"),  # V2_2_0
    (137, "0xec7be89e9d109e7e3fec59c222cf297125fefda2"),  # V1_2
    (137, "0x1095692a6237d83c6a72f3f5efedb9a670c49223"),  # V2_0
    (137, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"),  # V2_1_1
    (137, "0xdc264714f68d84cf29bc605589405e78bdbe7c9f"),  # V2_1_2
    (80001, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"),  # V1_2
    (80001, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"),  # V2_0
    (10, "0xcb1355ff08ab38bbce60111f1bb2b784be25d7e8"),  # V1_2
    (10, "0x851116d9223fabed8e56c0e6b8ad0c31d98b3507"),  # V2_0
    (10, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"),  # V2_1_1
    (10, "0xc09255d86db563cbc11c2fcf4a0c512e160111b4"),  # V2_1_2
    (420, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"),  # V1_2
    (420, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"),  # V2_0
    (42161, "0x5e325eda8064b456f4781070c0738d849c824258"),  # V1_2
    (42161, "0xa51afafe0263b40edaef0df8781ea9aa03e381a3"),  # V2_0
    (42161, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"),  # V2_1_1
    (42161, "0x2d01411773c8c24805306e89a41f7855c3c4fe65"),  # V2_1_2
    (421613, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"),  # V1_2
    (421613, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"),  # V2_0
    (42220, "0x643770e279d5d0733f21d6dc03a8efbabf3255b4"),  # V1_2
    (42220, "0xcb695bc5d3aa22cad1e6df07801b061a05a0233a"),  # V2_0
    (42220, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"),  # V2_1_1
    (42220, "0xe2023f3fa515cf070e07fd9d51c1d236e07843f4"),  # V2_1_2
    (44787, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"),  # V1_2
    (44787, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"),  # V2_0
    (56, "0x4dae2f939acf50408e13d58534ff8c2776d45265"),  # V1_2
    (56, "0x1906c1d672b88cd1b9ac7593301ca990f94eae07"),  # V2_0
    (56, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"),  # V2_1_1
    (56, "0xdc264714f68d84cf29bc605589405e78bdbe7c9f"),  # V2_1_2
    (43114, "0x4dae2f939acf50408e13d58534ff8c2776d45265"),  # V1_2
    (43114, "0x94b75331ae8d42c1b61065089b7d48fe14aa73b7"),  # V2_0
    (43114, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"),  # V2_1_1
    (43114, "0x661e93cca42afacb172121ef892830ca3b70f08d"),  # V2_1_2
    (84531, "0xd0872d928672ae2ff74bdb2f5130ac12229cafaf"),  # V1_2
    (84531, "0xd0872d928672ae2ff74bdb2f5130ac12229cafaf"),  # V2_0
    (8453, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"),  # V1_2
    (8453, "0x6ff5693b99212da76ad316178a184ab56d299b43"),  # V2_0
    (8453, "0xfdf682f51fe81aa4898f0ae2163d8a55c127fbc7"),  # V2_1_1
    (8453, "0xd6145b2d3f379919e8cdeda7b97e37c4b2ca9c40"),  # V2_1_2
    (8453, "0xbe2257d1aafbe6b73f67a9ac971c2f0b344bb3c5"),  # V2_2_0
    (81457, "0x643770e279d5d0733f21d6dc03a8efbabf3255b4"),  # V1_2
    (81457, "0xeabbcb3e8e415306207ef514f660a3f820025be3"),  # V2_0
    (81457, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"),  # V2_1_1
    (81457, "0x661e93cca42afacb172121ef892830ca3b70f08d"),  # V2_1_2
    (7777777, "0x2986d9721a49838ab4297b695858af7f17f38014"),  # V1_2
    (7777777, "0x3315ef7ca28db74abadc6c44570efdf06b04b020"),  # V2_0
    (7777777, "0xfdf682f51fe81aa4898f0ae2163d8a55c127fbc7"),  # V2_1_1
    (7777777, "0xf025e0fe9e331a0ef05c2ad3c4e9c64b625cda6f"),  # V2_1_2
    (324, "0x28731bcc616b5f51dd52cf2e4df0e78dd1136c06"),  # V1_2
    (324, "0x28731bcc616b5f51dd52cf2e4df0e78dd1136c06"),  # V2_0
    (480, "0x7a250d5630b4cf539739df2c5dacb4c659f2488d"),  # V1_2
    (480, "0x8ac7bee993bb44dab564ea4bc9ea67bf9eb5e743"),  # V2_0
    (480, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"),  # V2_1_1
    (480, "0xf025e0fe9e331a0ef05c2ad3c4e9c64b625cda6f"),  # V2_1_2
    (1301, "0x8909dc15e40173ff4699343b6eb8132c65e18ec6"),  # V1_2
    (1301, "0xf70536b3bcc1bd1a972dc186a2cf84cc6da6be5d"),  # V2_0
    (1301, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"),  # V2_1_1
    (1301, "0xdf38f24fe153761634be942f9d859f3dba857e95"),  # V2_1_2
    (130, "0x4d73a4411ca1c660035e4aecc8270e5dddec8c17"),  # V1_2
    (130, "0xef740bf23acae26f6492b10de645d6b98dc8eaf3"),  # V2_0
    (130, "0xfdf682f51fe81aa4898f0ae2163d8a55c127fbc7"),  # V2_1_1
    (130, "0xd1b797d92d87b688193a2b976efc8d577d204343"),  # V2_1_2
    (10143, "0x3ae6d8a282d67893e17aa70ebffb33ee5aa65893"),  # V1_2
    (10143, "0x3ae6d8a282d67893e17aa70ebffb33ee5aa65893"),  # V2_0
    (84532, "0x492e6456d9528771018deb9e87ef7750ef184104"),  # V1_2
    (84532, "0x492e6456d9528771018deb9e87ef7750ef184104"),  # V2_0
    (84532, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"),  # V2_1_1
    (84532, "0x8702463e73f74d0b6765abceb314ef07acb92650"),  # V2_1_2
    (1868, "0x0e2850543f69f678257266e0907ff9a58b3f13de"),  # V1_2
    (1868, "0x0e2850543f69f678257266e0907ff9a58b3f13de"),  # V2_0
    (1868, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"),  # V2_1_1
    (1868, "0x661e93cca42afacb172121ef892830ca3b70f08d"),  # V2_1_2
    (143, "0x0d97dc33264bfc1c226207428a79b26757fb9dc3"),  # V1_2
    (143, "0x0d97dc33264bfc1c226207428a79b26757fb9dc3"),  # V2_0
    (143, "0xfdf682f51fe81aa4898f0ae2163d8a55c127fbc7"),  # V2_1_1
    (143, "0xa6ce4f10d83dbddac17e68e1837ca9ce6a1b596e"),  # V2_1_2
    (59144, "0x661e93cca42afacb172121ef892830ca3b70f08d"),  # V2_0
    (59144, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"),  # V2_1_1
    (59144, "0xdc264714f68d84cf29bc605589405e78bdbe7c9f"),  # V2_1_2
    (4217, "0x1febb76be10aaf3a1402f04e8e835f2c382f7914"),  # V2_0
    (4217, "0xfdf682f51fe81aa4898f0ae2163d8a55c127fbc7"),  # V2_1_1
    (4217, "0x182a927119d56008d921126764bf884221b10f59"),  # V2_1_2
    (4326, "0x48fd03529d2a91be835f07f6b72f53b4aad6093d"),  # V2_0
    (4326, "0xaedd1cf4c14e833140a61e9c0d2b73a64795c823"),  # V2_1_2
    (5042, "0x4fca4a51ab4f23a7447b3284fbd7d73289a89fb1"),  # V2_1_1
    (5042, "0x8702463e73f74d0b6765abceb314ef07acb92650"),  # V2_1_2
    (4663, "0x8876789976decbfcbbbe364623c63652db8c0904"),  # V2_1_1
    (4663, "0x204faca1764b154221e35c0d20abb3c525710498"),  # V2_1_2
    (57073, "0x112908dac86e20e7241b0927479ea3bf935d1fa0"),  # V2_0
    (57073, "0x661e93cca42afacb172121ef892830ca3b70f08d"),  # V2_1_2
    (57073, "0x315e413a11ab0df498ef83873012430ca36638ae"),  # V2_2_0
    (99901, "0xa13f7611115752deb2b13813bdde16a5073e4b45"),  # V2_1_2
    (99901, "0x1b341fdd55d56f8e08409a2c25ddfad93eb03c1a"),  # V2_2_0
    (196, "0x5507749f2c558bb3e162c6e90c314c092e7372ff"),  # V2_0
    (196, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"),  # V2_1_1
    (196, "0x1cd182c94fcf42277b80dbb9060f88024809e61e"),  # V2_1_2
)
_UR_ON: dict[int, frozenset[str]] = {}
for _c, _a in _UR_DEPLOYMENTS:
    _UR_ON[_c] = _UR_ON.get(_c, frozenset()) | {_a}

# Safe MultiSend / MultiSendCallOnly per chain. Source: safe-global/safe-deployments at commit 1f94f2ca2d33
# (2026-12-09), src/assets/v{1.1.1,1.3.0,1.4.1,1.5.0}/multi_send*.json; generated by work/make_safe_table.py.
_SAFE_MULTISEND: tuple[str, ...] = (
    "0x8d29be29923b68abfdd21e541b9374737b49cdad",  # 0 v1.1.1 MultiSend (canonical)
    "0xa238cbeb142c10ef7ad8442c6d1f9e89e07e7761",  # 1 v1.3.0 MultiSend (canonical)
    "0x998739bfdaadde7c933b942a68053933098f9eda",  # 2 v1.3.0 MultiSend (eip155)
    "0x0dfcccb95225ffb03c6fbb2559b530c2b7c8a912",  # 3 v1.3.0 MultiSend (zksync)
    "0x40a2accbd92bca938b02010e17a5b8929b49130d",  # 4 v1.3.0 MultiSendCallOnly (canonical)
    "0xa1dabef33b3b82c7814b6d82a79e50f4ac44102b",  # 5 v1.3.0 MultiSendCallOnly (eip155)
    "0xf220d3b4dfb23c4ade8c88e526c1353abacbc38f",  # 6 v1.3.0 MultiSendCallOnly (zksync)
    "0x38869bf66a61cf6bdb996a6ae40d5853fd43b526",  # 7 v1.4.1 MultiSend (canonical)
    "0x309d0b190fecca8e1d5d8309a16f7e3cb133e885",  # 8 v1.4.1 MultiSend (zksync)
    "0x9641d764fc13c8b624c04430c7356c1c7c8102e2",  # 9 v1.4.1 MultiSendCallOnly (canonical)
    "0x0408ef011960d02349d50286d20531229bcef773",  # 10 v1.4.1 MultiSendCallOnly (zksync)
    "0x218543288004cd07832472d464648173c77d7eb7",  # 11 v1.5.0 MultiSend (canonical)
    "0xa83c336b20401af773b6219ba5027174338d1836",  # 12 v1.5.0 MultiSendCallOnly (canonical)
)
_SAFE_MULTISEND_CHAINS: tuple[tuple[tuple[int, ...], tuple[int, ...]], ...] = (  # (address indices, chain ids)
    ((7, 9), (
        98, 150, 151, 173, 181, 228, 263, 530, 841, 842, 938, 964, 970, 995, 1125, 1301, 1811, 2000, 2424,
        2442, 2522, 3068, 3111, 3501, 4061, 4062, 4162, 4488, 4801, 5611, 5851, 6321, 6322, 6342, 6688, 6942,
        7171, 7200, 7208, 7336, 7337, 7771, 8408, 8765, 8801, 8844, 9700, 10888, 11501, 11503, 14601, 18880,
        26888, 33111, 36888, 42421, 43419, 49321, 50312, 53302, 55244, 59902, 66665, 72080, 90001, 91342,
        97476, 97477, 98864, 98865, 98866, 98867, 98985, 105105, 205205, 210425, 325000, 381931, 444444,
        511111, 743111, 763375, 839999, 984122, 1501869, 2206132, 2632500, 3441006, 9999999, 13863860,
        20250407, 52164803, 65100004, 253368190, 994873017, 1417429182, 1570754601, 1660990954, 1952959480,
        2030232745, 30143370385, 123420000220,
    )),
    ((1, 2, 4, 5, 7, 9, 11, 12), (
        10, 50, 56, 81, 130, 137, 143, 146, 196, 204, 480, 677, 919, 988, 999, 1001, 1315, 1328, 1480, 1514,
        1672, 1874, 1875, 1924, 2201, 2221, 2222, 2391, 2818, 3338, 4217, 4221, 4326, 4441, 4663, 5000, 5003,
        5042, 5115, 5887, 6497, 6498, 7001, 8150, 8217, 8453, 9745, 9746, 10081, 10143, 11011, 13473, 13505,
        16661, 20994, 23294, 23295, 25363, 28882, 33002, 36900, 42161, 42220, 42431, 43111, 43114, 46630,
        48898, 57073, 59141, 59144, 80069, 80094, 81224, 84532, 99901, 127823, 167013, 222888, 534352, 560048,
        656476, 747474, 808813, 936485, 5042002, 6281971, 11142220, 11155111, 42424242, 999999999, 1313161554,
    )),
    ((1, 4), (
        3, 11, 12, 96, 123, 274, 291, 295, 296, 321, 322, 418, 424, 698, 943, 1008, 1115, 1116, 1807, 1890,
        1891, 1984, 1998, 2001, 2002, 2008, 2019, 2020, 2021, 2331, 3737, 4078, 4460, 4509, 4918, 4919, 5165,
        6880, 7070, 7341, 8329, 9070, 10200, 10849, 11111, 11417, 11437, 11820, 11891, 12324, 12325, 12357,
        12553, 18231, 22776, 28979, 31612, 32323, 33401, 42170, 45000, 47805, 52924, 53456, 53457, 58008,
        80084, 83291, 97435, 167008, 200101, 200202, 328527, 333999, 421611, 421613, 622277, 660279, 668668,
        764984, 978657, 1000101, 161221135, 222000222, 328527624, 333000333, 888888888, 11297108099,
        11297108109, 920637907288165,
    )),
    ((1, 2, 4, 5, 7, 9), (
        25, 44, 46, 51, 239, 250, 252, 288, 336, 360, 592, 690, 870, 1101, 1135, 1516, 1625, 1740, 1750, 1923,
        1946, 2039, 2187, 2192, 2810, 2910, 3637, 5330, 5464, 5888, 6900, 6911, 7000, 7560, 7897, 8008, 8700,
        9001, 13371, 13746, 17000, 17069, 34443, 41455, 42793, 43113, 48899, 48900, 59140, 60808, 80085, 81457,
        88882, 88888, 99999, 127001, 128123, 167000, 167009, 490000, 534351, 657468, 688689, 695569, 713715,
        5064014, 6038361, 7777777, 13374202, 94204209, 111557560, 123420111, 168587773, 531050204, 666666666,
        88153591557,
    )),
    ((1, 4, 7, 9), (
        30, 39, 40, 41, 71, 97, 114, 122, 133, 169, 177, 466, 478, 1030, 1114, 1284, 1424, 1729, 1868, 2787,
        3776, 3946, 4002, 4337, 4661, 6001, 9369, 11235, 13337, 18233, 31611, 35441, 35443, 44787, 57054,
        80001, 80002, 111188, 175188, 200810, 200901, 278701, 421614, 555666, 12227332, 476462898, 1313161555,
        1511670449,
    )),
    ((2, 5, 7, 9), (
        16, 19, 61, 106, 155, 185, 255, 314, 747, 1111, 1337, 1442, 1663, 2358, 2390, 3636, 4157, 4158, 4653,
        5124, 6398, 8192, 8194, 9728, 10242, 10243, 24101, 28802, 32769, 32770, 33101, 33139, 41923, 54211,
        56288, 57000, 84531, 688688, 6985385, 7080969, 7225878, 11155420, 21000000, 245022934,
    )),
    ((2, 5), (
        18, 28, 57, 69, 82, 108, 109, 111, 148, 179, 195, 420, 570, 588, 595, 599, 686, 787, 1230, 1231, 1294,
        1559, 4689, 5001, 6102, 7332, 7700, 8333, 8822, 10000, 10001, 17172, 25327, 30303, 43288, 71401, 71402,
        98875, 103454, 534353, 853211, 245022926,
    )),
    ((7, 9, 11, 12), (
        153, 756, 757, 1995, 5031, 7979, 13441, 32380, 49088, 88811, 88817, 181228, 190415, 369369, 1440000,
        1449000,
    )),
    ((1, 4, 7, 9, 11, 12), (
        14, 31, 1285, 1287, 1329, 1439, 1776, 2345, 4153, 4202, 47763, 11155931, 3735928814,
    )),
    ((2, 5, 7, 9, 11, 12), (
        63, 338, 545, 1112, 14800, 102030, 314159, 763373, 1666600000, 1666700000,
    )),
    ((1, 2, 4, 5), (
        43, 83, 648, 1088, 1513, 5700, 9000,
    )),
    ((3, 6), (
        280, 282, 388, 37111, 61166, 810180, 4457845,
    )),
    ((11, 12), (
        714, 5424, 9302, 38833, 613419, 843843,
    )),
    ((0, 1, 4), (
        4, 42, 246, 73799,
    )),
    ((1, 2, 3, 4, 5, 6, 7, 8, 9, 10), (
        300, 2741, 11124,
    )),
    ((0, 1, 2, 4, 5, 7, 9, 11, 12), (
        1, 100,
    )),
    ((0, 1, 4, 7, 9), (
        5, 369,
    )),
    ((1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12), (
        232, 324,
    )),
    ((1, 4, 11, 12), (
        9069, 37714555429,
    )),
    ((3, 6, 8, 10), (
        50104, 531050104,
    )),
    ((0, 7, 9), (
        88,
    )),
    ((1, 2, 3, 4, 5, 6, 7, 9), (
        240,
    )),
    ((1, 3, 4, 6, 7, 9), (
        543210,
    )),
)
_MULTISEND_ON: dict[int, frozenset[str]] = {c: frozenset(_SAFE_MULTISEND[i] for i in idx)
                                            for idx, chains in _SAFE_MULTISEND_CHAINS for c in chains}
_ADDRESS = re.compile(r"0[xX][0-9a-fA-F]{40}")          # fullmatch


def _w(p: str, pos: int) -> int | None:
    """The 32-byte word at byte position pos of hex p, or None past the end."""
    t = p[2 * pos: 2 * pos + 64]
    return int(t, 16) if len(t) == 64 else None


def _off(p: str, pos: int, rel: int) -> int | None:
    """The offset word at pos, relative to rel -> an absolute position inside p, or None when it points outside."""
    v = _w(p, pos)
    if v is None or rel + v > len(p) // 2:
        return None
    return rel + v


def _addr(p: str, pos: int) -> str | None:
    """The address word at pos -> 0x + 40 hex (lower case), or None when missing or not an address."""
    t = p[2 * pos: 2 * pos + 64]
    if len(t) != 64 or t[:24] != "0" * 24:
        return None
    return "0x" + t[24:]


def _dyn_bytes(p: str, pos: int | None) -> str | None:
    """ABI bytes whose length word is at pos -> its hex, or None when it does not fit."""
    if pos is None:
        return None
    n = _w(p, pos)
    if n is None or pos + 32 + n > len(p) // 2:
        return None
    return p[2 * (pos + 32): 2 * (pos + 32 + n)]


def _list(p: str, pos: int | None) -> list[int] | None:
    """A dynamic array of dynamic items whose length word is at pos -> the items' positions (None: unreadable or longer
    than _MAX_CALLS)."""
    if pos is None:
        return None
    n = _w(p, pos)
    if n is None or n > _MAX_CALLS:
        return None
    base = pos + 32
    out = []
    for i in range(n):
        q = _off(p, base + 32 * i, base)
        if q is None:
            return None
        out.append(q)
    return out


def _addrs(p: str, pos: int | None) -> list[str] | None:
    """A static address[] whose length word is at pos -> the addresses (None: unreadable or longer than _MAX_CALLS)."""
    if pos is None:
        return None
    n = _w(p, pos)
    if n is None or n > _MAX_CALLS:
        return None
    out = [_addr(p, pos + 32 + 32 * i) for i in range(n)]
    return None if None in out else out  # type: ignore[return-value]


def _unwrap(layout: str, p: str, a: int, b: int, self_to: str | None) -> list[tuple[str, bool, str | None]] | None:
    """One batch level: p = the arguments (hex, after the selector), self_to = the contract they are sent to ->
    [(inner calldata hex, delegatecall, target)], or None when not readable."""
    if layout == "prefix":
        return [(p, False, self_to)]
    if layout == "tuples":
        items = _list(p, _off(p, 32 * a, 0))
        if items is None:
            return None
        out = []
        for t in items:
            to = _addr(p, t)
            d = _dyn_bytes(p, _off(p, t + 32 * b, t))
            if d is None or to is None:
                return None
            out.append((d, False, to))
        return out
    if layout in ("bytes_list", "addr_list"):
        items = _list(p, _off(p, 32 * a, 0))
        tos = _addrs(p, _off(p, 0, 0)) if layout == "addr_list" else None
        if items is None or (layout == "addr_list" and (tos is None or len(tos) != len(items))):
            return None
        out = []
        for i, q in enumerate(items):
            d = _dyn_bytes(p, q)
            if d is None:
                return None
            out.append((d, False, tos[i] if tos is not None else self_to))
        return out
    if layout == "call":
        d = _dyn_bytes(p, _off(p, 32 * a, 0))
        op = 0 if b < 0 else _w(p, 32 * b)
        to = _addr(p, 0)
        if d is None or op is None or to is None:
            return None
        return [(d, op != 0, to)]
    if layout == "multisend":
        blob = _dyn_bytes(p, _off(p, 32 * a, 0))
        if blob is None:
            return None
        out, i = [], 0
        while i < len(blob):
            if len(out) >= _MAX_CALLS or len(blob) - i < 170:
                return None
            op = int(blob[i:i + 2], 16)
            n = int(blob[i + 106:i + 170], 16)
            start = i + 170
            if start + 2 * n > len(blob):
                return None
            out.append((blob[start:start + 2 * n], op != 0, "0x" + blob[i + 2:i + 42]))
            i = start + 2 * n
        return out
    if layout == "erc7579":
        if len(p) < 64:
            return None
        blob = _dyn_bytes(p, _off(p, 32, 0))
        if blob is None:
            return None
        call_type = p[:2]
        if call_type == "00":
            return [(blob[104:], False, "0x" + blob[:40])] if len(blob) >= 104 else None
        if call_type == "01":
            return _unwrap("tuples", blob, 0, 2, self_to)
        if call_type == "ff":
            return [(blob[40:], True, "0x" + blob[:40])] if len(blob) >= 40 else None
        return None
    return None


def _permit_call(t: int, inp: str | None) -> str | None:
    """A Universal Router PERMIT2_PERMIT / PERMIT2_PERMIT_BATCH input -> the Permit2 permit(owner, ...) calldata the
    router sends (owner = 0: the router fills in the sender), or None when the input is not readable."""
    if inp is None:
        return None
    size = len(inp) // 2
    if t == 0x0A:                                   # (PermitSingle: 6 words, bytes signature)
        if size < 7 * 32:
            return None
        off = int(inp[6 * 64:7 * 64], 16)
        if off < 7 * 32 or off + 32 > size:
            return None
        return _UR_PERMIT[t] + "0" * 64 + inp[:6 * 64] + f"{off + 32:064x}" + inp[7 * 64:]
    if size < 2 * 32:                               # (PermitBatch, bytes signature): two offsets
        return None
    o0, o1 = int(inp[:64], 16), int(inp[64:128], 16)
    if o0 + 32 > size or o1 + 32 > size:
        return None
    return _UR_PERMIT[t] + "0" * 64 + f"{o0 + 32:064x}" + f"{o1 + 32:064x}" + inp[128:]


def _ur_unread(to: str | None, chain: int | None) -> str | None:
    """None when `to` is an official Universal Router deployment on `chain`; else why its commands are not read."""
    if chain is None:
        return "Universal Router execute with no chain id given"
    if to is None:
        return "Universal Router execute with no destination address given"
    if to not in _UR_ON.get(chain, frozenset()):
        return (f"Universal Router execute sent to {to}, which is not an official Universal Router deployment on "
                f"chain {chain}")
    return None


def _ur(p: str, here: str, st: dict) -> bool:
    """Universal Router commands -> st (permit calls appended to leaves, unknown commands to bad). False = not readable."""
    cmds = _dyn_bytes(p, _off(p, 0, 0))
    items = _list(p, _off(p, 32, 0))
    if cmds is None or items is None or len(cmds) != 2 * len(items):
        st["why"], st["where"] = "Universal Router commands not readable (commands and inputs do not match)", here
        return False
    n = len(items)
    st["ur"] = (st["ur"] or 0) + n
    for i, q in enumerate(items):
        c = int(cmds[2 * i:2 * i + 2], 16)
        t = c & 0x1F
        if c & 0x60 or (t not in _UR_ONESHOT and t not in _UR_PERMIT):
            st["bad"].append(_hint(EXPOSURE, here, f"command {i + 1} of {n} (0x{c:02x}) is not read (unknown, or its "
                                                   "meaning depends on the router version): counted as long exposure"))
            continue
        if t in _UR_PERMIT:
            call = _permit_call(t, _dyn_bytes(p, q))
            if call is None or len(st["leaves"]) + len(st["via"]) >= _MAX_CALLS:
                st["why"], st["where"] = f"Universal Router command {i + 1} of {n} (0x{c:02x}) not readable", here
                return False
            st["leaves"].append((call, here, None, "call"))
    return True


def _leaves(h: str, depth: int, where: str, self_to: str | None, chain: int | None, st: dict) -> bool:
    """Flattens the known batch formats in calldata hex h (no 0x), sent to self_to, into st["leaves"] [(calldata hex,
    where, target, kind)]; a batch contract reached from inside the batch goes to st["via"] (it is a target too);
    structural exposure (a delegatecall that is not an official Safe MultiSend, a router command not read) goes to
    st["bad"]. -> False when a batch cannot be read, is nested too deep or holds too many calls (calls and batch
    contracts counted together)."""
    spec = _BATCH_CALLS.get(h[:8]) if len(h) >= 8 else None
    if spec is None:
        if len(st["leaves"]) + len(st["via"]) >= _MAX_CALLS:
            st["why"], st["where"] = f"more than {_MAX_CALLS} calls in one transaction", where or None
            return False
        st["leaves"].append((h, where, self_to, "call"))
        return True
    name, layout, a, b = spec
    here = f"{where} > {name}" if where else name
    if layout == "ur" and _ur_unread(self_to, chain) is not None:   # the selector elsewhere: one call, not read
        if len(st["leaves"]) + len(st["via"]) >= _MAX_CALLS:
            st["why"], st["where"] = f"more than {_MAX_CALLS} calls in one transaction", here
            return False
        st["bad"].append(_hint(EXPOSURE, here, f"{_ur_unread(self_to, chain)}: its commands are not read, counted as "
                                               "long exposure"))
        st["leaves"].append((h, here, self_to, "unread"))
        return True
    if depth >= _MAX_DEPTH:
        st["why"], st["where"] = "batches nested too deep to read", here
        return False
    if depth > 0 and self_to is not None:             # a batch contract reached from inside the batch: a target too
        if len(st["leaves"]) + len(st["via"]) >= _MAX_CALLS:
            st["why"], st["where"] = f"more than {_MAX_CALLS} calls in one transaction", here
            return False
        st["via"].append((h, here, self_to))
    if layout == "ur":
        return _ur(h[8:], here, st)
    inner = _unwrap(layout, h[8:], a, b, self_to)
    if inner is None:
        st["why"], st["where"] = f"batch not readable (or longer than {_MAX_CALLS} calls)", here
        return False
    for d, delegate, to in inner:
        if delegate:
            if to in _MULTISEND_ON.get(chain, frozenset()) and d[:8] == "8d80ff0a":   # type: ignore[arg-type]
                if not _leaves(d, depth + 1, here, to, chain, st):
                    return False
                continue
            if len(st["leaves"]) + len(st["via"]) >= _MAX_CALLS:
                st["why"], st["where"] = f"more than {_MAX_CALLS} calls in one transaction", here
                return False
            st["bad"].append(_hint(EXPOSURE, here, f"a delegatecall to {to} (not a multiSend call to an official Safe "
                                                   "MultiSend of this chain) runs its code with the sender's own "
                                                   "rights: counted as long exposure"))
            st["leaves"].append((d, here, to, "delegate"))
            continue
        if not _leaves(d, depth + 1, here, to, chain, st):
            return False
    return True


def _rule_of(h: str) -> str:
    spec = _EXPOSURE_CALLS.get(h[:8]) if len(h) >= 8 else None
    return spec[1] if spec else ""


def _details(h: str) -> list[int] | None:
    """Permit2 permit(address owner, PermitBatch, bytes) calldata -> the amounts in PermitBatch.details, or None."""
    p = h[8:]
    base = _off(p, 32, 0)
    d = _off(p, base, base) if base is not None else None
    n = _w(p, d) if d is not None else None
    if d is None or n is None or n == 0 or n > _MAX_CALLS:
        return None
    out = []
    for i in range(n):
        amt = _w(p, d + 32 + 128 * i + 32)
        if amt is None:
            return None
        out.append(amt)
    return out


def _approvals(h: str) -> int:
    """How many approvals by amount the call grants (the need is per transaction: applied only when the total is 1)."""
    r = _rule_of(h)
    if r == "amount":
        return 1
    if r == "details":
        d = _details(h)
        return len(d) if d else 1
    return 0


def _single(h: str, nd: int | None) -> dict:
    """One call that is not a batch (hex without 0x, lower case) -> {action_hint, call, why}."""
    if h == "":
        return _hint(ONESHOT, None, "no calldata (plain transfer)")
    if len(h) < 8:
        return _hint(ONESHOT, None, "no function selector (plain transfer)")
    spec = _EXPOSURE_CALLS.get(h[:8])
    if spec is None:
        return _hint(ONESHOT, None, "no standing approval, deposit or delegation in this call (swap, transfer, "
                                    "payment or plain call)")
    call, rule, idx, kind = spec
    if rule == "always":
        return _hint(EXPOSURE, call, _STAYS[kind])
    if rule == "details":
        amounts = _details(h)
        if amounts is None:
            return _hint(EXPOSURE, call, "calldata too short to read: counted as long exposure")
        if len(amounts) > 1:
            return _hint(EXPOSURE, call, f"approvals for {len(amounts)} tokens: the need is for one amount, so "
                                         + _STAYS[kind])
        return _by_amount(call, amounts[0], nd)
    w = h[8 + idx * 64: 8 + idx * 64 + 64]
    if len(w) != 64:
        return _hint(EXPOSURE, call, "calldata too short to read: counted as long exposure")
    val = int(w, 16)
    if rule == "flag":
        return _hint(ONESHOT, call, "flag false (revokes)") if val == 0 else _hint(EXPOSURE, call, _STAYS[kind])
    return _by_amount(call, val, nd)


def _batch(h: str, nd: int | None, to: str | None, chain: int | None) -> tuple[dict, dict]:
    """A known batch: every call inside is read. -> (hint, reading). The hint: a delegatecall that is not an official
    Safe MultiSend or a router command not read decides first, then the first exposure call. The need applies only when
    the batch holds at most one approval by amount (with several, which approval it is for is not known)."""
    name = _BATCH_CALLS[h[:8]][0]
    if _BATCH_CALLS[h[:8]][1] == "ur" and _ur_unread(to, chain) is not None:   # not read: one call to check as `to`
        why = _ur_unread(to, chain)
        return (_hint(EXPOSURE, name, f"{why}: its commands are not read, counted as long exposure"),
                {"batch": False, "complete": True, "why": f"not read as a batch: {why}", "calls": []})
    st: dict = {"leaves": [], "via": [], "bad": [], "ur": None, "why": None, "where": None}
    if not _leaves(h, 0, "", to, chain, st):
        return (_hint(EXPOSURE, st["where"], f"{st['why']}: counted as long exposure"),
                {"batch": True, "complete": False, "why": f"{st['why']}: its calls are not checked", "calls": []})
    leaves = st["leaves"]
    approvals = sum(_approvals(x) for x, _, _, kind in leaves if kind == "call")
    use = nd if approvals <= 1 else None
    first = st["bad"][0] if st["bad"] else None
    calls = []
    for i, (x, where, tgt, kind) in enumerate(leaves):
        if kind == "delegate":
            hint, path = EXPOSURE, f"{where} > delegatecall"
        elif kind == "unread":
            hint, path = EXPOSURE, f"{where} (commands not read)"
        else:
            r = _single(x, use)
            hint, path = r["action_hint"], (f"{where} > {r['call']}" if r["call"] else where)
            if first is None and hint == EXPOSURE:
                why = f"call {i + 1} of {len(leaves)}: {r['why']}"
                if nd is not None and use is None and _approvals(x):
                    why += f" (the need is not applied: the batch holds {approvals} approvals)"
                first = _hint(EXPOSURE, path, why)
        calls.append({"to": tgt, "data": "0x" + x, "action_hint": hint, "call": path})
    if first is None:
        parts = [f"{len(leaves)} call(s)"] if leaves or st["ur"] is None else []
        if st["ur"] is not None:
            parts.append(f"{st['ur']} Universal Router command(s)")
        first = _hint(ONESHOT, name, f"batch of {' and '.join(parts)} read: none leaves a standing "
                                                       "approval, deposit or delegation")
    for x, where, tgt in st["via"]:                   # batch contracts inside the batch: the transaction's own hint
        calls.append({"to": tgt, "data": "0x" + x, "action_hint": first["action_hint"], "call": where})
    via = f" and {len(st['via'])} batch contract(s)" if st["via"] else ""
    return first, {"batch": True, "complete": True, "why": f"{len(leaves)} call(s){via} read", "calls": calls}


def _args(data: Any, to: Any, chain_id: Any) -> tuple[str | None, str | None, int | None, dict | None]:
    """-> (hex without 0x lower case, to, chain, early hint)."""
    t = to.lower() if isinstance(to, str) and _ADDRESS.fullmatch(to) else None
    c = chain_id if isinstance(chain_id, int) and not isinstance(chain_id, bool) and chain_id >= 0 else None
    if data is None or data == "" or data == "0x" or data == "0X":
        return None, t, c, _hint(ONESHOT, None, "no calldata (plain transfer)")
    if not isinstance(data, str) or not _HEX.fullmatch(data):
        return None, t, c, _hint(EXPOSURE, None, "calldata is not 0x hex: counted as long exposure")
    return data[2:].lower(), t, c, None


def infer_action(data: Any, *, need: Any = None, to: Any = None, chain_id: Any = None) -> dict:
    """Calldata of one transaction -> {action_hint, call, why}. `need` = the token amount this transaction needs (for
    an approval: the amount the next swap or payment spends). An approval of at most `need` (or of 0) is oneshot;
    without `need` any other approval is exposure. The calls inside a known batch are read one by one (one exposure
    call = exposure); `to` (the transaction's destination) and `chain_id` let the reader follow calls to the same
    contract, a delegatecall to the chain's official Safe MultiSend and the commands of an official Universal Router
    deployment; any other delegatecall, a router call elsewhere or without a chain, a router command not read, a batch
    that cannot be read, calldata that is not 0x hex, or a listed call too short to read, is exposure.
    Pure; never raises."""
    h, t, c, early = _args(data, to, chain_id)
    if early is not None:
        return early
    nd = _need(need)
    if len(h) >= 8 and h[:8] in _BATCH_CALLS:   # type: ignore[index]
        return _batch(h, nd, t, c)[0]            # type: ignore[arg-type]
    return _single(h, nd)                        # type: ignore[arg-type]


def read_calls(data: Any, *, need: Any = None, to: Any = None, chain_id: Any = None) -> dict:
    """The calls inside a batch, for the send wrappers to check like the transaction's own `to` -> {batch, complete,
    why, calls: [{to, data, action_hint, call}]}. Not a batch: batch False, calls [] (also a Universal Router call
    that is not read: it is checked as the transaction's `to`). complete False: the batch could
    not be read (nested too deep, too many calls, bytes that do not decode), so its calls cannot be checked. A call's
    `to` is None when the reader cannot know it (the Permit2 call a Universal Router makes); its approval roles are
    still in its data. Pure; never raises."""
    h, t, c, early = _args(data, to, chain_id)
    if early is None and len(h) >= 8 and h[:8] in _BATCH_CALLS:   # type: ignore[arg-type,index]
        return _batch(h, _need(need), t, c)[1]                    # type: ignore[arg-type]
    return {"batch": False, "complete": True, "why": "not a batch", "calls": []}


def _uint(x: Any) -> int | None:
    if isinstance(x, bool):
        return None
    if isinstance(x, int):
        return x if x >= 0 else None
    if isinstance(x, str):
        t = x.strip()
        if not _UINT_TEXT.fullmatch(t):
            return None
        return int(t, 16) if t[:2] in ("0x", "0X") else int(t, 10)
    return None


def _flag(x: Any) -> bool | None:
    if isinstance(x, bool):
        return x
    if isinstance(x, int) and x in (0, 1):
        return x == 1
    if isinstance(x, str) and x.strip().lower() in ("true", "false", "0", "1"):
        return x.strip().lower() in ("true", "1")
    return None


def infer_action_typed(typed: Any, *, need: Any = None) -> dict:
    """EIP-712 typed data about to be signed -> {action_hint, call, why}. Reads the permit forms (EIP-2612 / DAI
    Permit, Permit2 PermitSingle / PermitTransferFrom / PermitWitnessTransferFrom) by amount like infer_action; batch
    permits and Delegation are exposure; any other typed data counts as exposure (a signature can grant more than it
    shows). Pure; never raises."""
    nd = _need(need)
    if not isinstance(typed, dict):
        return _hint(EXPOSURE, None, "typed data not readable: counted as long exposure")
    pt = typed.get("primaryType")
    msg = typed.get("message")
    if not isinstance(pt, str) or not isinstance(msg, dict):
        return _hint(EXPOSURE, None, "typed data without primaryType or message: counted as long exposure")

    def amount_of(call: str, x: Any) -> dict:
        v = _uint(x)
        if v is None:
            return _hint(EXPOSURE, call, "amount not readable: counted as long exposure")
        return _by_amount(call, v, nd)

    if pt == "Permit":
        if "value" in msg:
            return amount_of("permit (EIP-2612, signature)", msg.get("value"))
        if "allowed" in msg:
            f = _flag(msg.get("allowed"))
            if f is None:
                return _hint(EXPOSURE, "permit (DAI-style, signature)", "flag not readable: counted as long exposure")
            return (_hint(EXPOSURE, "permit (DAI-style, signature)", _STAYS["approval"]) if f else
                    _hint(ONESHOT, "permit (DAI-style, signature)", "flag false (revokes)"))
        return _hint(EXPOSURE, "permit (signature)", "permit without an amount (for example one token id): "
                                                       + _STAYS["approval"])
    if pt == "PermitSingle":
        return amount_of("Permit2 PermitSingle (signature)", _obj(msg.get("details")).get("amount"))
    if pt in ("PermitTransferFrom", "PermitWitnessTransferFrom"):
        return amount_of(f"Permit2 {pt} (signature)", _obj(msg.get("permitted")).get("amount"))
    if pt in ("PermitBatch", "PermitBatchTransferFrom", "PermitBatchWitnessTransferFrom"):
        return _hint(EXPOSURE, f"Permit2 {pt} (signature)", _STAYS["approval"])
    if pt == "Delegation":
        return _hint(EXPOSURE, "Delegation (signature)", _STAYS["delegation"])
    return _hint(EXPOSURE, None, f"typed data {pt[:60]} not recognised: counted as long exposure")
