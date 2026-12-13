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
              the funds are exposed for seconds. The rules above, unchanged. Default.
    exposure  an approval above the need or unlimited, setApprovalForAll, Permit2 approve, a deposit / supply / mint
              into a vault or pool, a delegation: the funds stay reachable for days. Also a hold: an upgrade or admin
              authority that ends in a single key or a 1-of-N multisig, or one that could not be identified.

infer_action(calldata, need=...) and infer_action_typed(typed_data, need=...) read the hint from what is about to be
sent or signed. Anything not readable counts as exposure (holds more, never less). The hint never relaxes a oneshot rule.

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

GATE_VERSION = "gate/0.2"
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
             action_hint: str = ONESHOT) -> dict:
    """-> the `gate` block for one public SafeToCall answer (full or text-only). Never raises on a bad answer.

    switch_powers  owner powers that count as a sell-block switch on a token that is not large + established
                   (default {"trading"}: the smallest set that keeps every labelled honeypot held, MEASURED.md s.5)
    trade_not_run  "hold" (default) or "info": what a buy/sell test that did not run (no pool found) does on a token
                   that is not large + established. Owner decision, measured in MEASURED.md s.5 (variant B).
    action_hint    "oneshot" (default) or "exposure" (see the module text). Any other value counts as "exposure"."""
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
# exposure), "flag" (false = revoke -> oneshot; true -> exposure), "always" (exposure). Selectors: keccak of the
# signature, checked in tests/test_gate_action.py. Any selector not listed counts as oneshot (swap, transfer, payment,
# plain call); calls wrapped in a multicall, a Safe transaction or a batch are not unwrapped (RESULT.md, risks).
_EXPOSURE_CALLS: dict[str, tuple[str, str, int, str]] = {
    "095ea7b3": ("approve", "amount", 1, "approval"),                      # approve(address,uint256)
    "39509351": ("increaseAllowance", "always", 1, "approval"),            # the allowance after it is not in the data
    "d505accf": ("permit (EIP-2612)", "amount", 2, "approval"),
    "8fcbaf0c": ("permit (DAI-style)", "flag", 4, "approval"),
    "a22cb465": ("setApprovalForAll", "flag", 1, "approval"),
    "87517c45": ("Permit2 approve", "amount", 2, "approval"),              # approve(address,address,uint160,uint48)
    "2b67b570": ("Permit2 permit (single)", "amount", 2, "approval"),
    "2a2d80d1": ("Permit2 permit (batch)", "always", 0, "approval"),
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


def infer_action(data: Any, *, need: Any = None) -> dict:
    """Calldata of one transaction -> {action_hint, call, why}. `need` = the token amount this transaction needs (for
    an approval: the amount the next swap or payment spends). An approval of at most `need` (or of 0) is oneshot;
    without `need` any other approval is exposure. Calldata that is not 0x hex, or a listed call too short to read,
    is exposure. Pure; never raises."""
    nd = _need(need)
    if data is None or data == "" or data == "0x" or data == "0X":
        return _hint(ONESHOT, None, "no calldata (plain transfer)")
    if not isinstance(data, str) or not _HEX.fullmatch(data):
        return _hint(EXPOSURE, None, "calldata is not 0x hex: counted as long exposure")
    h = data[2:].lower()
    if len(h) < 8:
        return _hint(ONESHOT, None, "no function selector (plain transfer)")
    spec = _EXPOSURE_CALLS.get(h[:8])
    if spec is None:
        return _hint(ONESHOT, None, "no standing approval, deposit or delegation in this call (swap, transfer, "
                                    "payment or plain call)")
    call, rule, idx, kind = spec
    if rule == "always":
        return _hint(EXPOSURE, call, _STAYS[kind])
    w = h[8 + idx * 64: 8 + idx * 64 + 64]
    if len(w) != 64:
        return _hint(EXPOSURE, call, "calldata too short to read: counted as long exposure")
    val = int(w, 16)
    if rule == "flag":
        return _hint(ONESHOT, call, "flag false (revokes)") if val == 0 else _hint(EXPOSURE, call, _STAYS[kind])
    return _by_amount(call, val, nd)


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
