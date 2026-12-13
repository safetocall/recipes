/**
 * Gate mode (opt-in): one action for an automatic gate, computed locally from a SafeToCall answer.
 * The answer itself is never changed: `verdict`, `reason`, `verdict_signals` and `not_checked` stay as the server sent
 * them, and caution stays caution.
 *
 *   block  the answer says stop (every stop blocks)
 *   hold   a trap, a change risk (changed recently, new, queued or voted change), or a material gap in the checks the
 *          gate relies on (ask a human or wait)
 *   pass   none of these; the standing facts the answer lists (for example "a single key can upgrade") are in `info`
 *
 * Port of safetocall.gate (Python package `safetocall`; the same file runs on the server), version gate/0.2.
 * The rule tables below are GENERATED from that Python module: do not edit them by hand. A signal no rule knows
 * holds (fail closed). Works on the full answer and on a text-only answer; a condensed free answer (signal count
 * only) holds unless it carries the server's own `gate` (asked with mode=gate).
 *
 * Action hint (`actionHint`): "oneshot" (default: swap, plain call, x402 payment, transfer, an approval of at most what
 * this transaction needs; the funds are exposed for seconds) or "exposure" (an approval above the need or unlimited,
 * setApprovalForAll, Permit2 approve, a deposit / supply / mint into a vault or pool, a delegation; the funds stay
 * reachable for days). With "exposure" an upgrade or admin authority that ends in a single key or a 1-of-N multisig,
 * or that could not be identified, also holds. `inferAction(calldata, {need})` and `inferActionTyped(typedData,
 * {need})` read the hint from what is about to be sent or signed; anything not readable counts as exposure.
 */

export const GATE_VERSION = "gate/0.2";
export type GateAction = "pass" | "hold" | "block";
export type GateCategory = "TRAP" | "CHANGE" | "STATIC" | "UNKNOWN-COVERAGE" | "SERVER";

export interface GateItem {
  code: string;
  category: GateCategory;
  scope: string;
  text: string;
  from?: string;
  material?: boolean;
  established_token?: boolean;
  /** Set on a standing-authority trigger that holds because the action is a long exposure. */
  exposure?: boolean;
}

export type ActionHint = "oneshot" | "exposure";

export interface GateResult {
  mode: "gate";
  version: string;
  action: GateAction;
  reason: string;
  verdict: "no_flags_found" | "caution" | "stop" | null;
  /** The action hint the gate was computed for. */
  action_hint: ActionHint;
  triggers: GateItem[];
  info: GateItem[];
  source?: "server";
}

export interface GateOptions {
  /** Owner powers that count as a sell-block switch on a token that is not large + established. Default ["trading"]. */
  switchPowers?: string[];
  /** "hold" (default) or "info": a buy/sell test that did not run (no pool found) on a token that is not established. */
  tradeNotRun?: "hold" | "info";
  /** "oneshot" (default) or "exposure"; any other value counts as "exposure". See inferAction. */
  actionHint?: ActionHint;
}

const TRAP = "TRAP";
const CHANGE = "CHANGE";
const STATIC = "STATIC";
const UNKNOWN = "UNKNOWN-COVERAGE";
const SCOPE_CHANGE = "change";
const SCOPE_TRADE = "trade";
const SCOPE_ALL = "all";
const SUMMARY_CODE = "token_gaps";
const VERDICTS = ["no_flags_found", "caution", "stop"] as const;
const ACTIONS = ["pass", "hold", "block"] as const;
export const NON_TEXT_SIGNAL = "non-text signal";
export const TRADING_SWITCH_POWERS: readonly string[] = ["trading"];
export const ACTION_HINTS: readonly ActionHint[] = ["oneshot", "exposure"];
const EXPOSURE_TRIGGERS: readonly string[] = ["one_key_multisig", "single_key_authority"];
const EXPOSURE_MATERIAL: readonly string[] = ["authority_not_classified", "authority_not_determined"];

type Rule = [string, string, string, string];
// ---- GENERATED from gatemode._RULES (first match wins; case-insensitive)
const RULES: Rule[] = [
  ["code_changed_24h", "CHANGE", "", "^code changed [0-9.]+ h ago"],
  ["contract_fresh", "CHANGE", "", "^code changed [0-9.]+ days ago \\(creation\\)|^contract created [0-9.]+ h ago"],
  ["code_changed_recent", "CHANGE", "", "^code changed [0-9.]+ days ago"],
  ["queued_change_due", "CHANGE", "", "^queued (?:code|power) change "],
  ["queued_change", "CHANGE", "", "^queued change "],
  ["queued_call_undecoded", "CHANGE", "", "^queued call .* to this contract"],
  ["queued_controller_action", "CHANGE", "", "^queued governance action on a controller"],
  ["governance_pending", "CHANGE", "", "^governance (?:vote/queue in progress|action on a controller of this contract awaiting)"],
  ["watched_value_changed", "CHANGE", "", "watched value on this contract changed"],
  ["safe_logic_replaced", "CHANGE", "", "^safe wallet proxy points to a contract that is not a safe"],
  ["pool_fresh", "CHANGE", "", "^main pool is [0-9]+ minutes old"],
  ["queue_read_incomplete", "UNKNOWN-COVERAGE", "change", "^queued-change check incomplete"],
  ["upgrade_history_unavailable", "UNKNOWN-COVERAGE", "change", "^recent upgrade history not available"],
  ["answer_unfinished", "UNKNOWN-COVERAGE", "all", "^check not finished yet"],
  ["token_checks_unfinished", "UNKNOWN-COVERAGE", "trade", "^token checks could not finish"],
  ["no_contract_code", "UNKNOWN-COVERAGE", "all", "^address has no contract code"],
  ["source_verification_unknown", "UNKNOWN-COVERAGE", "change", "^source verification unknown"],
  ["token_paused_now", "TRAP", "", "^token transfers are paused right now"],
  ["buyers_not_selling", "TRAP", "", "wallets bought this token in its main pool"],
  ["sell_cooldown", "TRAP", "", "cannot sell (?:1 h|soon) after buying .*(?:7 days later|later) it can"],
  ["sell_fails", "TRAP", "", "simulated sell reverts|^a sell reverts|sell works now but reverts|cannot sell|can sell .*but not .*later|loses >= ?[0-9.]+% to the token"],
  ["tax_high", "TRAP", "", "^measured (?:sell|buy) tax|^buy-then-sell loses"],
  ["sell_tax_varies", "TRAP", "", "^sell tax (?:changes|is not constant)"],
  ["transfer_fails", "TRAP", "", "^transfer to a (?:fresh|new) wallet reverts|^a wallet-to-wallet transfer fails"],
  ["transfer_tax", "TRAP", "", "^wallet-to-wallet transfer tax"],
  ["sell_cooldown", "TRAP", "", "sell right after buy(?:ing)? reverts"],
  ["supply_mismatch", "TRAP", "", "the token's total supply|its own total supply"],
  ["transfer_path_changeable", "TRAP", "switch", "^token (?:transfer|address|implementation) code calls .*(?:read from storage|can be changed after deployment)"],
  ["transfer_path_outside_code", "TRAP", "switch", "^token transfer code calls hard-coded outside contract"],
  ["transfer_path_sender_dependent", "TRAP", "switch", "^token transfer code (?:reads tx\\.|reads block\\.|can behave differently)|^token (?:address|implementation) code"],
  ["pool_hook", "TRAP", "switch", "pool is a uniswap v4 pool with a hook"],
  ["power_open_to_anyone", "TRAP", "switch", "^power function callable by anyone"],
  ["trade_test_not_run", "UNKNOWN-COVERAGE", "trade", "^buy/sell simulation could not run|^token: not all token checks ran"],
  ["trade_buy_failed", "UNKNOWN-COVERAGE", "trade", "^simulated buy reverted"],
  ["trade_test_inconclusive", "UNKNOWN-COVERAGE", "trade", "simulation inconclusive"],
  ["authority_not_determined", "UNKNOWN-COVERAGE", "power", "^upgradeable; upgrade authority not determined"],
  ["authority_not_classified", "UNKNOWN-COVERAGE", "power", "^upgrade authority (?:not understood|0x[0-9a-f]{40} is a contract of a type not identified)"],
  ["power_holder_named", "STATIC", "", ": restricted to |: restricted \\(reverts for other addresses\\); the token's minter"],
  ["power_holder_not_determined", "UNKNOWN-COVERAGE", "power", "^privileged functions exist .*who controls them was not determined|^no owner\\(\\) found; these power functions|^owner\\(\\) is renounced but these power functions|: restricted \\(reverts for other addresses\\)"],
  ["lp_owner_not_determined", "UNKNOWN-COVERAGE", "power", "^liquidity owner not determined"],
  ["pool_contract_not_priced", "UNKNOWN-COVERAGE", "power", "^pool contract: liquidity and price are not checked"],
  ["single_key_authority", "STATIC", "", "ends in a single key"],
  ["one_key_multisig", "STATIC", "", "one key can act alone"],
  ["timelock_no_real_delay", "STATIC", "", "delay is only [0-9]+ s|set the delay to 0 without waiting"],
  ["upgrade_executor_roles", "STATIC", "", "is an upgrade-executor contract"],
  ["token_owner_powers", "STATIC", "", "^token owner can still use:"],
  ["lp_single_key", "STATIC", "", "^liquidity can be pulled by a single key"],
  ["lp_unlocked_large_pool", "STATIC", "", "^liquidity is not locked - normal for large tokens"],
  ["unverified_source_upgradeable", "STATIC", "", "^source code not verified \\(upgradeable\\)"],
  ["unverified_source_fixed_code", "STATIC", "", "^source code not verified"],
  ["logic_swappable_outside_proxy", "STATIC", "", "code delegatecalls to an address"],
  ["untrusted_onchain_text", "STATIC", "", "^on-chain text contains instruction-like content"],
];
// ---- GENERATED from gatemode._GAPS (the token-gap summary is split into its gaps)
const GAPS: Rule[] = [
  ["trade_test_not_run", "UNKNOWN-COVERAGE", "trade", "^buy/sell simulation did not run"],
  ["trade_test_not_passed", "UNKNOWN-COVERAGE", "trade", "^(?:buy/sell simulation|the buy/sell test) did not pass"],
  ["router_sell_not_passed", "UNKNOWN-COVERAGE", "trade", "^sell through the dex router .*did not run or did not pass"],
  ["router_sell_unexplained", "UNKNOWN-COVERAGE", "trade", "^a router sell reverted for a reason"],
  ["pool_size_not_read", "UNKNOWN-COVERAGE", "trade", "^pool sizes not read"],
  ["sell_fails", "TRAP", "", "^a real buyer of this token cannot sell"],
  ["token_owner_powers", "STATIC", "", "^owner powers are not ruled out"],
  ["lp_single_key", "STATIC", "", "^liquidity held by a single key"],
  ["lp_not_locked", "STATIC", "", "^liquidity lock/burn not proven"],
  ["stop_raised", "STATIC", "", "^a stop signal was raised"],
];
const SUMMARY = new RegExp("^token: (?:not all token checks passed - deep check recommended|deep check recommended \\(deep=true\\) - not every token check ran and passed): (.*)$", "is");
const POWERS_LIST = new RegExp("^token owner can still use:\\s*(.*)$", "i");
const COMPILED = RULES.map(([c, cat, sc, p]) => [c, cat, sc, new RegExp(p, "i")] as const);
const GAPS_C = GAPS.map(([c, cat, sc, p]) => [c, cat, sc, new RegExp(p, "i")] as const);

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {});
/** Python truthiness (null, false, 0, "", [] and {} are false), so both ports read the same fields the same way. */
function truthy(v: unknown): boolean {
  if (v === null || v === undefined || v === false || v === 0 || v === "") return false;
  if (Array.isArray(v)) return v.length > 0;
  if (typeof v === "object") return Object.keys(v as Obj).length > 0;
  return true;
}
const pyStrip = (s: string): string => s.replace(/^\s+|\s+$/g, "");

/** True only when the answer's own measurement says the main pool is large AND established. Missing = false. */
export function establishedToken(ans: Obj): boolean {
  return obj(obj(ans.token).large_pool_test).large_and_established === true;
}

/** true / false from the proxy section; null when the answer has no proxy section. */
export function upgradeable(ans: Obj): boolean | null {
  const prox = ans.proxy;
  if (!prox || typeof prox !== "object" || Array.isArray(prox)) return null;
  const p = prox as Obj;
  return truthy(p.is_proxy) && p.pattern !== "eip1167-minimal-clone";
}

/** One verdict signal -> one or more items (the token-gap summary gives one item per gap). */
export function classifySignal(text: string): GateItem[] {
  const t = pyStrip(String(text ?? ""));
  const m = SUMMARY.exec(t);
  if (m) {
    const out: GateItem[] = [];
    for (const gap of m[1].split(";").map(pyStrip).filter((g) => g.length > 0)) {
      const hit = GAPS_C.find(([, , , rx]) => rx.test(gap));
      out.push(
        hit
          ? { code: hit[0], category: hit[1] as GateCategory, scope: hit[2], text: gap, from: SUMMARY_CODE }
          : { code: "unclassified_signal", category: UNKNOWN, scope: SCOPE_ALL, text: gap, from: SUMMARY_CODE },
      );
    }
    return out;
  }
  for (const [code, cat, sc, rx] of COMPILED) {
    if (rx.test(t)) return [{ code, category: cat as GateCategory, scope: sc, text: t }];
  }
  return [{ code: "unclassified_signal", category: UNKNOWN, scope: SCOPE_ALL, text: t }];
}

function ownerSwitch(ans: Obj, item: GateItem, switchPowers: readonly string[]): boolean {
  if (item.code !== "token_owner_powers" || item.from === SUMMARY_CODE) return false;
  const m = POWERS_LIST.exec(item.text);
  const listed = new Set(m ? m[1].split(",").map((p) => pyStrip(p).toLowerCase()) : []);
  for (const k of Object.keys(obj(obj(obj(ans.token).owner_powers).found))) listed.add(k);
  return switchPowers.some((p) => listed.has(p));
}

function material(item: GateItem, ans: Obj, est: boolean, tradeNotRun: string, exposure: boolean): boolean {
  if (item.category !== UNKNOWN) return false;
  const sc = item.scope;
  if (sc === SCOPE_ALL || sc === SCOPE_CHANGE) {
    if (item.code === "source_verification_unknown") return upgradeable(ans) !== false;
    return true;
  }
  if (sc === SCOPE_TRADE) {
    if (item.code === "trade_test_not_run" && tradeNotRun === "info") return false;
    return !est;
  }
  // who holds a standing power: info, except an unidentified upgrade authority on a long exposure
  return exposure && EXPOSURE_MATERIAL.includes(item.code);
}

/** The gate for one public SafeToCall answer (full, text-only or condensed). Never throws on a bad answer. */
export function evaluateGate(answer: unknown, opts: GateOptions = {}): GateResult {
  const switchPowers = opts.switchPowers ?? TRADING_SWITCH_POWERS;
  const tradeNotRun = opts.tradeNotRun ?? "hold";
  const hint: ActionHint = opts.actionHint === undefined ? "oneshot" : ACTION_HINTS.includes(opts.actionHint) ? opts.actionHint : "exposure";
  const exposure = hint === "exposure";
  const out: GateResult = {
    mode: "gate",
    version: GATE_VERSION,
    action: "hold",
    reason: "",
    verdict: null,
    action_hint: hint,
    triggers: [],
    info: [],
  };
  if (!answer || typeof answer !== "object" || Array.isArray(answer)) {
    out.reason = "hold: the answer is not an object";
    return out;
  }
  const ans = answer as Obj;
  const v = ans.verdict;
  const known = typeof v === "string" && (VERDICTS as readonly string[]).includes(v);
  out.verdict = known ? (v as GateResult["verdict"]) : null;
  const raw = ans.verdict_signals;
  const sigs = (Array.isArray(raw) ? raw : []).map((x) => (typeof x === "string" ? x : NON_TEXT_SIGNAL));
  const nc = ans.not_checked;
  if (!known) {
    out.reason = "hold: verdict missing or not one of no_flags_found | caution | stop";
    return out;
  }
  if (v === "stop") {
    out.action = "block";
    out.reason = ("block: " + String(truthy(ans.reason) ? ans.reason : sigs.length ? sigs[0] : "stop")).slice(0, 307);
    out.triggers = sigs.length ? classifySignal(sigs[0]) : [];
    return out;
  }
  if (!Array.isArray(nc) || nc.length === 0) {
    out.reason = "hold: not_checked[] missing or empty (an answer that cannot say what it skipped is not used to pass)";
    return out;
  }
  if (ans.complete === false || truthy(ans.pending)) {
    out.reason = "hold: the check has not finished (call again for the finished answer)";
    out.triggers = [{ code: "answer_unfinished", category: UNKNOWN, scope: SCOPE_ALL, text: "check not finished yet" }];
    return out;
  }
  if (v === "no_flags_found") {
    out.action = "pass";
    out.reason = "pass: no warning signal in the checks that ran; see not_checked";
    return out;
  }
  // ---- caution
  if (sigs.length === 0) {
    const srv = obj(ans.gate);
    const srvHint = (ACTION_HINTS as readonly unknown[]).includes(srv.action_hint) ? srv.action_hint : "oneshot";
    const srvOk = (ACTIONS as readonly unknown[]).includes(srv.action) && String(srv.version ?? "").startsWith("gate/");
    if (srvOk && exposure && srvHint !== "exposure" && srv.action === "pass") {
      // the server passed it for a oneshot action; a long exposure needs the authority facts it did not list
      out.reason =
        "hold: the server gate was computed for a oneshot action; for a long exposure ask with mode=gate&action=exposure or read the full answer";
      out.source = "server";
      out.triggers = [{ code: "server_gate_oneshot", category: UNKNOWN, scope: SCOPE_ALL, text: "server gate computed for a oneshot action" }];
      return out;
    }
    if (srvOk) {
      out.action = srv.action as GateAction;
      out.reason = String(srv.reason ?? "").slice(0, 400) || `${srv.action}: gate computed by the server`;
      out.source = "server";
      const codes: unknown[] =
        Array.isArray(srv.trigger_codes) && srv.trigger_codes.length
          ? srv.trigger_codes
          : (Array.isArray(srv.triggers) ? srv.triggers : [])
              .filter((t) => t && typeof t === "object" && !Array.isArray(t))
              .map((t) => (t as Obj).code);
      out.triggers = codes.slice(0, 20).map((c) => ({ code: String(c), category: "SERVER" as const, scope: "", text: "" }));
      return out;
    }
    out.reason = "hold: this answer does not list its signals (condensed answer); ask with mode=gate or read the full answer";
    out.triggers = [
      {
        code: "signals_not_listed",
        category: UNKNOWN,
        scope: SCOPE_ALL,
        text: `${ans.caution_signals_count ?? "?"} caution signal(s) not listed`,
      },
    ];
    return out;
  }
  const est = establishedToken(ans);
  for (const s of sigs) {
    for (let it of classifySignal(s)) {
      if (it.category === TRAP && it.scope === "switch") {
        it = { ...it, established_token: est };
        (est ? out.info : out.triggers).push(it);
      } else if (it.category === STATIC && ownerSwitch(ans, it, switchPowers) && !est) {
        out.triggers.push({ ...it, code: "owner_trading_switch", category: TRAP, scope: "switch", established_token: est });
      } else if (it.category === STATIC && exposure && EXPOSURE_TRIGGERS.includes(it.code)) {
        out.triggers.push({ ...it, exposure: true });
      } else if (it.category === TRAP || it.category === CHANGE) {
        out.triggers.push(it);
      } else if (it.category === UNKNOWN) {
        it = { ...it, material: material(it, ans, est, tradeNotRun, exposure) };
        (it.material ? out.triggers : out.info).push(it);
      } else {
        out.info.push(it);
      }
    }
  }
  for (const key of ["triggers", "info"] as const) {
    const seen = new Set<string>();
    out[key] = out[key].filter((t) => {
      const k = `${t.code}\u0000${t.text}`;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
  }
  if (out.triggers.length) {
    const first = out.triggers[0];
    const word =
      first.category === TRAP
        ? "trap"
        : first.category === CHANGE
          ? "change"
          : first.category === UNKNOWN
            ? "not checked"
            : first.category === STATIC
              ? "authority, long exposure"
              : "signal";
    out.reason = `hold (${word}): ${first.text.slice(0, 240)}`;
    return out;
  }
  out.action = "pass";
  out.reason =
    "pass: no trap, change or material gap found" +
    (exposure ? "; no single-key or unidentified upgrade authority" : "") +
    "; the standing facts this answer lists are in gate.info and the default verdict is still caution";
  return out;
}

/** {category: [codes]} of the triggers (logs, tests). */
export function gateSummaryCodes(gate: GateResult): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const t of gate.triggers) (out[t.category] ??= []).push(t.code);
  return out;
}

// ------------------------------------------------------------------------------------------------ action hint readers
export interface ActionInference {
  action_hint: ActionHint;
  /** The call that decided (for example "approve", "deposit (ERC-4626)"); null for a call not in the list. */
  call: string | null;
  why: string;
}
export interface InferOptions {
  /** The token amount this transaction needs (for an approval: what the next swap or payment spends). An approval of
   * at most this amount (or of 0) counts as oneshot; without it any other approval counts as exposure. */
  need?: bigint | number | null;
}

type CallSpec = [string, "amount" | "flag" | "always", number, "approval" | "deposit" | "delegation"];
// ---- GENERATED from gatemode._EXPOSURE_CALLS (selector -> call, rule, word index, kind)
const EXPOSURE_CALLS: Record<string, CallSpec> = {
  "095ea7b3": ["approve", "amount", 1, "approval"],
  "39509351": ["increaseAllowance", "always", 1, "approval"],
  "d505accf": ["permit (EIP-2612)", "amount", 2, "approval"],
  "8fcbaf0c": ["permit (DAI-style)", "flag", 4, "approval"],
  "a22cb465": ["setApprovalForAll", "flag", 1, "approval"],
  "87517c45": ["Permit2 approve", "amount", 2, "approval"],
  "2b67b570": ["Permit2 permit (single)", "amount", 2, "approval"],
  "2a2d80d1": ["Permit2 permit (batch)", "always", 0, "approval"],
  "c04a8a10": ["approveDelegation", "amount", 1, "approval"],
  "eecea000": ["setAuthorization", "flag", 1, "approval"],
  "5c19a95c": ["delegate", "always", 0, "delegation"],
  "c3cda520": ["delegateBySig", "always", 0, "delegation"],
  "6e553f65": ["deposit (ERC-4626)", "always", 0, "deposit"],
  "94bf804d": ["mint (ERC-4626)", "always", 0, "deposit"],
  "617ba037": ["supply", "always", 0, "deposit"],
  "e8eda9df": ["deposit", "always", 0, "deposit"],
  "f2b9fdb8": ["supply", "always", 0, "deposit"],
  "4232cd63": ["supplyTo", "always", 0, "deposit"],
  "a99aad89": ["supply (market params)", "always", 0, "deposit"],
  "238d6579": ["supplyCollateral (market params)", "always", 0, "deposit"],
  "a0712d68": ["mint(uint256)", "always", 0, "deposit"],
  "a1903eab": ["submit (stake)", "always", 0, "deposit"],
  "d0e30db0": ["deposit()", "always", 0, "deposit"],
  "e7a050aa": ["depositIntoStrategy", "always", 0, "deposit"],
  "e8e33700": ["addLiquidity", "always", 0, "deposit"],
  "f305d719": ["addLiquidityETH", "always", 0, "deposit"],
  "88316456": ["mint (liquidity position)", "always", 0, "deposit"],
  "219f5d17": ["increaseLiquidity", "always", 0, "deposit"],
  "b95cac28": ["joinPool", "always", 0, "deposit"],
  "0b4c7e4d": ["add_liquidity", "always", 0, "deposit"],
  "4515cef3": ["add_liquidity", "always", 0, "deposit"],
  "b72df5de": ["add_liquidity", "always", 0, "deposit"],
};
const STAYS: Record<string, string> = {"approval": "the approval stays after this transaction", "deposit": "the funds stay in the vault or pool after this transaction", "delegation": "the delegation stays after this transaction"};
const UNLIMITED = (1n << 160n) - 1n;
const HEX = /^0[xX](?:[0-9a-fA-F]{2})*$/;
const UINT_TEXT = /^(?:0[xX][0-9a-fA-F]+|[0-9]+)$/;

const mkHint = (action_hint: ActionHint, call: string | null, why: string): ActionInference => ({ action_hint, call, why });

function needOf(need: unknown): bigint | null {
  if (typeof need === "bigint") return need >= 0n ? need : null;
  if (typeof need === "number" && Number.isSafeInteger(need) && need >= 0) return BigInt(need);
  return null;
}

function byAmount(call: string, amount: bigint, need: bigint | null): ActionInference {
  if (amount === 0n) return mkHint("oneshot", call, "amount 0 (revokes)");
  if (need !== null && amount <= need) return mkHint("oneshot", call, `exact approval: ${amount} is at most the ${need} this transaction needs`);
  const size = amount >= UNLIMITED ? "unlimited approval" : `approval of ${amount}`;
  if (need === null) return mkHint("exposure", call, `${size}; the amount this transaction needs was not given`);
  return mkHint("exposure", call, `${size} is above the ${need} this transaction needs`);
}

/** Calldata of one transaction -> {action_hint, call, why}. Calldata that is not 0x hex, or a listed call too short to
 * read, counts as exposure. A call not in the list (swap, transfer, payment, plain call) is oneshot. Never throws. */
export function inferAction(data: unknown, opts: InferOptions = {}): ActionInference {
  const need = needOf(opts.need);
  if (data === null || data === undefined || data === "" || data === "0x" || data === "0X") return mkHint("oneshot", null, "no calldata (plain transfer)");
  if (typeof data !== "string" || !HEX.test(data)) return mkHint("exposure", null, "calldata is not 0x hex: counted as long exposure");
  const h = data.slice(2).toLowerCase();
  if (h.length < 8) return mkHint("oneshot", null, "no function selector (plain transfer)");
  const spec = EXPOSURE_CALLS[h.slice(0, 8)];
  if (!spec) return mkHint("oneshot", null, "no standing approval, deposit or delegation in this call (swap, transfer, payment or plain call)");
  const [call, rule, idx, kind] = spec;
  if (rule === "always") return mkHint("exposure", call, STAYS[kind]);
  const w = h.slice(8 + idx * 64, 8 + idx * 64 + 64);
  if (w.length !== 64) return mkHint("exposure", call, "calldata too short to read: counted as long exposure");
  const val = BigInt(`0x${w}`);
  if (rule === "flag") return val === 0n ? mkHint("oneshot", call, "flag false (revokes)") : mkHint("exposure", call, STAYS[kind]);
  return byAmount(call, val, need);
}

function uintOf(x: unknown): bigint | null {
  if (typeof x === "bigint") return x >= 0n ? x : null;
  if (typeof x === "number") return Number.isSafeInteger(x) && x >= 0 ? BigInt(x) : null;
  if (typeof x === "string") {
    const t = x.trim();
    return UINT_TEXT.test(t) ? BigInt(t) : null;
  }
  return null;
}

function flagOf(x: unknown): boolean | null {
  if (typeof x === "boolean") return x;
  if (x === 0 || x === 1) return x === 1;
  if (typeof x === "string" && ["true", "false", "0", "1"].includes(x.trim().toLowerCase())) return ["true", "1"].includes(x.trim().toLowerCase());
  return null;
}

/** EIP-712 typed data about to be signed -> {action_hint, call, why}. Permit forms are read by amount like
 * inferAction; batch permits and Delegation are exposure; any other typed data counts as exposure. Never throws. */
export function inferActionTyped(typed: unknown, opts: InferOptions = {}): ActionInference {
  const need = needOf(opts.need);
  if (!typed || typeof typed !== "object" || Array.isArray(typed)) return mkHint("exposure", null, "typed data not readable: counted as long exposure");
  const pt = (typed as Obj).primaryType;
  const msgRaw = (typed as Obj).message;
  if (typeof pt !== "string" || !msgRaw || typeof msgRaw !== "object" || Array.isArray(msgRaw)) {
    return mkHint("exposure", null, "typed data without primaryType or message: counted as long exposure");
  }
  const msg = msgRaw as Obj;
  const amountOf = (call: string, x: unknown): ActionInference => {
    const v = uintOf(x);
    return v === null ? mkHint("exposure", call, "amount not readable: counted as long exposure") : byAmount(call, v, need);
  };
  if (pt === "Permit") {
    if ("value" in msg) return amountOf("permit (EIP-2612, signature)", msg.value);
    if ("allowed" in msg) {
      const f = flagOf(msg.allowed);
      if (f === null) return mkHint("exposure", "permit (DAI-style, signature)", "flag not readable: counted as long exposure");
      return f ? mkHint("exposure", "permit (DAI-style, signature)", STAYS.approval) : mkHint("oneshot", "permit (DAI-style, signature)", "flag false (revokes)");
    }
    return mkHint("exposure", "permit (signature)", `permit without an amount (for example one token id): ${STAYS.approval}`);
  }
  if (pt === "PermitSingle") return amountOf("Permit2 PermitSingle (signature)", obj(msg.details).amount);
  if (pt === "PermitTransferFrom" || pt === "PermitWitnessTransferFrom") return amountOf(`Permit2 ${pt} (signature)`, obj(msg.permitted).amount);
  if (pt === "PermitBatch" || pt === "PermitBatchTransferFrom" || pt === "PermitBatchWitnessTransferFrom") {
    return mkHint("exposure", `Permit2 ${pt} (signature)`, STAYS.approval);
  }
  if (pt === "Delegation") return mkHint("exposure", "Delegation (signature)", STAYS.delegation);
  return mkHint("exposure", null, `typed data ${pt.slice(0, 60)} not recognised: counted as long exposure`);
}
