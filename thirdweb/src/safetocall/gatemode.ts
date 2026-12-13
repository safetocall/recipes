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
 * Port of safetocall.gate (Python package `safetocall`; the same file runs on the server), version gate/0.5.
 * The rule tables below are GENERATED from that Python module: do not edit them by hand. A signal no rule knows
 * holds (fail closed). Works on the full answer and on a text-only answer; a condensed free answer (signal count
 * only) holds unless it carries the server's own `gate` (asked with mode=gate).
 *
 * Action hint (`actionHint`): "oneshot" (swap, plain call, x402 payment, transfer, an approval of at most what this
 * transaction needs; the funds are exposed for seconds) or "exposure" (an approval above the need or unlimited,
 * setApprovalForAll, Permit2 approve, a deposit / supply / mint into a vault or pool, a delegation; the funds stay
 * reachable for days). With "exposure" an upgrade or admin authority that ends in a single key or a 1-of-N multisig,
 * or that could not be identified, also holds. An action that is not stated counts as "exposure" (the default).
 * `inferAction(calldata, {need, to, chainId})` and `inferActionTyped(typedData, {need})` read the hint from what is
 * about to be sent or signed. The calls inside a known batch (Multicall3, Safe MultiSend / execTransaction,
 * smart-account execute / executeBatch, ERC-7579 execute, multicall(bytes[]), the Universal Router's command list) are
 * read one by one: one exposure call makes the batch exposure. A delegatecall is read when it goes to the chain's
 * official Safe MultiSend, and the Universal Router's commands when the call goes to an official Universal Router
 * deployment of the chain (both need `to` and `chainId`); any other delegatecall, a router call elsewhere, a router
 * command not read, and anything not readable, counts as exposure. `readCalls(...)` lists the calls inside a batch so
 * that a send wrapper can check them like `to`.
 */

export const GATE_VERSION = "gate/0.5";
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
  /** "exposure" (default: an action that is not stated) or "oneshot"; any other value counts as "exposure". See
   * inferAction. */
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
  const hint: ActionHint = opts.actionHint !== undefined && ACTION_HINTS.includes(opts.actionHint) ? opts.actionHint : "exposure";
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
  /** The transaction's destination: the target of calls a batch makes to its own contract (multicall). */
  to?: string | null;
  /** The chain: a delegatecall to this chain's official Safe MultiSend is read like any batch. */
  chainId?: number | null;
}
/** One call inside a batch (readCalls). `to` is null when the reader cannot know it (the Permit2 call a Universal
 * Router makes); the approval roles are still in `data`. */
export interface InnerCall {
  to: string | null;
  data: string;
  action_hint: ActionHint;
  call: string | null;
}
export interface CallReading {
  batch: boolean;
  /** false: the batch could not be read (nested too deep, too many calls, bytes that do not decode). */
  complete: boolean;
  why: string;
  calls: InnerCall[];
}

type CallSpec = [string, "amount" | "flag" | "always" | "details", number, "approval" | "deposit" | "delegation"];
// ---- GENERATED from gatemode._EXPOSURE_CALLS (selector -> call, rule, word index, kind)
const EXPOSURE_CALLS: Record<string, CallSpec> = {
  "095ea7b3": ["approve", "amount", 1, "approval"],
  "39509351": ["increaseAllowance", "always", 1, "approval"],
  "d505accf": ["permit (EIP-2612)", "amount", 2, "approval"],
  "8fcbaf0c": ["permit (DAI-style)", "flag", 4, "approval"],
  "a22cb465": ["setApprovalForAll", "flag", 1, "approval"],
  "87517c45": ["Permit2 approve", "amount", 2, "approval"],
  "2b67b570": ["Permit2 permit (single)", "amount", 2, "approval"],
  "2a2d80d1": ["Permit2 permit (batch)", "details", 0, "approval"],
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
const ADDRESS = /^0[xX][0-9a-fA-F]{40}$/;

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

type BatchLayout = "tuples" | "bytes_list" | "addr_list" | "call" | "multisend" | "erc7579" | "prefix" | "ur";
type BatchSpec = [string, BatchLayout, number, number];
// ---- GENERATED from gatemode._BATCH_CALLS (selector -> name, layout, a, b); the layouts are described there
const BATCH_CALLS: Record<string, BatchSpec> = {
  "252dba42": ["Multicall3 aggregate", "tuples", 0, 1],
  "c3077fa9": ["Multicall3 blockAndAggregate", "tuples", 0, 1],
  "bce38bd7": ["Multicall3 tryAggregate", "tuples", 1, 1],
  "399542e9": ["Multicall3 tryBlockAndAggregate", "tuples", 1, 1],
  "82ad56cb": ["Multicall3 aggregate3", "tuples", 0, 2],
  "174dea71": ["Multicall3 aggregate3Value", "tuples", 0, 3],
  "8d80ff0a": ["Safe multiSend", "multisend", 0, 0],
  "6a761202": ["Safe execTransaction", "call", 2, 3],
  "b61d27f6": ["account execute", "call", 2, -1],
  "51945447": ["account execute (operation)", "call", 2, 3],
  "7bb37428": ["Safe 4337 module executeUserOp", "call", 2, 3],
  "541d63c8": ["Safe 4337 module executeUserOpWithErrorString", "call", 2, 3],
  "18dfb3c7": ["account executeBatch", "addr_list", 1, 0],
  "47e1da2a": ["account executeBatch", "addr_list", 2, 0],
  "34fcd5be": ["account executeBatch", "tuples", 0, 2],
  "e9ae5c53": ["ERC-7579 execute", "erc7579", 0, 0],
  "8dd7712f": ["executeUserOp", "prefix", 0, 0],
  "ac9650d8": ["multicall", "bytes_list", 0, 0],
  "5ae401dc": ["multicall (deadline)", "bytes_list", 1, 0],
  "1f0464d1": ["multicall (block hash)", "bytes_list", 1, 0],
  "3593564c": ["Universal Router execute", "ur", 0, 0],
  "24856bc3": ["Universal Router execute", "ur", 0, 0],
};
const MAX_DEPTH = 4;
const MAX_CALLS = 64;
// ---- GENERATED from gatemode._UR_ONESHOT / _UR_PERMIT (Universal Router command types; sources listed there)
const UR_ONESHOT: Record<number, string> = {"0": "V3_SWAP_EXACT_IN", "1": "V3_SWAP_EXACT_OUT", "2": "PERMIT2_TRANSFER_FROM", "4": "SWEEP", "5": "TRANSFER", "6": "PAY_PORTION", "7": "PAY_PORTION_FULL_PRECISION", "8": "V2_SWAP_EXACT_IN", "9": "V2_SWAP_EXACT_OUT", "11": "WRAP_ETH", "12": "UNWRAP_WETH", "13": "PERMIT2_TRANSFER_FROM_BATCH", "14": "BALANCE_CHECK_ERC20", "16": "V4_SWAP"};
const UR_PERMIT: Record<number, string> = {"3": "2a2d80d1", "10": "2b67b570"};
// ---- GENERATED from gatemode._SAFE_MULTISEND / _SAFE_MULTISEND_CHAINS (safe-global/safe-deployments @ 1f94f2ca2d33)
const SAFE_MULTISEND: readonly string[] = [
  "0x8d29be29923b68abfdd21e541b9374737b49cdad",
  "0xa238cbeb142c10ef7ad8442c6d1f9e89e07e7761",
  "0x998739bfdaadde7c933b942a68053933098f9eda",
  "0x0dfcccb95225ffb03c6fbb2559b530c2b7c8a912",
  "0x40a2accbd92bca938b02010e17a5b8929b49130d",
  "0xa1dabef33b3b82c7814b6d82a79e50f4ac44102b",
  "0xf220d3b4dfb23c4ade8c88e526c1353abacbc38f",
  "0x38869bf66a61cf6bdb996a6ae40d5853fd43b526",
  "0x309d0b190fecca8e1d5d8309a16f7e3cb133e885",
  "0x9641d764fc13c8b624c04430c7356c1c7c8102e2",
  "0x0408ef011960d02349d50286d20531229bcef773",
  "0x218543288004cd07832472d464648173c77d7eb7",
  "0xa83c336b20401af773b6219ba5027174338d1836",
];
const SAFE_MULTISEND_CHAINS: ReadonlyArray<readonly [readonly number[], readonly number[]]> = [
  [[7, 9], [98, 150, 151, 173, 181, 228, 263, 530, 841, 842, 938, 964, 970, 995, 1125, 1301, 1811, 2000, 2424, 2442, 2522, 3068, 3111, 3501, 4061, 4062, 4162, 4488, 4801, 5611, 5851, 6321, 6322, 6342, 6688, 6942, 7171, 7200, 7208, 7336, 7337, 7771, 8408, 8765, 8801, 8844, 9700, 10888, 11501, 11503, 14601, 18880, 26888, 33111, 36888, 42421, 43419, 49321, 50312, 53302, 55244, 59902, 66665, 72080, 90001, 91342, 97476, 97477, 98864, 98865, 98866, 98867, 98985, 105105, 205205, 210425, 325000, 381931, 444444, 511111, 743111, 763375, 839999, 984122, 1501869, 2206132, 2632500, 3441006, 9999999, 13863860, 20250407, 52164803, 65100004, 253368190, 994873017, 1417429182, 1570754601, 1660990954, 1952959480, 2030232745, 30143370385, 123420000220]],
  [[1, 2, 4, 5, 7, 9, 11, 12], [10, 50, 56, 81, 130, 137, 143, 146, 196, 204, 480, 677, 919, 988, 999, 1001, 1315, 1328, 1480, 1514, 1672, 1874, 1875, 1924, 2201, 2221, 2222, 2391, 2818, 3338, 4217, 4221, 4326, 4441, 4663, 5000, 5003, 5042, 5115, 5887, 6497, 6498, 7001, 8150, 8217, 8453, 9745, 9746, 10081, 10143, 11011, 13473, 13505, 16661, 20994, 23294, 23295, 25363, 28882, 33002, 36900, 42161, 42220, 42431, 43111, 43114, 46630, 48898, 57073, 59141, 59144, 80069, 80094, 81224, 84532, 99901, 127823, 167013, 222888, 534352, 560048, 656476, 747474, 808813, 936485, 5042002, 6281971, 11142220, 11155111, 42424242, 999999999, 1313161554]],
  [[1, 4], [3, 11, 12, 96, 123, 274, 291, 295, 296, 321, 322, 418, 424, 698, 943, 1008, 1115, 1116, 1807, 1890, 1891, 1984, 1998, 2001, 2002, 2008, 2019, 2020, 2021, 2331, 3737, 4078, 4460, 4509, 4918, 4919, 5165, 6880, 7070, 7341, 8329, 9070, 10200, 10849, 11111, 11417, 11437, 11820, 11891, 12324, 12325, 12357, 12553, 18231, 22776, 28979, 31612, 32323, 33401, 42170, 45000, 47805, 52924, 53456, 53457, 58008, 80084, 83291, 97435, 167008, 200101, 200202, 328527, 333999, 421611, 421613, 622277, 660279, 668668, 764984, 978657, 1000101, 161221135, 222000222, 328527624, 333000333, 888888888, 11297108099, 11297108109, 920637907288165]],
  [[1, 2, 4, 5, 7, 9], [25, 44, 46, 51, 239, 250, 252, 288, 336, 360, 592, 690, 870, 1101, 1135, 1516, 1625, 1740, 1750, 1923, 1946, 2039, 2187, 2192, 2810, 2910, 3637, 5330, 5464, 5888, 6900, 6911, 7000, 7560, 7897, 8008, 8700, 9001, 13371, 13746, 17000, 17069, 34443, 41455, 42793, 43113, 48899, 48900, 59140, 60808, 80085, 81457, 88882, 88888, 99999, 127001, 128123, 167000, 167009, 490000, 534351, 657468, 688689, 695569, 713715, 5064014, 6038361, 7777777, 13374202, 94204209, 111557560, 123420111, 168587773, 531050204, 666666666, 88153591557]],
  [[1, 4, 7, 9], [30, 39, 40, 41, 71, 97, 114, 122, 133, 169, 177, 466, 478, 1030, 1114, 1284, 1424, 1729, 1868, 2787, 3776, 3946, 4002, 4337, 4661, 6001, 9369, 11235, 13337, 18233, 31611, 35441, 35443, 44787, 57054, 80001, 80002, 111188, 175188, 200810, 200901, 278701, 421614, 555666, 12227332, 476462898, 1313161555, 1511670449]],
  [[2, 5, 7, 9], [16, 19, 61, 106, 155, 185, 255, 314, 747, 1111, 1337, 1442, 1663, 2358, 2390, 3636, 4157, 4158, 4653, 5124, 6398, 8192, 8194, 9728, 10242, 10243, 24101, 28802, 32769, 32770, 33101, 33139, 41923, 54211, 56288, 57000, 84531, 688688, 6985385, 7080969, 7225878, 11155420, 21000000, 245022934]],
  [[2, 5], [18, 28, 57, 69, 82, 108, 109, 111, 148, 179, 195, 420, 570, 588, 595, 599, 686, 787, 1230, 1231, 1294, 1559, 4689, 5001, 6102, 7332, 7700, 8333, 8822, 10000, 10001, 17172, 25327, 30303, 43288, 71401, 71402, 98875, 103454, 534353, 853211, 245022926]],
  [[7, 9, 11, 12], [153, 756, 757, 1995, 5031, 7979, 13441, 32380, 49088, 88811, 88817, 181228, 190415, 369369, 1440000, 1449000]],
  [[1, 4, 7, 9, 11, 12], [14, 31, 1285, 1287, 1329, 1439, 1776, 2345, 4153, 4202, 47763, 11155931, 3735928814]],
  [[2, 5, 7, 9, 11, 12], [63, 338, 545, 1112, 14800, 102030, 314159, 763373, 1666600000, 1666700000]],
  [[1, 2, 4, 5], [43, 83, 648, 1088, 1513, 5700, 9000]],
  [[3, 6], [280, 282, 388, 37111, 61166, 810180, 4457845]],
  [[11, 12], [714, 5424, 9302, 38833, 613419, 843843]],
  [[0, 1, 4], [4, 42, 246, 73799]],
  [[1, 2, 3, 4, 5, 6, 7, 8, 9, 10], [300, 2741, 11124]],
  [[0, 1, 2, 4, 5, 7, 9, 11, 12], [1, 100]],
  [[0, 1, 4, 7, 9], [5, 369]],
  [[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], [232, 324]],
  [[1, 4, 11, 12], [9069, 37714555429]],
  [[3, 6, 8, 10], [50104, 531050104]],
  [[0, 7, 9], [88]],
  [[1, 2, 3, 4, 5, 6, 7, 9], [240]],
  [[1, 3, 4, 6, 7, 9], [543210]],
];
const MULTISEND_ON = new Map<number, ReadonlySet<string>>();
for (const [idx, chains] of SAFE_MULTISEND_CHAINS) {
  const set = new Set(idx.map((i) => SAFE_MULTISEND[i]));
  for (const c of chains) MULTISEND_ON.set(c, set);
}
// ---- GENERATED from gatemode._UR_DEPLOYMENTS (Uniswap/sdks @ 6ce51181143c, universal-router-sdk CHAIN_CONFIGS):
// the Universal Router's commands are read when `to` is one of these on the chain
const UR_DEPLOYMENTS: ReadonlyArray<readonly [number, string]> = [
  [1, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"],
  [1, "0x66a9893cc07d91d95644aedd05d03f95e1dba8af"],
  [1, "0x4c82d1fbfe28c977cbb58d8c7ff8fcf9f70a2cca"],
  [1, "0x23617e59a5925b2a4bf75d73ff6711cd0b29de85"],
  [1, "0xab863e752bf67d8dcdd929eaae9be9dc83fb3bbb"],
  [5, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"],
  [5, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"],
  [11155111, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"],
  [11155111, "0x3a9d48ab9751398bbfa63ad67599bb04e4bdf98b"],
  [11155111, "0x7dfd4f31be6814d2906bde155c3e1b146eac1468"],
  [11155111, "0x7e4f6c5e954da5c61b3423d81e2277431ac043f3"],
  [11155111, "0x5093f1cded83d99ffed6602da6260672ae16787c"],
  [137, "0xec7be89e9d109e7e3fec59c222cf297125fefda2"],
  [137, "0x1095692a6237d83c6a72f3f5efedb9a670c49223"],
  [137, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"],
  [137, "0xdc264714f68d84cf29bc605589405e78bdbe7c9f"],
  [80001, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"],
  [80001, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"],
  [10, "0xcb1355ff08ab38bbce60111f1bb2b784be25d7e8"],
  [10, "0x851116d9223fabed8e56c0e6b8ad0c31d98b3507"],
  [10, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"],
  [10, "0xc09255d86db563cbc11c2fcf4a0c512e160111b4"],
  [420, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"],
  [420, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"],
  [42161, "0x5e325eda8064b456f4781070c0738d849c824258"],
  [42161, "0xa51afafe0263b40edaef0df8781ea9aa03e381a3"],
  [42161, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"],
  [42161, "0x2d01411773c8c24805306e89a41f7855c3c4fe65"],
  [421613, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"],
  [421613, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"],
  [42220, "0x643770e279d5d0733f21d6dc03a8efbabf3255b4"],
  [42220, "0xcb695bc5d3aa22cad1e6df07801b061a05a0233a"],
  [42220, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"],
  [42220, "0xe2023f3fa515cf070e07fd9d51c1d236e07843f4"],
  [44787, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"],
  [44787, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"],
  [56, "0x4dae2f939acf50408e13d58534ff8c2776d45265"],
  [56, "0x1906c1d672b88cd1b9ac7593301ca990f94eae07"],
  [56, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"],
  [56, "0xdc264714f68d84cf29bc605589405e78bdbe7c9f"],
  [43114, "0x4dae2f939acf50408e13d58534ff8c2776d45265"],
  [43114, "0x94b75331ae8d42c1b61065089b7d48fe14aa73b7"],
  [43114, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"],
  [43114, "0x661e93cca42afacb172121ef892830ca3b70f08d"],
  [84531, "0xd0872d928672ae2ff74bdb2f5130ac12229cafaf"],
  [84531, "0xd0872d928672ae2ff74bdb2f5130ac12229cafaf"],
  [8453, "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"],
  [8453, "0x6ff5693b99212da76ad316178a184ab56d299b43"],
  [8453, "0xfdf682f51fe81aa4898f0ae2163d8a55c127fbc7"],
  [8453, "0xd6145b2d3f379919e8cdeda7b97e37c4b2ca9c40"],
  [8453, "0xbe2257d1aafbe6b73f67a9ac971c2f0b344bb3c5"],
  [81457, "0x643770e279d5d0733f21d6dc03a8efbabf3255b4"],
  [81457, "0xeabbcb3e8e415306207ef514f660a3f820025be3"],
  [81457, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"],
  [81457, "0x661e93cca42afacb172121ef892830ca3b70f08d"],
  [7777777, "0x2986d9721a49838ab4297b695858af7f17f38014"],
  [7777777, "0x3315ef7ca28db74abadc6c44570efdf06b04b020"],
  [7777777, "0xfdf682f51fe81aa4898f0ae2163d8a55c127fbc7"],
  [7777777, "0xf025e0fe9e331a0ef05c2ad3c4e9c64b625cda6f"],
  [324, "0x28731bcc616b5f51dd52cf2e4df0e78dd1136c06"],
  [324, "0x28731bcc616b5f51dd52cf2e4df0e78dd1136c06"],
  [480, "0x7a250d5630b4cf539739df2c5dacb4c659f2488d"],
  [480, "0x8ac7bee993bb44dab564ea4bc9ea67bf9eb5e743"],
  [480, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"],
  [480, "0xf025e0fe9e331a0ef05c2ad3c4e9c64b625cda6f"],
  [1301, "0x8909dc15e40173ff4699343b6eb8132c65e18ec6"],
  [1301, "0xf70536b3bcc1bd1a972dc186a2cf84cc6da6be5d"],
  [1301, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"],
  [1301, "0xdf38f24fe153761634be942f9d859f3dba857e95"],
  [130, "0x4d73a4411ca1c660035e4aecc8270e5dddec8c17"],
  [130, "0xef740bf23acae26f6492b10de645d6b98dc8eaf3"],
  [130, "0xfdf682f51fe81aa4898f0ae2163d8a55c127fbc7"],
  [130, "0xd1b797d92d87b688193a2b976efc8d577d204343"],
  [10143, "0x3ae6d8a282d67893e17aa70ebffb33ee5aa65893"],
  [10143, "0x3ae6d8a282d67893e17aa70ebffb33ee5aa65893"],
  [84532, "0x492e6456d9528771018deb9e87ef7750ef184104"],
  [84532, "0x492e6456d9528771018deb9e87ef7750ef184104"],
  [84532, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"],
  [84532, "0x8702463e73f74d0b6765abceb314ef07acb92650"],
  [1868, "0x0e2850543f69f678257266e0907ff9a58b3f13de"],
  [1868, "0x0e2850543f69f678257266e0907ff9a58b3f13de"],
  [1868, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"],
  [1868, "0x661e93cca42afacb172121ef892830ca3b70f08d"],
  [143, "0x0d97dc33264bfc1c226207428a79b26757fb9dc3"],
  [143, "0x0d97dc33264bfc1c226207428a79b26757fb9dc3"],
  [143, "0xfdf682f51fe81aa4898f0ae2163d8a55c127fbc7"],
  [143, "0xa6ce4f10d83dbddac17e68e1837ca9ce6a1b596e"],
  [59144, "0x661e93cca42afacb172121ef892830ca3b70f08d"],
  [59144, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"],
  [59144, "0xdc264714f68d84cf29bc605589405e78bdbe7c9f"],
  [4217, "0x1febb76be10aaf3a1402f04e8e835f2c382f7914"],
  [4217, "0xfdf682f51fe81aa4898f0ae2163d8a55c127fbc7"],
  [4217, "0x182a927119d56008d921126764bf884221b10f59"],
  [4326, "0x48fd03529d2a91be835f07f6b72f53b4aad6093d"],
  [4326, "0xaedd1cf4c14e833140a61e9c0d2b73a64795c823"],
  [5042, "0x4fca4a51ab4f23a7447b3284fbd7d73289a89fb1"],
  [5042, "0x8702463e73f74d0b6765abceb314ef07acb92650"],
  [4663, "0x8876789976decbfcbbbe364623c63652db8c0904"],
  [4663, "0x204faca1764b154221e35c0d20abb3c525710498"],
  [57073, "0x112908dac86e20e7241b0927479ea3bf935d1fa0"],
  [57073, "0x661e93cca42afacb172121ef892830ca3b70f08d"],
  [57073, "0x315e413a11ab0df498ef83873012430ca36638ae"],
  [99901, "0xa13f7611115752deb2b13813bdde16a5073e4b45"],
  [99901, "0x1b341fdd55d56f8e08409a2c25ddfad93eb03c1a"],
  [196, "0x5507749f2c558bb3e162c6e90c314c092e7372ff"],
  [196, "0x8b844f885672f333bc0042cb669255f93a4c1e6b"],
  [196, "0x1cd182c94fcf42277b80dbb9060f88024809e61e"],
];
const UR_ON = new Map<number, Set<string>>();
for (const [c, a] of UR_DEPLOYMENTS) {
  if (!UR_ON.has(c)) UR_ON.set(c, new Set());
  UR_ON.get(c)!.add(a);
}

/** null when `to` is an official Universal Router deployment on `chain`; else why its commands are not read. */
function urUnread(to: string | null, chain: number | null): string | null {
  if (chain === null) return "Universal Router execute with no chain id given";
  if (to === null) return "Universal Router execute with no destination address given";
  if (!(UR_ON.get(chain)?.has(to) ?? false)) return `Universal Router execute sent to ${to}, which is not an official Universal Router deployment on chain ${chain}`;
  return null;
}

/** The 32-byte word at byte position pos of hex p, or null past the end. */
function wordAt(p: string, pos: number): bigint | null {
  const t = p.slice(2 * pos, 2 * pos + 64);
  return t.length === 64 ? BigInt(`0x${t}`) : null;
}

/** The offset word at pos, relative to rel -> an absolute position inside p, or null when it points outside. */
function offAt(p: string, pos: number, rel: number): number | null {
  const v = wordAt(p, pos);
  if (v === null || BigInt(rel) + v > BigInt(Math.floor(p.length / 2))) return null;
  return rel + Number(v);
}

/** The address word at pos -> 0x + 40 hex (lower case), or null when missing or not an address. */
function addrAt(p: string, pos: number): string | null {
  const t = p.slice(2 * pos, 2 * pos + 64);
  if (t.length !== 64 || t.slice(0, 24) !== "0".repeat(24)) return null;
  return `0x${t.slice(24)}`;
}

/** ABI bytes whose length word is at pos -> its hex, or null when it does not fit. */
function dynBytes(p: string, pos: number | null): string | null {
  if (pos === null) return null;
  const n = wordAt(p, pos);
  if (n === null || BigInt(pos) + 32n + n > BigInt(Math.floor(p.length / 2))) return null;
  return p.slice(2 * (pos + 32), 2 * (pos + 32 + Number(n)));
}

/** A dynamic array of dynamic items whose length word is at pos -> the items' positions (null: unreadable or longer
 * than MAX_CALLS). */
function listAt(p: string, pos: number | null): number[] | null {
  if (pos === null) return null;
  const n = wordAt(p, pos);
  if (n === null || n > BigInt(MAX_CALLS)) return null;
  const base = pos + 32;
  const out: number[] = [];
  for (let i = 0; i < Number(n); i++) {
    const q = offAt(p, base + 32 * i, base);
    if (q === null) return null;
    out.push(q);
  }
  return out;
}

/** A static address[] whose length word is at pos -> the addresses (null: unreadable or longer than MAX_CALLS). */
function addrsAt(p: string, pos: number | null): string[] | null {
  if (pos === null) return null;
  const n = wordAt(p, pos);
  if (n === null || n > BigInt(MAX_CALLS)) return null;
  const out: string[] = [];
  for (let i = 0; i < Number(n); i++) {
    const a = addrAt(p, pos + 32 + 32 * i);
    if (a === null) return null;
    out.push(a);
  }
  return out;
}

type Inner = [string, boolean, string | null];

/** One batch level: p = the arguments (hex, after the selector), selfTo = the contract they are sent to ->
 * [inner calldata hex, delegatecall, target][], or null when not readable. */
function unwrap(layout: BatchLayout, p: string, a: number, b: number, selfTo: string | null): Inner[] | null {
  if (layout === "prefix") return [[p, false, selfTo]];
  if (layout === "tuples") {
    const items = listAt(p, offAt(p, 32 * a, 0));
    if (items === null) return null;
    const out: Inner[] = [];
    for (const t of items) {
      const to = addrAt(p, t);
      const d = dynBytes(p, offAt(p, t + 32 * b, t));
      if (d === null || to === null) return null;
      out.push([d, false, to]);
    }
    return out;
  }
  if (layout === "bytes_list" || layout === "addr_list") {
    const items = listAt(p, offAt(p, 32 * a, 0));
    const tos = layout === "addr_list" ? addrsAt(p, offAt(p, 0, 0)) : null;
    if (items === null || (layout === "addr_list" && (tos === null || tos.length !== items.length))) return null;
    const out: Inner[] = [];
    for (let i = 0; i < items.length; i++) {
      const d = dynBytes(p, items[i]);
      if (d === null) return null;
      out.push([d, false, tos !== null ? tos[i] : selfTo]);
    }
    return out;
  }
  if (layout === "call") {
    const d = dynBytes(p, offAt(p, 32 * a, 0));
    const op = b < 0 ? 0n : wordAt(p, 32 * b);
    const to = addrAt(p, 0);
    if (d === null || op === null || to === null) return null;
    return [[d, op !== 0n, to]];
  }
  if (layout === "multisend") {
    const blob = dynBytes(p, offAt(p, 32 * a, 0));
    if (blob === null) return null;
    const out: Inner[] = [];
    let i = 0;
    while (i < blob.length) {
      if (out.length >= MAX_CALLS || blob.length - i < 170) return null;
      const op = parseInt(blob.slice(i, i + 2), 16);
      const n = BigInt(`0x${blob.slice(i + 106, i + 170)}`);
      const start = i + 170;
      if (BigInt(start) + 2n * n > BigInt(blob.length)) return null;
      const end = start + 2 * Number(n);
      out.push([blob.slice(start, end), op !== 0, `0x${blob.slice(i + 2, i + 42)}`]);
      i = end;
    }
    return out;
  }
  if (layout === "erc7579") {
    if (p.length < 64) return null;
    const blob = dynBytes(p, offAt(p, 32, 0));
    if (blob === null) return null;
    const callType = p.slice(0, 2);
    if (callType === "00") return blob.length >= 104 ? [[blob.slice(104), false, `0x${blob.slice(0, 40)}`]] : null;
    if (callType === "01") return unwrap("tuples", blob, 0, 2, selfTo);
    if (callType === "ff") return blob.length >= 40 ? [[blob.slice(40), true, `0x${blob.slice(0, 40)}`]] : null;
    return null;
  }
  return null;
}

const hex64 = (n: bigint | number) => BigInt(n).toString(16).padStart(64, "0");

/** A Universal Router PERMIT2_PERMIT / PERMIT2_PERMIT_BATCH input -> the Permit2 permit(owner, ...) calldata the
 * router sends (owner = 0: the router fills in the sender), or null when the input is not readable. */
function permitCall(t: number, inp: string | null): string | null {
  if (inp === null) return null;
  const size = Math.floor(inp.length / 2);
  if (t === 0x0a) {
    if (size < 7 * 32) return null;
    const off = BigInt(`0x${inp.slice(6 * 64, 7 * 64)}`);
    if (off < 7n * 32n || off + 32n > BigInt(size)) return null;
    return UR_PERMIT[t] + "0".repeat(64) + inp.slice(0, 6 * 64) + hex64(off + 32n) + inp.slice(7 * 64);
  }
  if (size < 2 * 32) return null;
  const o0 = BigInt(`0x${inp.slice(0, 64)}`);
  const o1 = BigInt(`0x${inp.slice(64, 128)}`);
  if (o0 + 32n > BigInt(size) || o1 + 32n > BigInt(size)) return null;
  return UR_PERMIT[t] + "0".repeat(64) + hex64(o0 + 32n) + hex64(o1 + 32n) + inp.slice(128);
}

type Leaf = [string, string, string | null, "call" | "delegate" | "unread"];
interface ReadState {
  leaves: Leaf[];
  via: [string, string, string][];
  bad: ActionInference[];
  ur: number | null;
  why: string | null;
  where: string | null;
}

/** Universal Router commands -> st (permit calls appended to leaves, unknown commands to bad). false = not readable. */
function urRead(p: string, here: string, st: ReadState): boolean {
  const cmds = dynBytes(p, offAt(p, 0, 0));
  const items = listAt(p, offAt(p, 32, 0));
  if (cmds === null || items === null || cmds.length !== 2 * items.length) {
    st.why = "Universal Router commands not readable (commands and inputs do not match)";
    st.where = here;
    return false;
  }
  const n = items.length;
  st.ur = (st.ur ?? 0) + n;
  for (let i = 0; i < n; i++) {
    const c = parseInt(cmds.slice(2 * i, 2 * i + 2), 16);
    const t = c & 0x1f;
    if ((c & 0x60) !== 0 || (!(t in UR_ONESHOT) && !(t in UR_PERMIT))) {
      st.bad.push(mkHint("exposure", here, `command ${i + 1} of ${n} (0x${c.toString(16).padStart(2, "0")}) is not read (unknown, or its meaning depends on the router version): counted as long exposure`));
      continue;
    }
    if (t in UR_PERMIT) {
      const call = permitCall(t, dynBytes(p, items[i]));
      if (call === null || st.leaves.length + st.via.length >= MAX_CALLS) {
        st.why = `Universal Router command ${i + 1} of ${n} (0x${c.toString(16).padStart(2, "0")}) not readable`;
        st.where = here;
        return false;
      }
      st.leaves.push([call, here, null, "call"]);
    }
  }
  return true;
}

/** Flattens the known batch formats in calldata hex h (no 0x), sent to selfTo, into st.leaves [calldata hex, where,
 * target, kind]; a batch contract reached from inside the batch goes to st.via (it is a target too); structural
 * exposure (a delegatecall that is not an official Safe MultiSend, a router command not read) goes to st.bad. -> false
 * when a batch cannot be read, is nested too deep or holds too many calls (calls and batch contracts counted
 * together). */
function leaves(h: string, depth: number, where: string, selfTo: string | null, chain: number | null, st: ReadState): boolean {
  const spec = h.length >= 8 ? BATCH_CALLS[h.slice(0, 8)] : undefined;
  if (!spec) {
    if (st.leaves.length + st.via.length >= MAX_CALLS) {
      st.why = `more than ${MAX_CALLS} calls in one transaction`;
      st.where = where || null;
      return false;
    }
    st.leaves.push([h, where, selfTo, "call"]);
    return true;
  }
  const [name, layout, a, b] = spec;
  const here = where ? `${where} > ${name}` : name;
  const unread = layout === "ur" ? urUnread(selfTo, chain) : null;
  if (unread !== null) {
    // the selector elsewhere: one call, not read
    if (st.leaves.length + st.via.length >= MAX_CALLS) {
      st.why = `more than ${MAX_CALLS} calls in one transaction`;
      st.where = here;
      return false;
    }
    st.bad.push(mkHint("exposure", here, `${unread}: its commands are not read, counted as long exposure`));
    st.leaves.push([h, here, selfTo, "unread"]);
    return true;
  }
  if (depth >= MAX_DEPTH) {
    st.why = "batches nested too deep to read";
    st.where = here;
    return false;
  }
  if (depth > 0 && selfTo !== null) {
    // a batch contract reached from inside the batch: a target too
    if (st.leaves.length + st.via.length >= MAX_CALLS) {
      st.why = `more than ${MAX_CALLS} calls in one transaction`;
      st.where = here;
      return false;
    }
    st.via.push([h, here, selfTo]);
  }
  if (layout === "ur") return urRead(h.slice(8), here, st);
  const inner = unwrap(layout, h.slice(8), a, b, selfTo);
  if (inner === null) {
    st.why = `batch not readable (or longer than ${MAX_CALLS} calls)`;
    st.where = here;
    return false;
  }
  for (const [d, delegate, to] of inner) {
    if (delegate) {
      const official = chain !== null && to !== null && (MULTISEND_ON.get(chain)?.has(to) ?? false);
      if (official && d.slice(0, 8) === "8d80ff0a") {
        if (!leaves(d, depth + 1, here, to, chain, st)) return false;
        continue;
      }
      if (st.leaves.length + st.via.length >= MAX_CALLS) {
        st.why = `more than ${MAX_CALLS} calls in one transaction`;
        st.where = here;
        return false;
      }
      st.bad.push(mkHint("exposure", here, `a delegatecall to ${to} (not a multiSend call to an official Safe MultiSend of this chain) runs its code with the sender's own rights: counted as long exposure`));
      st.leaves.push([d, here, to, "delegate"]);
      continue;
    }
    if (!leaves(d, depth + 1, here, to, chain, st)) return false;
  }
  return true;
}

function ruleOf(h: string): string {
  const spec = h.length >= 8 ? EXPOSURE_CALLS[h.slice(0, 8)] : undefined;
  return spec ? spec[1] : "";
}

/** Permit2 permit(address owner, PermitBatch, bytes) calldata -> the amounts in PermitBatch.details, or null. */
function details(h: string): bigint[] | null {
  const p = h.slice(8);
  const base = offAt(p, 32, 0);
  const d = base !== null ? offAt(p, base, base) : null;
  const n = d !== null ? wordAt(p, d) : null;
  if (d === null || n === null || n === 0n || n > BigInt(MAX_CALLS)) return null;
  const out: bigint[] = [];
  for (let i = 0; i < Number(n); i++) {
    const amt = wordAt(p, d + 32 + 128 * i + 32);
    if (amt === null) return null;
    out.push(amt);
  }
  return out;
}

/** How many approvals by amount the call grants (the need is per transaction: applied only when the total is 1). */
function approvalsOf(h: string): number {
  const r = ruleOf(h);
  if (r === "amount") return 1;
  if (r === "details") {
    const d = details(h);
    return d && d.length ? d.length : 1;
  }
  return 0;
}

/** One call that is not a batch (hex without 0x, lower case) -> {action_hint, call, why}. */
function single(h: string, need: bigint | null): ActionInference {
  if (h === "") return mkHint("oneshot", null, "no calldata (plain transfer)");
  if (h.length < 8) return mkHint("oneshot", null, "no function selector (plain transfer)");
  const spec = EXPOSURE_CALLS[h.slice(0, 8)];
  if (!spec) return mkHint("oneshot", null, "no standing approval, deposit or delegation in this call (swap, transfer, payment or plain call)");
  const [call, rule, idx, kind] = spec;
  if (rule === "always") return mkHint("exposure", call, STAYS[kind]);
  if (rule === "details") {
    const amounts = details(h);
    if (amounts === null) return mkHint("exposure", call, "calldata too short to read: counted as long exposure");
    if (amounts.length > 1) return mkHint("exposure", call, `approvals for ${amounts.length} tokens: the need is for one amount, so ${STAYS[kind]}`);
    return byAmount(call, amounts[0], need);
  }
  const w = h.slice(8 + idx * 64, 8 + idx * 64 + 64);
  if (w.length !== 64) return mkHint("exposure", call, "calldata too short to read: counted as long exposure");
  const val = BigInt(`0x${w}`);
  if (rule === "flag") return val === 0n ? mkHint("oneshot", call, "flag false (revokes)") : mkHint("exposure", call, STAYS[kind]);
  return byAmount(call, val, need);
}

/** A known batch: every call inside is read. -> [hint, reading]. The hint: a delegatecall that is not an official Safe
 * MultiSend or a router command not read decides first, then the first exposure call. The need applies only when the
 * batch holds at most one approval by amount (with several, which approval it is for is not known). */
function batch(h: string, need: bigint | null, to: string | null, chain: number | null): [ActionInference, CallReading] {
  const [name, layout] = BATCH_CALLS[h.slice(0, 8)];
  const unread = layout === "ur" ? urUnread(to, chain) : null;
  if (unread !== null) {
    // not read: one call to check as `to`
    return [
      mkHint("exposure", name, `${unread}: its commands are not read, counted as long exposure`),
      { batch: false, complete: true, why: `not read as a batch: ${unread}`, calls: [] },
    ];
  }
  const st: ReadState = { leaves: [], via: [], bad: [], ur: null, why: null, where: null };
  if (!leaves(h, 0, "", to, chain, st)) {
    return [
      mkHint("exposure", st.where, `${st.why}: counted as long exposure`),
      { batch: true, complete: false, why: `${st.why}: its calls are not checked`, calls: [] },
    ];
  }
  const found = st.leaves;
  const approvals = found.filter(([, , , kind]) => kind === "call").reduce((s, [x]) => s + approvalsOf(x), 0);
  const use = approvals <= 1 ? need : null;
  let first: ActionInference | null = st.bad.length ? st.bad[0] : null;
  const calls: InnerCall[] = [];
  for (let i = 0; i < found.length; i++) {
    const [x, where, tgt, kind] = found[i];
    let hint: ActionHint;
    let path: string;
    if (kind === "delegate") {
      hint = "exposure";
      path = `${where} > delegatecall`;
    } else if (kind === "unread") {
      hint = "exposure";
      path = `${where} (commands not read)`;
    } else {
      const r = single(x, use);
      hint = r.action_hint;
      path = r.call ? `${where} > ${r.call}` : where;
      if (first === null && hint === "exposure") {
        let why = `call ${i + 1} of ${found.length}: ${r.why}`;
        if (need !== null && use === null && approvalsOf(x)) why += ` (the need is not applied: the batch holds ${approvals} approvals)`;
        first = mkHint("exposure", path, why);
      }
    }
    calls.push({ to: tgt, data: `0x${x}`, action_hint: hint, call: path });
  }
  if (first === null) {
    const parts = found.length || st.ur === null ? [`${found.length} call(s)`] : [];
    if (st.ur !== null) parts.push(`${st.ur} Universal Router command(s)`);
    first = mkHint("oneshot", name, `batch of ${parts.join(" and ")} read: none leaves a standing approval, deposit or delegation`);
  }
  // batch contracts inside the batch: the transaction's own hint
  for (const [x, where, tgt] of st.via) calls.push({ to: tgt, data: `0x${x}`, action_hint: first.action_hint, call: where });
  const via = st.via.length ? ` and ${st.via.length} batch contract(s)` : "";
  return [first, { batch: true, complete: true, why: `${found.length} call(s)${via} read`, calls }];
}

/** -> [hex without 0x lower case, to, chain, early hint]. */
function argsOf(data: unknown, opts: InferOptions): [string, string | null, number | null, ActionInference | null] {
  const t = typeof opts.to === "string" && ADDRESS.test(opts.to) ? opts.to.toLowerCase() : null;
  const c = typeof opts.chainId === "number" && Number.isSafeInteger(opts.chainId) && opts.chainId >= 0 ? opts.chainId : null;
  if (data === null || data === undefined || data === "" || data === "0x" || data === "0X") return ["", t, c, mkHint("oneshot", null, "no calldata (plain transfer)")];
  if (typeof data !== "string" || !HEX.test(data)) return ["", t, c, mkHint("exposure", null, "calldata is not 0x hex: counted as long exposure")];
  return [data.slice(2).toLowerCase(), t, c, null];
}

/** Calldata of one transaction -> {action_hint, call, why}. The calls inside a known batch are read one by one (one
 * exposure call = exposure); `to` and `chainId` let the reader follow calls to the same contract and a delegatecall to
 * the chain's official Safe MultiSend; any other delegatecall, a router command not read, a batch that cannot be read,
 * calldata that is not 0x hex, or a listed call too short to read, counts as exposure. A call not in either list
 * (swap, transfer, payment, plain call) is oneshot. Never throws. */
export function inferAction(data: unknown, opts: InferOptions = {}): ActionInference {
  const [h, t, c, early] = argsOf(data, opts);
  if (early) return early;
  const need = needOf(opts.need);
  if (h.length >= 8 && BATCH_CALLS[h.slice(0, 8)]) return batch(h, need, t, c)[0];
  return single(h, need);
}

/** The calls inside a batch, for a send wrapper to check like the transaction's own `to`. Not a batch: batch false,
 * calls [] (also a Universal Router call that is not read: it is checked as the transaction's `to`). complete false: the batch could not be read, so its calls cannot be checked. Never throws. */
export function readCalls(data: unknown, opts: InferOptions = {}): CallReading {
  const [h, t, c, early] = argsOf(data, opts);
  if (!early && h.length >= 8 && BATCH_CALLS[h.slice(0, 8)]) return batch(h, needOf(opts.need), t, c)[1];
  return { batch: false, complete: true, why: "not a batch", calls: [] };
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
