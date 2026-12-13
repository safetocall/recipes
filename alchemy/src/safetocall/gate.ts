// SPDX-License-Identifier: MIT
/**
 * Sponsorship gate: the calls of one UserOperation in, approve or deny out.
 *
 * The decision rules are the pre-send check hook core (spec psch/0.1, ./psch/ copied byte for byte from
 * integrations/pre-send-guard/ts/src) and the safetocall-send/0.1 record of the SafeToCall send wrappers. A
 * webhook has nobody to ask, so every "ask a person" case is decided by a fixed option, and every default denies:
 *
 *   stop (on a target, spender, operator or token) -> deny. No option changes this.
 *   caution                                        -> the gate rules (./gatemode.ts, default): approve the call when
 *                                                     no caution answer carries a trap, a change risk or a material
 *                                                     gap for this action; deny otherwise. The action is read from the
 *                                                     call's calldata (inferAction): an approval above the need or
 *                                                     unlimited, setApprovalForAll, Permit2 approve, a deposit /
 *                                                     supply / mint into a vault or pool, a delegation = "exposure"
 *                                                     (then a single-key or unidentified upgrade authority also
 *                                                     denies); anything else = "oneshot". The rules read the caution
 *                                                     texts: without an API key (free MCP route, no texts) every
 *                                                     caution is denied as before.
 *                                                     strict: true -> onCaution decides every caution: "block"
 *                                                     (default) | "allow" (the 0.1.0 behavior). onCaution "allow"
 *                                                     approves every caution in both modes.
 *   no_flags_found, complete, not_checked[] given  -> this call passes
 *   no verdict: timeout, HTTP 429, HTTP / network error, key refused, partial answer at the end of the time
 *   budget, unknown verdict, malformed answer, approval calldata that does not decode, account callData that
 *   does not decode, a delegatecall, too many addresses, chainId not understood
 *                                                  -> onError: "block" (default, fail closed) | "allow" (fail open,
 *                                                     written in the record)
 *   chain not in 1, 8453, 42161, 10, 137, 56       -> onUnsupportedChain: "block" (default) | "allow"
 *   the account calls itself (owner / module change) -> onSelfCall: "block" (default) | "allow"
 *   EIP-7702 authorization                         -> as "no verdict" (onError), unless every delegate is in
 *                                                     trustedDelegates (your own account implementation)
 *   no contract code at the target (your RPC's eth_getCode, optional) -> passes unchecked, with a note
 *   account deployment (factory / initCode)        -> not checked, noted; does not deny by itself
 *
 * Calls inside a batch (gate/0.5): when a call is a batch the gate rules read (readCalls: Multicall3, multicall, an
 * account execute, a Safe transaction delegatecalling the chain's official MultiSend, a Universal Router at an
 * official deployment of the chain), every distinct target and spender of the calls inside is asked the same check,
 * in parallel with the other checks and inside the same time budget (an address already asked is not asked again):
 *
 *   a stop inside                                  -> deny ("stop (inside the batch)"). No option changes this.
 *   no answer inside (any "no verdict" case above) -> deny, whatever onError says ("inner check fail closed")
 *   a caution inside                               -> the caution rule above, with the action hint of the calls it
 *                                                     appears in ("exposure" when gateAction is exposure)
 *   more than MAX_INNER_ADDRESSES (8) addresses inside, a batch that does not read, a call inside that does not
 *   decode                                         -> deny before any check ("inner check fail closed")
 *
 * The UserOperation is approved only when every call passes. One safetocall-send/0.1 record per call (and per
 * problem) is returned for your log; with an API key each record holds the full signed answers (psch.checks[].raw).
 * Nothing here signs, sends or sponsors anything.
 */
import { audit, Guard, normalizeRequest, targetsOf, type Check as PschCheck, type Decision } from "./psch/core.ts";
import { ProviderTimeout, SafeToCallProvider, type CheckOptions, type Provider } from "./psch/providers.ts";
import { SafeToCallHttpProvider } from "./http-provider.ts";
import type { AccountCall } from "./userop.ts";
import { evaluateGate, inferAction, readCalls, type ActionHint, type ActionInference, type GateResult as RulesResult } from "./gatemode.ts";
import { decode as decodeRoles } from "./psch/calldata.ts";

export const SEND_RECORD_SCHEMA = "safetocall-send/0.1";
export const SUPPORTED_CHAIN_IDS: readonly number[] = Object.freeze([1, 8453, 42161, 10, 137, 56]);
export const DEFAULT_TIMEOUT_MS = 8000;
export const DEFAULT_MAX_ADDRESSES = 8;
/** Most distinct addresses inside the batches of one UserOperation (gate/0.5); more = denied. */
export const MAX_INNER_ADDRESSES = 8;

export type Mode = "block" | "allow";

export interface OpView {
  /** null when the platform's chain id was not understood (see chainProblem). */
  chainId: number | null;
  chainProblem?: string;
  /** The smart account (UserOperation sender), lower-case or null. */
  sender: string | null;
  calls: AccountCall[];
  /** Parts that could not be read (each one = no verdict). */
  problems: string[];
  /** EIP-7702 authorization delegate addresses (lower-case). */
  delegates: string[];
  /** The UserOperation deploys the account (factory / initCode). */
  accountSetup: boolean;
}

export interface GateOptions {
  /** Package identity for the record and the User-Agent, for example "safetocall-recipe-alchemy/0.1.0". */
  client: string;
  /** SafeToCall API key (free developer key stc_free_... or a check-pack key). Without one: the free, rate-limited MCP route. */
  apiKey?: string;
  apiUrl?: string;
  fetch?: typeof fetch;
  onCaution?: Mode;
  /** true: every caution follows onCaution (default "block"): the 0.1.0 behavior. false (default): a caution is decided
   * by the gate rules (./gatemode.ts) for the action read from the call's calldata. */
  strict?: boolean;
  /** Gate rules: "auto" (default) reads the action from each call's calldata; "exposure" counts every call as exposure. */
  gateAction?: "auto" | "exposure";
  /** Gate rules: for an approval call, the token amount this UserOperation needs. An approval of at most this amount
   * counts as oneshot (exact approval); without it any other approval counts as exposure. A thrown error = not given. */
  approvalNeed?: (call: AccountCall, view: OpView) => bigint | number | null | undefined;
  onError?: Mode;
  onUnsupportedChain?: Mode;
  onSelfCall?: Mode;
  /** EIP-7702 delegates you deploy or chose yourself (for example your account implementation). */
  trustedDelegates?: string[];
  /** Time budget for all checks of one UserOperation, ms (default 8000, max 60000). */
  timeoutMs?: number;
  /** Most distinct addresses checked for one UserOperation (default 8). More = no verdict. */
  maxAddresses?: number;
  /** eth_getCode through your own RPC; "0x" = no contract code (plain transfer). Omit to always check. */
  getCode?: (chainId: number, address: string) => Promise<string | null | undefined>;
  /** Replace the SafeToCall provider (tests, an offline allowlist). */
  providers?: Provider[];
}

export interface SendRecord {
  schema: typeof SEND_RECORD_SCHEMA;
  client: string;
  at: string;
  method: string;
  chain_id: number | null;
  to: string | null;
  call: string | null;
  targets: Array<{ role: string; address: string }>;
  checked: boolean;
  situation: "no_flags_found" | "stop" | "caution" | "unverified" | "no_code" | "contract_creation" | "unsupported_chain";
  action: "send" | "block";
  rule: string;
  reason: string;
  not_checked: string[];
  verdicts: Array<{ role: string; address: string; verdict: string | null; complete: boolean | null; error: string | null }>;
  psch: Record<string, unknown> | null;
  /** Where the call sits in the UserOperation ("executeBatch[1]", ...). */
  via?: string;
  /** Gate rules only (not strict): the rules' result for each caution answer of this call. */
  gate?: Array<RulesResult & { role: string; address: string }>;
  /** Gate rules only: the action used (oneshot | exposure) and where it was read from. */
  gate_action?: ActionInference;
  /** gate/0.5: the addresses inside a known batch this call makes, each checked like `to` (see InnerRecord). */
  inner?: InnerRecord[];
}

/** One distinct target or spender inside a known batch (Multicall3, multicall, Safe MultiSend, Universal Router ...).
 * It is asked the same check as `to`, in parallel and inside the same time budget. A stop denies; no answer, an error,
 * a timeout or a partial answer denies whatever onError says (fail closed); a caution follows the same caution rule
 * as `to`, with the action hint of the calls it appears in. */
export interface InnerRecord {
  /** Lower case. */
  address: string;
  /** The strictest action hint of the calls it appears in ("exposure" when gateAction is exposure). */
  hint: ActionHint;
  /** "to" (a call target), "spender", "operator", "token". */
  roles: string[];
  /** Where in the batch it appears ("Multicall3 aggregate3 > approve", ...). */
  calls: string[];
  verdict: string | null;
  action: "pass" | "hold" | "block";
  /** true: denied because the answer is missing, failed or unfinished (not because of what it says). */
  unverified: boolean;
  reason: string;
  gate?: RulesResult;
}

export interface GateResult {
  approve: boolean;
  /** Short reason, suitable for a platform's "reason" field: never says a contract is safe. */
  reason: string;
  /** Seconds after which asking again can give a different answer (timeouts, limits, unfinished checks). */
  retry_after_s: number | null;
  records: SendRecord[];
}

const MODES: readonly Mode[] = ["block", "allow"];
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const isPartial = (a: unknown) => isObj(a) && (a.complete === false || Boolean(a.pending));
const GATE_ACTIONS = ["auto", "exposure"] as const;
const NO_CHECK = (why: string) => [`everything: no check was run (${why})`];

function notCheckedOf(checks: PschCheck[]): string[] {
  const out: string[] = [];
  for (const c of checks) {
    const nc = isObj(c.raw) && Array.isArray(c.raw.not_checked) ? c.raw.not_checked : [];
    for (const item of nc) if (typeof item === "string" && !out.includes(item)) out.push(item);
  }
  return out.length ? out : ["no answer listed what it did not check: treat every check as not done"];
}

function isCautionCheck(c: PschCheck): boolean {
  return c.outcome === "ask_human" && c.verdict === "caution" && c.complete === true && (c.not_checked_count ?? 0) > 0 && c.error === null;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new ProviderTimeout("time budget ended while waiting for a partial answer"));
    const t = setTimeout(resolve, ms);
    signal?.addEventListener(
      "abort",
      () => {
        clearTimeout(t);
        reject(new ProviderTimeout("time budget ended while waiting for a partial answer"));
      },
      { once: true },
    );
  });
}

/** Asks again while an answer is partial (complete: false / pending), inside the time budget (same as the send wrappers). */
export class PollingProvider implements Provider {
  readonly name: string;
  readonly inner: Provider;
  constructor(inner: Provider) {
    this.inner = inner;
    this.name = inner.name;
  }
  async check(chainId: number, address: string, options: CheckOptions): Promise<unknown> {
    const t0 = Date.now();
    for (;;) {
      const left = options.timeoutMs - (Date.now() - t0);
      const answer = await this.inner.check(chainId, address, { timeoutMs: Math.max(1, left), signal: options.signal });
      if (!isPartial(answer)) return answer;
      const pending = isObj(answer) && isObj(answer.pending) ? Number(answer.pending.retry_after_s) : NaN;
      const waitMs = Math.min(10_000, Math.max(500, Number.isFinite(pending) ? pending * 1000 : 3000));
      if (Date.now() - t0 + waitMs >= options.timeoutMs - 250) return answer; // no time left: the partial answer decides
      await sleep(waitMs, options.signal);
    }
  }
}

/** One request = one memo: an address that appears in several calls is asked once. */
class MemoProvider implements Provider {
  readonly name: string;
  readonly inner: Provider;
  private readonly memo = new Map<string, Promise<unknown>>();
  constructor(inner: Provider) {
    this.inner = inner;
    this.name = inner.name;
  }
  check(chainId: number, address: string, options: CheckOptions): Promise<unknown> {
    const key = `${chainId}:${address.toLowerCase()}`;
    let p = this.memo.get(key);
    if (!p) {
      p = this.inner.check(chainId, address, options);
      this.memo.set(key, p);
    }
    return p;
  }
}

type InnerTarget = Pick<InnerRecord, "address" | "hint" | "roles" | "calls">;

/** The distinct targets and spenders of the calls inside a known batch (readCalls), without `outer` (the call's own
 * checked addresses). held: why they cannot be checked (the batch does not read, a call inside does not decode). */
function innerPlanOf(data: string, to: string, chainId: number, need: bigint | number | null, forceExposure: boolean, outer: string[]): { held: string | null; addresses: InnerTarget[] } {
  const reading = readCalls(data, { need, to, chainId });
  if (!reading.batch) return { held: null, addresses: [] };
  if (!reading.complete) return { held: reading.why, addresses: [] };
  const skip = new Set(outer.map((a) => a.toLowerCase()));
  const by = new Map<string, InnerTarget>();
  const add = (address: string, role: string, hint: ActionHint, call: string) => {
    const a = address.toLowerCase();
    if (skip.has(a)) return;
    const e = by.get(a) ?? { address: a, hint, roles: [], calls: [] };
    if (hint === "exposure") e.hint = "exposure";
    if (!e.roles.includes(role)) e.roles.push(role);
    if (!e.calls.includes(call)) e.calls.push(call);
    by.set(a, e);
  };
  for (const c of reading.calls) {
    const hint: ActionHint = forceExposure ? "exposure" : c.action_hint;
    const where = c.call ?? "call";
    if (c.to) add(c.to, "to", hint, where);
    let roles: Array<[string, string]>;
    try {
      roles = decodeRoles(c.data)[1];
    } catch (e) {
      return { held: `a call inside the batch does not decode (${where}): ${e instanceof Error ? e.message : String(e)}`, addresses: [] };
    }
    for (const [role, a] of roles) add(a, role, hint, where);
  }
  return { held: null, addresses: [...by.values()] };
}

/** The answer says the address has no contract code (an EIP-7702 delegated account has code: not this). */
function noCodeAnswer(raw: unknown): boolean {
  const t = isObj(raw) && isObj(raw.account) ? raw.account.type : undefined;
  return typeof t === "string" && /^eoa(?:$|-or-empty)/.test(t);
}

const innerLine = (x: InnerRecord) => `${x.address} (${x.calls.join(", ")}): ${x.reason}`;

export interface Gate {
  readonly options: Readonly<GateOptions>;
  check(view: OpView, method: string): Promise<GateResult>;
}

export function createGate(options: GateOptions): Gate {
  const opts = { ...options };
  if (typeof opts.client !== "string" || !opts.client) throw new Error("safetocall gate: client is required");
  for (const k of ["onCaution", "onError", "onUnsupportedChain", "onSelfCall"] as const) {
    const v = opts[k];
    if (v !== undefined && !MODES.includes(v)) throw new Error(`safetocall gate: ${k} must be "block" or "allow"`);
  }
  if (opts.strict !== undefined && typeof opts.strict !== "boolean") throw new Error("safetocall gate: strict must be true or false");
  if (opts.gateAction !== undefined && !GATE_ACTIONS.includes(opts.gateAction)) throw new Error('safetocall gate: gateAction must be "auto" or "exposure"');
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!(timeoutMs > 0 && timeoutMs <= 60_000)) throw new Error("safetocall gate: timeoutMs must be > 0 and <= 60000");
  const maxAddresses = opts.maxAddresses ?? DEFAULT_MAX_ADDRESSES;
  if (!(Number.isSafeInteger(maxAddresses) && maxAddresses >= 1 && maxAddresses <= 64)) throw new Error("safetocall gate: maxAddresses must be 1..64");
  const onCaution: Mode = opts.onCaution ?? "block";
  const onError: Mode = opts.onError ?? "block";
  const onUnsupported: Mode = opts.onUnsupportedChain ?? "block";
  const onSelfCall: Mode = opts.onSelfCall ?? "block";
  const strict = opts.strict === true;
  const trusted = new Set((opts.trustedDelegates ?? []).map((a) => a.toLowerCase()));
  const customProviders = Array.isArray(opts.providers) && opts.providers.length > 0;
  const userAgent = `${opts.client} (recipe safetocall)`;
  const baseProviders: Provider[] = customProviders
    ? opts.providers!
    : [
        opts.apiKey
          ? new SafeToCallHttpProvider({ apiKey: opts.apiKey, apiUrl: opts.apiUrl, fetch: opts.fetch, userAgent })
          : new SafeToCallProvider({
              ...(opts.apiUrl ? { endpoint: `${opts.apiUrl.replace(/\/+$/, "")}/mcp` } : {}),
              ...(opts.fetch ? { fetch: opts.fetch } : {}),
              headers: { "user-agent": userAgent },
            }),
      ];
  const failRule = (label: string, mode: Mode) => `${label}=${mode}${label === "onError" && mode === "allow" ? " (fail open)" : ""}`;
  const needOf = (call: AccountCall, view: OpView): bigint | number | null => {
    try {
      return (opts.approvalNeed ? opts.approvalNeed(call, view) : null) ?? null;
    } catch {
      return null; // not given: an approval then counts as exposure
    }
  };
  // gate/0.5: `to` and the chain id let the reader follow a Universal Router at its official deployment and a Safe
  // delegatecall to the chain's official MultiSend; anywhere else such a call is exposure.
  const actionOf = (call: AccountCall, view: OpView): ActionInference => {
    if (opts.gateAction === "exposure") return { action_hint: "exposure", call: null, why: "gateAction is exposure" };
    return inferAction(call.data, { need: needOf(call, view), to: call.to, chainId: view.chainId });
  };

  async function check(view: OpView, method: string): Promise<GateResult> {
    const providers = baseProviders.map((p) => new MemoProvider(new PollingProvider(p)));
    const guard = new Guard({ providers, policy: { onCaution: "ask_human", headless: false, timeoutMs, retryAfterS: 8 } });
    const at = new Date().toISOString();
    const base = (over: Partial<SendRecord>): SendRecord => ({
      schema: SEND_RECORD_SCHEMA,
      client: opts.client,
      at,
      method,
      chain_id: view.chainId,
      to: null,
      call: null,
      targets: [],
      checked: false,
      situation: "unverified",
      action: "block",
      rule: "",
      reason: "",
      not_checked: [],
      verdicts: [],
      psch: null,
      ...over,
    });
    const records: SendRecord[] = [];
    const unverified = (reason: string, over: Partial<SendRecord> = {}) =>
      base({ situation: "unverified", action: onError === "allow" ? "send" : "block", rule: failRule("onError", onError), reason, not_checked: NO_CHECK("no verdict for this part"), ...over });
    const failClosed = (reason: string, over: Partial<SendRecord> = {}) =>
      base({ situation: "unverified", action: "block", rule: "inner check fail closed", reason, not_checked: NO_CHECK("no verdict for the calls inside the batch"), ...over });
    /** One address inside a batch, judged from its check: stop -> block; no answer -> hold (unverified, fail closed);
     * caution -> the caution rule of `to` with this address's hint; a call target with no contract code -> pass. */
    const innerJudge = (t: InnerTarget, d: Decision): InnerRecord => {
      const verdicts = d.checks.map((c) => c.verdict);
      const head = { ...t, verdict: verdicts.find((v) => v === "stop") ?? verdicts.find((v) => v === "caution") ?? verdicts.find((v) => v !== null) ?? null };
      if (d.decision === "block") return { ...head, action: "block", unverified: false, reason: d.reason || "verdict stop" };
      if (!d.checks.length) return { ...head, action: "hold", unverified: true, reason: d.reason || "no check ran" };
      const missing = d.checks.filter((c) => c.outcome !== "allow" && !isCautionCheck(c));
      if (missing.length) return { ...head, action: "hold", unverified: true, reason: missing.map((c) => c.reason).join("; ") };
      let pass: RulesResult | undefined;
      let passed = "";
      for (const c of d.checks) {
        if (c.outcome === "allow") continue;
        if (t.roles.every((r) => r === "to") && noCodeAnswer(c.raw)) {
          passed ||= "no contract code: a call target that is not a contract (as for `to`)";
          continue;
        }
        if (strict || onCaution === "allow") {
          if (onCaution === "block") return { ...head, action: "hold", unverified: false, reason: `caution (onCaution=block): ${c.reason}` };
          passed ||= `caution passed (onCaution=allow): ${c.reason}`;
          continue;
        }
        const g = evaluateGate(c.raw, { actionHint: t.hint });
        if (g.action !== "pass") return { ...head, action: "hold", unverified: false, reason: `${g.reason} [action ${t.hint}]`, gate: g };
        pass = pass ?? g;
      }
      return { ...head, action: "pass", unverified: false, reason: pass ? pass.reason : passed || d.reason || "no flags found", ...(pass ? { gate: pass } : {}) };
    };

    // whole-operation facts first
    for (const p of view.problems) records.push(unverified(`not decoded: ${p}`, { not_checked: NO_CHECK("this part of the UserOperation could not be read") }));
    for (const d of view.delegates) {
      const ok = trusted.has(d.toLowerCase());
      records.push(
        base({
          situation: "unverified",
          to: d,
          action: ok || onError === "allow" ? "send" : "block",
          rule: ok ? "trustedDelegates" : failRule("onError", onError),
          reason: `EIP-7702 authorization to delegate ${d}: the delegate is not checked (psch/0.1 does not cover it)${ok ? "; it is on your trustedDelegates list" : ""}`,
          not_checked: NO_CHECK("EIP-7702 delegate"),
        }),
      );
    }
    if (view.accountSetup) {
      records.push(
        base({
          situation: "contract_creation",
          action: "send",
          rule: "account deployment is not checked",
          reason: "the UserOperation deploys the account (factory / initCode): the factory and the new account are not checked",
          not_checked: NO_CHECK("account deployment"),
        }),
      );
    }
    if (view.chainId === null) {
      records.push(unverified(`chain id not understood${view.chainProblem ? `: ${view.chainProblem}` : ""}`));
      return finish(records);
    }
    const chainId = view.chainId;
    if (!customProviders && !SUPPORTED_CHAIN_IDS.includes(chainId)) {
      records.push(
        base({
          situation: "unsupported_chain",
          action: onUnsupported === "allow" ? "send" : "block",
          rule: failRule("onUnsupportedChain", onUnsupported),
          reason: `chain ${chainId} is not checked by SafeToCall (supported: ${SUPPORTED_CHAIN_IDS.join(", ")})`,
          not_checked: NO_CHECK(`chain ${chainId} is not supported`),
        }),
      );
      return finish(records);
    }
    if (!view.calls.length && !records.length) {
      records.push(
        base({
          situation: "no_code",
          action: "send",
          rule: "no call",
          reason: "the UserOperation makes no call (empty callData): there is no contract to check",
          not_checked: NO_CHECK("no call"),
        }),
      );
      return finish(records);
    }

    // per call: self-calls and plain transfers first, then the address budget, then the checks
    type Job = {
      call: AccountCall;
      req: Record<string, unknown>;
      targets: Array<[string, string]>;
      callName: string | null;
      plan: { held: string | null; addresses: InnerTarget[] };
    };
    const jobs: Job[] = [];
    const codeCache = new Map<string, Promise<string | null | undefined>>();
    for (const call of view.calls) {
      const [req, problem] = normalizeRequest({ chain_id: chainId, from: view.sender, to: call.to, value: call.value.toString(), data: call.data });
      if (problem) {
        records.push(unverified(`call not understood: ${problem}`, { to: call.to, via: call.via }));
        continue;
      }
      const [callName, targets] = targetsOf(req);
      const targetList = targets.map(([role, address]) => ({ role, address }));
      if (view.sender && call.to.toLowerCase() === view.sender) {
        records.push(
          base({
            to: call.to,
            via: call.via,
            call: callName,
            targets: targetList,
            situation: "unverified",
            action: onSelfCall === "allow" ? "send" : "block",
            rule: failRule("onSelfCall", onSelfCall),
            reason: `the account calls itself (${call.data.slice(0, 10)}): an owner, module or settings change is not a contract check`,
            not_checked: NO_CHECK("call from the account to itself"),
          }),
        );
        continue;
      }
      if (opts.getCode && call.kind !== "delegatecall") {
        const key = call.to.toLowerCase();
        if (!codeCache.has(key)) codeCache.set(key, opts.getCode(chainId, call.to).catch(() => undefined));
        const code = await codeCache.get(key);
        if (typeof code === "string" && /^0x$/i.test(code.trim())) {
          records.push(
            base({
              to: call.to,
              via: call.via,
              call: callName,
              targets: targetList,
              situation: "no_code",
              action: "send",
              rule: "no contract code at to",
              reason: `no contract code at ${call.to} on chain ${chainId} (plain transfer): nothing to check`,
              not_checked: NO_CHECK("the address has no contract code; a contract check does not judge people or wallets"),
            }),
          );
          continue;
        }
      }
      const outer = targets.map(([, a]) => a);
      const plan = innerPlanOf(call.data, call.to, chainId, needOf(call, view), opts.gateAction === "exposure", outer);
      jobs.push({ call, req, targets: targets as Array<[string, string]>, callName, plan });
    }

    const distinct = new Set(jobs.flatMap((j) => j.targets.map(([, a]) => a.toLowerCase())));
    if (distinct.size > maxAddresses) {
      records.push(unverified(`${distinct.size} distinct addresses in one UserOperation; this gate checks at most ${maxAddresses} (maxAddresses)`));
      return finish(records);
    }

    // gate/0.5: the addresses inside the batches, at most MAX_INNER_ADDRESSES per UserOperation (more: denied)
    const innerDistinct = new Set(jobs.flatMap((j) => j.plan.addresses.map((a) => a.address)));
    if (innerDistinct.size > MAX_INNER_ADDRESSES) {
      records.push(
        failClosed(`batch too large to check: ${innerDistinct.size} distinct addresses inside the batches of one UserOperation; this gate checks at most ${MAX_INNER_ADDRESSES}`),
      );
      return finish(records);
    }
    // every check (each call's own addresses and the addresses inside) runs in parallel, inside one time budget; an
    // address asked twice is asked once (MemoProvider)
    const innerReq = (address: string) => ({ chain_id: chainId, from: view.sender, to: address, value: "0", data: "0x" });
    const [decisions, innerDecisions] = await Promise.all([
      Promise.all(jobs.map((j) => guard.check(j.req))),
      Promise.all(jobs.map((j) => Promise.all(j.plan.addresses.map((a) => guard.check(innerReq(a.address)))))),
    ]);
    jobs.forEach((j, i) => {
      const d: Decision = decisions[i];
      const inner = j.plan.addresses.map((a, k) => innerJudge(a, innerDecisions[i][k]));
      const [, , cdProblem] = targetsOf(j.req);
      const record = base({
        to: j.call.to,
        via: j.call.via,
        call: d.call ?? j.callName,
        targets: j.targets.map(([role, address]) => ({ role, address })),
        checked: d.checks.some((c) => c.raw !== null && c.raw !== undefined),
        reason: d.reason,
        not_checked: notCheckedOf(d.checks),
        verdicts: d.checks.map((c) => ({ role: c.role, address: c.address, verdict: c.verdict, complete: c.complete, error: c.error })),
        psch: audit(d),
      });
      const withInner = j.plan.held || inner.length ? { inner } : {};
      if (d.decision === "block") {
        records.push({ ...record, ...withInner, situation: "stop", action: "block", rule: "stop" });
        return;
      }
      const innerStops = inner.filter((x) => x.action === "block");
      if (innerStops.length) {
        records.push({ ...record, ...withInner, situation: "stop", action: "block", rule: "stop (inside the batch)", reason: `inside the batch: ${innerStops.map(innerLine).join("; ")}` });
        return;
      }
      const cautions = d.checks.filter(isCautionCheck);
      const unverifiedReasons: string[] = [];
      if (j.call.kind === "delegatecall") unverifiedReasons.push(`delegatecall to ${j.call.to}: its code runs inside the account`);
      if (d.decision === "ask_human") {
        if (cdProblem) unverifiedReasons.push(`calldata not decoded: ${cdProblem}`);
        for (const c of d.checks) if (c.outcome === "ask_human" && !isCautionCheck(c)) unverifiedReasons.push(c.reason);
        if (!d.checks.length && !cdProblem) unverifiedReasons.push(d.reason || "no check answered");
      }
      // inside the batch: no answer, an error, a timeout or a partial answer denies (fail closed, whatever onError says)
      const innerMissing = j.plan.held
        ? [`calls inside the batch not checked: ${j.plan.held}`]
        : inner.filter((x) => x.unverified).map((x) => `inside the batch: ${innerLine(x)}`);
      const innerHeld = inner.filter((x) => x.action === "hold" && !x.unverified);
      const innerCautionPassed = inner.some((x) => x.action === "pass" && x.verdict === "caution");
      if (d.decision === "allow" && !unverifiedReasons.length && !innerMissing.length && !innerHeld.length && !innerCautionPassed) {
        records.push({ ...record, ...withInner, situation: "no_flags_found", action: "send", rule: "no_flags_found" });
        return;
      }
      const steps: Array<{ mode: Mode; rule: string }> = [];
      if (innerMissing.length) steps.push({ mode: "block", rule: "inner check fail closed" });
      if (unverifiedReasons.length) steps.push({ mode: onError, rule: failRule("onError", onError) });
      let gates: SendRecord["gate"];
      let gateAction: ActionInference | undefined;
      const notes: string[] = [];
      if (cautions.length) {
        if (strict || onCaution === "allow") {
          steps.push({ mode: onCaution, rule: `onCaution=${onCaution}` });
        } else {
          // the gate rules: a caution passes when it carries no trap, change risk or material gap for this action
          gateAction = actionOf(j.call, view);
          const hint = gateAction.action_hint;
          gates = cautions.map((c) => ({ role: c.role, address: c.address, ...evaluateGate(c.raw, { actionHint: hint }) }));
          const held = gates.filter((g) => g.action !== "pass");
          steps.push({ mode: held.length ? "block" : "allow", rule: `gate=${held.length ? "held" : "pass"} (${hint})` });
          if (held.length) notes.push(`${held.map((g) => `${g.address}: ${g.reason}`).join("; ")} [action ${hint}${gateAction.call ? ` (${gateAction.call})` : ""}]`);
        }
      }
      if (innerHeld.length) {
        steps.push({ mode: "block", rule: `${strict || onCaution === "allow" ? `onCaution=${onCaution}` : "gate=held"} (inside the batch)` });
        notes.push(`inside the batch: ${innerHeld.map(innerLine).join("; ")}`);
      } else if (innerCautionPassed) {
        steps.push({ mode: "allow", rule: `${strict || onCaution === "allow" ? `onCaution=${onCaution}` : "gate=pass"} (inside the batch)` });
      }
      const reasons = [...innerMissing, ...unverifiedReasons, ...cautions.map((c) => c.reason), ...notes];
      const blocking = steps.find((s) => s.mode === "block");
      records.push({
        ...record,
        ...withInner,
        situation: innerMissing.length || unverifiedReasons.length ? "unverified" : "caution",
        reason: reasons.join("; ") || record.reason,
        action: blocking ? "block" : "send",
        rule: blocking ? blocking.rule : steps.map((s) => s.rule).join(" + "),
        ...(gates ? { gate: gates, gate_action: gateAction } : {}),
      });
    });
    return finish(records);
  }

  function finish(records: SendRecord[]): GateResult {
    const blocked = records.filter((r) => r.action === "block");
    const approve = records.length > 0 && blocked.length === 0;
    let reason: string;
    if (!approve) {
      const first = blocked.find((r) => r.situation === "stop") ?? blocked[0];
      reason = `SafeToCall gate: ${first ? `${first.situation} (${first.rule}): ${first.reason}` : "nothing was decided"}`;
    } else {
      const checked = records.filter((r) => r.situation === "no_flags_found").length;
      const isGated = (r: SendRecord) => r.situation === "caution" && /\bgate=pass\b/.test(r.rule);
      const gated = records.filter(isGated);
      const passedOther = records.filter((r) => r.situation !== "no_flags_found" && !isGated(r));
      reason =
        `SafeToCall gate: no flags found on ${checked} checked call(s)` +
        (gated.length
          ? `; caution passed by the gate rules on ${gated.length} call(s) (${gated.map((r) => r.rule).join(", ")}): no trap, change risk or material gap`
          : "") +
        (passedOther.length ? `; passed without a check: ${passedOther.map((r) => `${r.situation} (${r.rule})`).join(", ")}` : "") +
        "; read not_checked in the records";
    }
    const retries = blocked
      .map((r) => (isObj(r.psch) && typeof r.psch.retry_after_s === "number" ? (r.psch.retry_after_s as number) : null))
      .filter((x): x is number => x !== null);
    return { approve, reason: reason.slice(0, 500), retry_after_s: !approve && retries.length ? Math.max(...retries) : null, records };
  }

  return { options: opts, check };
}
