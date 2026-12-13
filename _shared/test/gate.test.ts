// SPDX-License-Identifier: MIT
/**
 * The gate against (1) the 28 psch/0.1 conformance vectors of integrations/pre-send-guard and (2) the rules
 * the webhook recipes promise: stop always denies, no verdict denies by default, a caution is decided by the gate rules
 * for the call's action (oneshot | exposure; strict: true = every caution denies, the 0.1.0 behavior).
 */
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { createGate, type GateOptions, type OpView } from "../src/gate.ts";
import { gateOptionsFromEnv, parseChainId } from "../src/env.ts";
import { ProviderError, ProviderTimeout, type Provider } from "../src/psch/providers.ts";
import { approve, call, encode, transfer, A, ARR, U, B, SEL, TUP } from "../src/testing/abi-encode.ts";
import { ADDR, ANSWERS, stubFetch, TEST_API_KEY } from "../src/testing/stub-safetocall.ts";

const here = dirname(fileURLToPath(import.meta.url));
const VECTORS = join(here, "..", "..", "..", "pre-send-guard", "vectors", "vectors.json");

/** A provider from a vector's provider table. */
function vectorProvider(table: Record<string, Record<string, unknown>>): Provider {
  return {
    name: "safetocall",
    async check(_chain: number, address: string, options: { timeoutMs: number; signal?: AbortSignal }) {
      const spec = table[address.toLowerCase()];
      if (!spec) throw new ProviderError("http_error", "no stub");
      if (spec.delay_ms) {
        await new Promise<void>((resolve, reject) => {
          const t = setTimeout(resolve, Number(spec.delay_ms));
          options.signal?.addEventListener("abort", () => {
            clearTimeout(t);
            reject(new ProviderTimeout("aborted"));
          });
        });
      }
      if (spec.timeout) throw new ProviderTimeout("stub timeout");
      if (spec.error) throw new ProviderError(spec.error as "http_error", "stub");
      return spec.answer;
    },
  };
}

const single = (req: Record<string, unknown>): OpView => {
  const chain = parseChainId(req.chain_id);
  const to = req.to as string | null;
  return {
    chainId: chain[0],
    ...(chain[1] ? { chainProblem: chain[1] } : {}),
    sender: null,
    calls: to ? [{ to: to.toLowerCase(), value: BigInt(String(req.value ?? "0")), data: String(req.data ?? "0x").toLowerCase(), via: "vector", kind: "call" }] : [],
    problems: to ? [] : ["contract creation (no to address): nothing to check"],
    delegates: [],
    accountSetup: false,
  };
};

test("psch/0.1 conformance vectors: allow -> approve; ask_human / block -> deny (a webhook has nobody to ask)", { skip: !existsSync(VECTORS) && "pre-send-guard vectors not next to this folder" }, async () => {
  const doc = JSON.parse(readFileSync(VECTORS, "utf8"));
  assert.equal(doc.vectors.length, 28);
  for (const v of doc.vectors) {
    const policy = v.policy ?? {};
    const gate = createGate({
      client: "test/0",
      providers: [vectorProvider(v.provider)],
      onCaution: policy.on_caution === "allow" ? "allow" : "block",
      timeoutMs: Math.round((policy.timeout_s ?? doc.default_policy.timeout_s) * 1000),
    });
    const r = await gate.check(single(v.request), "vector");
    const want = v.expect.decision === "allow";
    assert.equal(r.approve, want, `${v.id}: expected ${want ? "approve" : "deny"}, got ${r.approve} (${r.reason})`);
    if (v.expect.decision === "block" && !(policy.headless) && v.id !== "v04_caution_policy_block") {
      assert.ok(r.records.some((x) => x.situation === "stop"), `${v.id}: a block must come from a stop`);
    }
    if (v.expect.retry_after) assert.ok(r.retry_after_s !== null, `${v.id}: retry_after_s expected`);
    for (const rec of r.records) {
      assert.equal(rec.schema, "safetocall-send/0.1");
      assert.ok(rec.not_checked.length > 0, `${v.id}: not_checked never empty`);
      // the gate never calls anything safe; a provider's own bad verdict is only quoted, as (got "...")
      assert.ok(!/\bsafe\b/i.test(rec.reason.replace(/\(got "[^"]*"\)/g, "")), `${v.id}: never "safe"`);
    }
  }
});

function gateWith(table: Parameters<typeof stubFetch>[0], extra: Partial<GateOptions> = {}) {
  const stub = stubFetch(table);
  return { stub, gate: createGate({ client: "safetocall-recipe-test/0.0.0", apiKey: TEST_API_KEY, fetch: stub.fetch, timeoutMs: 1500, ...extra }) };
}
const op = (calls: OpView["calls"], over: Partial<OpView> = {}): OpView => ({ chainId: 8453, sender: ADDR.account, calls, problems: [], delegates: [], accountSetup: false, ...over });
const c = (to: string, data = "0x", value = 0n) => ({ to, value, data, via: "execute", kind: "call" as const });

test("rules: stop always denies, even with every option on allow", async () => {
  const { gate } = gateWith({ [ADDR.target]: { answer: ANSWERS.stop } }, { onCaution: "allow", onError: "allow", onSelfCall: "allow", onUnsupportedChain: "allow" });
  const r = await gate.check(op([c(ADDR.target)]), "t");
  assert.equal(r.approve, false);
  assert.equal(r.records[0].situation, "stop");
  assert.equal(r.records[0].rule, "stop");
  assert.match(r.reason, /stop/);
});

test("rules: a caution without its texts is denied (gate rules hold it; strict: true = onCaution=block); onCaution=allow passes", async () => {
  let { gate } = gateWith({ [ADDR.target]: { answer: ANSWERS.caution } });
  let r = await gate.check(op([c(ADDR.target)]), "t");
  assert.equal(r.approve, false);
  assert.equal(r.records[0].rule, "gate=held (oneshot)");
  assert.equal(r.records[0].gate?.[0].triggers[0].code, "signals_not_listed");
  ({ gate } = gateWith({ [ADDR.target]: { answer: ANSWERS.caution } }, { strict: true }));
  r = await gate.check(op([c(ADDR.target)]), "t");
  assert.equal(r.approve, false);
  assert.equal(r.records[0].rule, "onCaution=block");
  assert.equal(r.records[0].gate, undefined);
  for (const strict of [false, true]) {
    ({ gate } = gateWith({ [ADDR.target]: { answer: ANSWERS.caution } }, { onCaution: "allow", strict }));
    r = await gate.check(op([c(ADDR.target)]), "t");
    assert.equal(r.approve, true);
    assert.equal(r.records[0].situation, "caution");
    assert.equal(r.records[0].rule, "onCaution=allow");
  }
});

// ---- gate rules: oneshot vs exposure (the action is read from each call's calldata)
const UNLIMITED = (1n << 256n) - 1n;
// A Universal Router swap: execute(bytes commands, bytes[] inputs, uint256 deadline) with one command,
// V3_SWAP_EXACT_IN (0x00), input abi.encode(recipient, amountIn, amountOutMin, path, payerIsUser). The gate rules
// read the command list (gate/0.4): a swap command is oneshot. gate/0.5: the commands are read when the call goes to an
// official Universal Router deployment of the chain (BASE_UR on Base); at any other address the call is exposure.
const BASE_UR = "0x6ff5693b99212da76ad316178a184ab56d299b43"; // Universal Router 2.0 on Base (Uniswap's published list)
const UR_SWAP = call("3593564c", B("0x00"),
  ARR(B(encode(A(ADDR.person), U(10n ** 6n), U(1), B(`${ADDR.token}0001f4${ADDR.other.slice(2)}`), U(1)))), U(2n ** 40n));

test("gate rules, oneshot: a caution with a standing authority fact only is approved for a plain call, a transfer and a swap-like call", async () => {
  for (const data of ["0x", transfer(ADDR.person, 5), UR_SWAP]) {
    const to = data === UR_SWAP ? BASE_UR : ADDR.target;
    const { gate } = gateWith({ [to]: { answer: ANSWERS.cautionStanding } });
    const r = await gate.check(op([c(to, data)]), "t");
    assert.equal(r.approve, true, `${data.slice(0, 10)}: ${r.reason}`);
    assert.equal(r.records[0].situation, "caution");
    assert.equal(r.records[0].rule, "gate=pass (oneshot)");
    assert.equal(r.records[0].gate_action?.action_hint, "oneshot");
    assert.deepEqual(r.records[0].gate?.[0].info.map((i) => i.code), ["single_key_authority"]);
    if (data === UR_SWAP) assert.match(r.records[0].gate_action!.why, /1 Universal Router command\(s\) read/);
  }
});

test("gate rules, Universal Router: a command the rules do not read, or a Permit2 permit above the need, is exposure", async () => {
  const need = () => 10n ** 6n;
  // PERMIT2_PERMIT input = abi.encode(PermitSingle((token, amount, expiration, nonce), spender, sigDeadline), signature);
  // the PermitSingle is static, so its six words sit inline before the signature offset.
  const permit = (amount: bigint) =>
    encode(A(ADDR.token), U(amount), U(2n ** 40n), U(0), A(ADDR.target), U(2n ** 40n), B(`0x${"11".repeat(65)}`));
  const swapInput = encode(A(ADDR.person), U(10n ** 6n), U(1), B(`${ADDR.token}0001f4${ADDR.other.slice(2)}`), U(1));
  const ur = (commands: string, ...inputs: string[]) => call("3593564c", B(commands), ARR(...inputs.map((i) => B(i))), U(2n ** 40n));
  const cases: Array<[string, string, boolean]> = [
    ["permit = need + swap", ur("0x0a00", permit(10n ** 6n), swapInput), true],
    ["permit above the need + swap", ur("0x0a00", permit((1n << 160n) - 1n), swapInput), false],
    ["command 0x11 (not read)", ur("0x11", "0x"), false],
  ];
  for (const [name, data, approved] of cases) {
    const { gate } = gateWith({ "*": { answer: ANSWERS.cautionStanding } }, { approvalNeed: need });
    const r = await gate.check(op([c(BASE_UR, data)]), "t");
    assert.equal(r.approve, approved, `${name}: ${r.reason}`);
    assert.equal(r.records[0].gate_action?.action_hint, approved ? "oneshot" : "exposure", name);
    // gate/0.5: the permit's token and spender are checked inside (same answer, oneshot): a second pass step
    assert.equal(r.records[0].rule, approved ? "gate=pass (oneshot) + gate=pass (inside the batch)" : "gate=held (exposure)", name);
  }
});

test("gate rules, exposure: the same answer denies an unlimited approve, setApprovalForAll, a vault deposit and a delegation", async () => {
  const calls: Array<[string, string]> = [
    ["approve", approve(ADDR.spender, UNLIMITED)],
    ["setApprovalForAll", call("a22cb465", A(ADDR.spender), U(1))],
    ["deposit (ERC-4626)", call("6e553f65", U(10n ** 6n), A(ADDR.account))],
    ["delegate", call("5c19a95c", A(ADDR.spender))],
  ];
  for (const [name, data] of calls) {
    const { gate } = gateWith({ "*": { answer: ANSWERS.cautionStanding } });
    const r = await gate.check(op([c(ADDR.target, data)]), "t");
    assert.equal(r.approve, false, name);
    assert.equal(r.records[0].rule, "gate=held (exposure)", name);
    assert.equal(r.records[0].gate_action?.call, name);
    assert.ok(r.records[0].gate!.every((g) => g.action_hint === "exposure" && g.triggers[0].code === "single_key_authority"), name);
    assert.match(r.reason, /long exposure/);
  }
});

test("gate rules: an exact approval (approvalNeed) counts as oneshot; one unit above, or no need given, is exposure", async () => {
  const need = () => 10n ** 6n;
  let { gate } = gateWith({ "*": { answer: ANSWERS.cautionStanding } }, { approvalNeed: need });
  let r = await gate.check(op([c(ADDR.token, approve(ADDR.spender, 10n ** 6n)), c(BASE_UR, UR_SWAP)]), "t");
  assert.equal(r.approve, true, r.reason);
  assert.equal(r.records[0].gate_action?.action_hint, "oneshot");
  assert.match(r.records[0].gate_action!.why, /^exact approval/);
  r = await gate.check(op([c(ADDR.token, approve(ADDR.spender, 10n ** 6n + 1n))]), "t");
  assert.equal(r.approve, false);
  ({ gate } = gateWith({ "*": { answer: ANSWERS.cautionStanding } }));
  r = await gate.check(op([c(ADDR.token, approve(ADDR.spender, 10n ** 6n))]), "t");
  assert.equal(r.approve, false);
  assert.match(r.records[0].gate_action!.why, /needs was not given/);
  ({ gate } = gateWith({ "*": { answer: ANSWERS.cautionStanding } }, { approvalNeed: () => { throw new Error("x"); } }));
  r = await gate.check(op([c(ADDR.token, approve(ADDR.spender, 10n ** 6n))]), "t");
  assert.equal(r.approve, false, "a throwing approvalNeed = not given");
  ({ gate } = gateWith({ "*": { answer: ANSWERS.cautionStanding } }, { approvalNeed: need }));
  r = await gate.check(op([c(ADDR.token, approve(ADDR.spender, 0))]), "t");
  assert.equal(r.approve, true, "approve(spender, 0) revokes: oneshot");
});

test("gate rules: a change risk denies every action; gateAction=exposure counts every call as exposure", async () => {
  let { gate } = gateWith({ [ADDR.target]: { answer: ANSWERS.cautionChange } });
  let r = await gate.check(op([c(ADDR.target)]), "t");
  assert.equal(r.approve, false);
  assert.equal(r.records[0].rule, "gate=held (oneshot)");
  assert.equal(r.records[0].gate?.[0].triggers[0].code, "code_changed_24h");
  ({ gate } = gateWith({ [ADDR.target]: { answer: ANSWERS.cautionStanding } }, { gateAction: "exposure" }));
  r = await gate.check(op([c(ADDR.target)]), "t");
  assert.equal(r.approve, false);
  assert.equal(r.records[0].rule, "gate=held (exposure)");
  ({ gate } = gateWith({ [ADDR.target]: { answer: ANSWERS.cautionStanding } }, { strict: true }));
  r = await gate.check(op([c(ADDR.target)]), "t");
  assert.equal(r.approve, false, "strict: every caution denies, as in 0.1.0");
  assert.equal(r.records[0].rule, "onCaution=block");
});

test("gate rules: one held call in a batch denies the whole UserOperation; no_flags_found calls are unchanged", async () => {
  const { gate } = gateWith({ [ADDR.target]: { answer: ANSWERS.noFlags }, [ADDR.token]: { answer: ANSWERS.cautionStanding }, [ADDR.spender]: { answer: ANSWERS.noFlags } });
  const r = await gate.check(op([c(ADDR.target), c(ADDR.token, approve(ADDR.spender, UNLIMITED))]), "t");
  assert.equal(r.approve, false);
  assert.deepEqual(r.records.map((x) => [x.situation, x.rule]), [["no_flags_found", "no_flags_found"], ["caution", "gate=held (exposure)"]]);
});

test("rules: no_flags_found passes; records keep the raw answer and not_checked", async () => {
  const { gate, stub } = gateWith({ [ADDR.target]: { answer: ANSWERS.noFlags } });
  const r = await gate.check(op([c(ADDR.target)]), "t");
  assert.equal(r.approve, true);
  assert.equal(r.records[0].situation, "no_flags_found");
  assert.deepEqual(r.records[0].not_checked, ANSWERS.noFlags.not_checked);
  const checks = (r.records[0].psch as { checks: Array<{ raw: { verdict: string } }> }).checks;
  assert.equal(checks[0].raw.verdict, "no_flags_found");
  assert.equal(stub.seen.length, 1);
  assert.equal(stub.seen[0].headers.authorization, `Bearer ${TEST_API_KEY}`);
  assert.equal(stub.seen[0].headers["user-agent"], "safetocall-recipe-test/0.0.0 (recipe safetocall)");
  assert.match(stub.seen[0].url, /^https:\/\/safetocall\.xyz\/v1\/contract\/8453\/0x2222222222222222222222222222222222222222$/);
});

test("rules: every kind of no verdict denies by default and passes only with onError=allow (fail open, recorded)", async () => {
  const cases: Array<[string, Parameters<typeof stubFetch>[0][string]]> = [
    ["timeout", { hang: true }],
    ["partial", { answer: ANSWERS.partial }],
    ["429", { status: 429, body: { error: "a free developer key allows 10 calls a minute" }, headers: { "retry-after": "30" } }],
    ["500", { status: 500, body: { error: "x" } }],
    ["503", { status: 503, body: { detail: { error: "check still running" } }, headers: { "retry-after": "8" } }],
    ["401", { status: 401, body: { error: "API key not recognized" } }],
    ["network", { network: true }],
    ["unknown verdict", { answer: ANSWERS.unknownVerdict }],
    ["empty not_checked", { answer: ANSWERS.noNotChecked }],
  ];
  for (const [name, spec] of cases) {
    let { gate } = gateWith({ [ADDR.target]: spec }, { timeoutMs: 300 });
    let r = await gate.check(op([c(ADDR.target)]), "t");
    assert.equal(r.approve, false, `${name}: must deny`);
    assert.equal(r.records[0].situation, "unverified", name);
    assert.equal(r.records[0].rule, "onError=block", name);
    ({ gate } = gateWith({ [ADDR.target]: spec }, { timeoutMs: 300, onError: "allow" }));
    r = await gate.check(op([c(ADDR.target)]), "t");
    assert.equal(r.approve, true, `${name}: onError=allow passes`);
    assert.equal(r.records[0].rule, "onError=allow (fail open)", name);
  }
});

test("rules: a stop on the spender inside approve denies; stop beats an error on another address", async () => {
  const { gate } = gateWith({ [ADDR.token]: { answer: ANSWERS.noFlags }, [ADDR.spender]: { answer: ANSWERS.stop }, [ADDR.target]: { status: 500 } }, { onError: "allow" });
  const r = await gate.check(op([c(ADDR.token, approve(ADDR.spender)), c(ADDR.target)]), "t");
  assert.equal(r.approve, false);
  const stop = r.records.find((x) => x.situation === "stop")!;
  assert.deepEqual(stop.targets.map((t) => t.role), ["to", "spender"]);
  assert.match(r.reason, /stop/);
});

test("rules: an address used twice is asked once; more than maxAddresses = no verdict", async () => {
  let { gate, stub } = gateWith({ "*": { answer: ANSWERS.noFlags } });
  let r = await gate.check(op([c(ADDR.token, approve(ADDR.spender)), c(ADDR.token, approve(ADDR.spender))]), "t");
  assert.equal(r.approve, true);
  assert.equal(stub.seen.length, 2);
  ({ gate, stub } = gateWith({ "*": { answer: ANSWERS.noFlags } }, { maxAddresses: 2 }));
  r = await gate.check(op([c(ADDR.token, approve(ADDR.spender)), c(ADDR.target)]), "t");
  assert.equal(r.approve, false);
  assert.equal(stub.seen.length, 0);
  assert.match(r.reason, /at most 2/);
});

test("rules: self-call, delegatecall, problems, 7702 delegates, unsupported chain, unknown chain, deployment, no call", async () => {
  const { gate } = gateWith({ "*": { answer: ANSWERS.noFlags } });
  let r = await gate.check(op([c(ADDR.account, "0x9517e29f")]), "t");
  assert.equal(r.approve, false);
  assert.equal(r.records[0].rule, "onSelfCall=block");
  r = await gateWith({ "*": { answer: ANSWERS.noFlags } }, { onSelfCall: "allow" }).gate.check(op([c(ADDR.account, "0x9517e29f")]), "t");
  assert.equal(r.approve, true);

  r = await gate.check(op([{ ...c(ADDR.target, "0xabcd"), kind: "delegatecall" }]), "t");
  assert.equal(r.approve, false);
  assert.match(r.reason, /delegatecall/);

  r = await gate.check(op([c(ADDR.target)], { problems: ["callData: selector 0xdeadbeef is not a smart-account execute format this gate reads"] }), "t");
  assert.equal(r.approve, false);

  r = await gate.check(op([c(ADDR.target)], { delegates: [ADDR.delegate] }), "t");
  assert.equal(r.approve, false);
  assert.match(r.reason, /EIP-7702/);
  r = await gateWith({ "*": { answer: ANSWERS.noFlags } }, { trustedDelegates: [ADDR.delegate.toUpperCase().replace("0X", "0x")] }).gate.check(op([c(ADDR.target)], { delegates: [ADDR.delegate] }), "t");
  assert.equal(r.approve, true);

  r = await gate.check(op([c(ADDR.target)], { chainId: 324 }), "t");
  assert.equal(r.approve, false);
  assert.equal(r.records[0].situation, "unsupported_chain");
  r = await gate.check(op([c(ADDR.target)], { chainId: null, chainProblem: "chainId is missing" }), "t");
  assert.equal(r.approve, false);

  r = await gate.check(op([c(ADDR.target)], { accountSetup: true }), "t");
  assert.equal(r.approve, true);
  assert.ok(r.records.some((x) => x.situation === "contract_creation"));
  r = await gate.check(op([]), "t");
  assert.equal(r.approve, true);
  assert.match(r.reason, /no flags found on 0 checked call|passed without a check/);
});

test("rules: no contract code at the target (your RPC) passes without asking SafeToCall", async () => {
  const stub = stubFetch({}, { rpcUrl: "https://rpc.example/base", rpc: { [ADDR.person]: "0x" } });
  const opts = gateOptionsFromEnv({ SAFETOCALL_API_KEY: TEST_API_KEY, STC_RPC_URL_8453: "https://rpc.example/base" }, "t/0", { fetch: stub.fetch });
  const r = await createGate(opts).check(op([c(ADDR.person, "0x", 10n ** 15n)]), "t");
  assert.equal(r.approve, true);
  assert.equal(r.records[0].situation, "no_code");
  assert.equal(stub.seen.filter((s) => s.url.includes("/v1/contract/")).length, 0);
});

test("without an API key the gate uses the free MCP route (psch provider), still the same rules", async () => {
  const seen: string[] = [];
  const fetchStub = (async (url: string | URL | Request, init?: RequestInit) => {
    seen.push(String(url));
    const body = JSON.parse(String(init?.body));
    assert.equal(body.params.name, "check_contract_before_send");
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { content: [{ type: "text", text: JSON.stringify(ANSWERS.stop) }] } }), { status: 200 });
  }) as typeof fetch;
  const r = await createGate({ client: "t/0", fetch: fetchStub }).check(op([c(ADDR.target)]), "t");
  assert.equal(r.approve, false);
  assert.deepEqual(seen, ["https://safetocall.xyz/mcp"]);
});

test("options: bad values are refused at start; env parsing", () => {
  assert.throws(() => createGate({ client: "t", onCaution: "ask" as never }), /onCaution/);
  assert.throws(() => createGate({ client: "t", timeoutMs: 0 }), /timeoutMs/);
  assert.throws(() => createGate({ client: "t", apiKey: "sk_live_wrong" }), /does not look like a SafeToCall API key/);
  assert.throws(() => gateOptionsFromEnv({ STC_ON_ERROR: "maybe" }, "t"), /STC_ON_ERROR/);
  assert.throws(() => gateOptionsFromEnv({ STC_TRUSTED_DELEGATES: "0x12" }, "t"), /STC_TRUSTED_DELEGATES/);
  assert.throws(() => gateOptionsFromEnv({ STC_API_URL: "http://evil.example" }, "t"), /STC_API_URL/);
  assert.throws(() => createGate({ client: "t", strict: "yes" as never }), /strict/);
  assert.throws(() => createGate({ client: "t", gateAction: "oneshot" as never }), /gateAction/);
  assert.throws(() => gateOptionsFromEnv({ STC_STRICT: "maybe" }, "t"), /STC_STRICT/);
  assert.throws(() => gateOptionsFromEnv({ STC_GATE_ACTION: "oneshot" }, "t"), /STC_GATE_ACTION/);
  assert.equal(gateOptionsFromEnv({}, "t").strict, undefined);
  assert.equal(gateOptionsFromEnv({ STC_STRICT: "true" }, "t").strict, true);
  assert.equal(gateOptionsFromEnv({ STC_STRICT: "0" }, "t").strict, false);
  assert.equal(gateOptionsFromEnv({ STC_GATE_ACTION: "Exposure" }, "t").gateAction, "exposure");
  const o = gateOptionsFromEnv({ STC_ON_CAUTION: "allow", STC_TIMEOUT_MS: "5000", STC_MAX_ADDRESSES: "4" }, "t");
  assert.equal(o.onCaution, "allow");
  assert.equal(o.timeoutMs, 5000);
  assert.equal(o.maxAddresses, 4);
  assert.deepEqual(parseChainId("0x89"), [137, null]);
  assert.deepEqual(parseChainId(56), [56, null]);
  assert.equal(parseChainId(-1)[0], null);
});

test("the key never appears in a record or a reason", async () => {
  const { gate } = gateWith({ [ADDR.target]: { status: 401, body: { error: "API key not recognized" } } });
  const r = await gate.check(op([c(ADDR.target, call(SEL.execute, A(ADDR.token), U(0), B("0x")))]), "t");
  assert.ok(!JSON.stringify(r).includes(TEST_API_KEY));
});

// ---- gate/0.5: the router is read at its official deployment; the calls inside a batch are checked like `to`
const MULTICALL3 = "0xca11bde05977b3631167028862be2a173976ca11";
const aggregate3 = (...calls: Array<[string, string]>) => call("82ad56cb", ARR(...calls.map(([to, data]) => TUP(A(to), U(0), B(data)))));
const tokens = (n: number) => Array.from({ length: n }, (_, i) => `0x${(0xa0 + i).toString(16).repeat(20)}`);

test("gate/0.5: a router call reads as a swap at the chain's official deployment; elsewhere, or on another chain, it is exposure", async () => {
  const { gate } = gateWith({ "*": { answer: ANSWERS.cautionStanding } });
  let r = await gate.check(op([c(BASE_UR, UR_SWAP)]), "t");
  assert.equal(r.approve, true, r.reason);
  assert.equal(r.records[0].gate_action?.action_hint, "oneshot");
  r = await gate.check(op([c(ADDR.target, UR_SWAP)]), "t");
  assert.equal(r.approve, false);
  assert.equal(r.records[0].rule, "gate=held (exposure)");
  assert.match(r.records[0].gate_action!.why, /not an official Universal Router deployment on chain 8453/);
  r = await gate.check(op([c(BASE_UR, UR_SWAP)], { chainId: 1 }), "t");
  assert.equal(r.approve, false);
  assert.match(r.records[0].gate_action!.why, /on chain 1:/);
});

test("gate/0.5 inner: a stop on an address inside the batch denies, with every option on allow", async () => {
  const { gate, stub } = gateWith(
    { [MULTICALL3]: { answer: ANSWERS.noFlags }, [ADDR.token]: { answer: ANSWERS.noFlags }, [ADDR.spender]: { answer: ANSWERS.stop } },
    { onCaution: "allow", onError: "allow" },
  );
  const r = await gate.check(op([c(MULTICALL3, aggregate3([ADDR.token, approve(ADDR.spender, 10n ** 6n)]))]), "t");
  assert.equal(r.approve, false);
  assert.deepEqual([r.records[0].situation, r.records[0].rule], ["stop", "stop (inside the batch)"]);
  assert.deepEqual(r.records[0].inner?.map((x) => [x.address, x.roles, x.verdict, x.action]), [
    [ADDR.token, ["to"], "no_flags_found", "pass"],
    [ADDR.spender, ["spender"], "stop", "block"],
  ]);
  assert.match(r.reason, /stop \(inside the batch\)/);
  assert.equal(stub.seen.length, 3);
});

test("gate/0.5 inner: no answer, an error, a timeout or a partial answer inside denies, whatever onError says", async () => {
  const cases: Array<[string, Parameters<typeof stubFetch>[0][string]]> = [
    ["timeout", { hang: true }],
    ["partial", { answer: ANSWERS.partial }],
    ["429", { status: 429, body: { error: "a free developer key allows 10 calls a minute" }, headers: { "retry-after": "30" } }],
    ["500", { status: 500, body: { error: "x" } }],
    ["network", { network: true }],
    ["unknown verdict", { answer: ANSWERS.unknownVerdict }],
    ["empty not_checked", { answer: ANSWERS.noNotChecked }],
  ];
  for (const [name, spec] of cases) {
    const { gate } = gateWith({ [MULTICALL3]: { answer: ANSWERS.noFlags }, [ADDR.token]: spec }, { timeoutMs: 300, onError: "allow", onCaution: "allow" });
    const r = await gate.check(op([c(MULTICALL3, aggregate3([ADDR.token, transfer(ADDR.person, 5)]))]), "t");
    assert.equal(r.approve, false, `${name}: must deny`);
    assert.deepEqual([r.records[0].situation, r.records[0].rule, r.records[0].action], ["unverified", "inner check fail closed", "block"], name);
    assert.deepEqual(r.records[0].inner?.map((x) => [x.address, x.unverified]), [[ADDR.token, true]], name);
  }
  // a batch that does not read (cut short) is not checked inside: denied the same way
  const { gate } = gateWith({ "*": { answer: ANSWERS.noFlags } }, { onError: "allow" });
  const r = await gate.check(op([c(MULTICALL3, "0x82ad56cb" + "0".repeat(62) + "20")]), "t");
  assert.equal(r.approve, false);
  assert.equal(r.records[0].rule, "inner check fail closed");
  assert.match(r.reason, /calls inside the batch not checked/);
});

test("gate/0.5 inner: at most 8 distinct addresses inside the batches of one UserOperation; more denies before any check", async () => {
  const batch = (ts: string[]) => aggregate3(...ts.map((t) => [t, transfer(ADDR.person, 1)] as [string, string]));
  let { gate, stub } = gateWith({ "*": { answer: ANSWERS.noFlags } }, { onError: "allow" });
  let r = await gate.check(op([c(MULTICALL3, batch(tokens(8)))]), "t");
  assert.equal(r.approve, true, r.reason);
  assert.equal(r.records[0].inner?.length, 8);
  assert.equal(stub.seen.length, 9);
  for (const calls of [[c(MULTICALL3, batch(tokens(9)))], [c(MULTICALL3, batch(tokens(5))), c(ADDR.target, batch(tokens(9).slice(4)))]]) {
    ({ gate, stub } = gateWith({ "*": { answer: ANSWERS.noFlags } }, { onError: "allow" }));
    r = await gate.check(op(calls), "t");
    assert.equal(r.approve, false);
    assert.match(r.reason, /batch too large to check: 9 distinct addresses/);
    assert.equal(r.records[0].rule, "inner check fail closed");
    assert.equal(stub.seen.length, 0);
  }
});

test("gate/0.5 inner: a caution inside follows the caution rule of `to`, with the action hint of its calls", async () => {
  const table = { [MULTICALL3]: { answer: ANSWERS.noFlags }, "*": { answer: ANSWERS.cautionStanding } };
  const exact = aggregate3([ADDR.token, approve(ADDR.spender, 10n ** 6n)]);
  let { gate } = gateWith(table);
  let r = await gate.check(op([c(MULTICALL3, aggregate3([ADDR.token, approve(ADDR.spender, UNLIMITED)]))]), "t");
  assert.equal(r.approve, false);
  assert.deepEqual([r.records[0].situation, r.records[0].rule], ["caution", "gate=held (inside the batch)"]);
  assert.deepEqual(r.records[0].inner?.map((x) => [x.address, x.hint, x.action]), [[ADDR.token, "exposure", "hold"], [ADDR.spender, "exposure", "hold"]]);
  ({ gate } = gateWith(table, { approvalNeed: () => 10n ** 6n }));
  r = await gate.check(op([c(MULTICALL3, exact)]), "t");
  assert.equal(r.approve, true, r.reason);
  assert.deepEqual([r.records[0].situation, r.records[0].rule], ["caution", "gate=pass (inside the batch)"]);
  assert.match(r.reason, /caution passed by the gate rules on 1 call/);
  ({ gate } = gateWith(table, { approvalNeed: () => 10n ** 6n, strict: true }));
  r = await gate.check(op([c(MULTICALL3, exact)]), "t");
  assert.equal(r.approve, false);
  assert.equal(r.records[0].rule, "onCaution=block (inside the batch)");
  ({ gate } = gateWith(table, { onCaution: "allow" }));
  r = await gate.check(op([c(MULTICALL3, exact)]), "t");
  assert.equal(r.approve, true);
  assert.equal(r.records[0].rule, "onCaution=allow (inside the batch)");
  ({ gate } = gateWith(table, { approvalNeed: () => 10n ** 6n, gateAction: "exposure" }));
  r = await gate.check(op([c(MULTICALL3, exact)]), "t");
  assert.equal(r.approve, false, "gateAction=exposure: every address inside is gated as exposure");
  assert.ok(r.records[0].inner!.every((x) => x.hint === "exposure"));
});

test("gate/0.5 inner: a router call inside a batch is read at the official deployment; elsewhere its address is checked as exposure", async () => {
  const table = { [MULTICALL3]: { answer: ANSWERS.noFlags }, "*": { answer: ANSWERS.cautionStanding } };
  const { gate } = gateWith(table);
  let r = await gate.check(op([c(MULTICALL3, aggregate3([BASE_UR, UR_SWAP]))]), "t");
  assert.equal(r.approve, true, r.reason);
  assert.deepEqual(r.records[0].inner?.map((x) => [x.address, x.hint, x.action]), [[BASE_UR, "oneshot", "pass"]]);
  r = await gate.check(op([c(MULTICALL3, aggregate3([ADDR.other, UR_SWAP]))]), "t");
  assert.equal(r.approve, false);
  assert.deepEqual(r.records[0].inner?.map((x) => [x.address, x.hint, x.action]), [[ADDR.other, "exposure", "hold"]]);
  assert.match(r.records[0].inner![0].calls[0], /commands not read/);
});

test("gate/0.5 inner: a Safe transaction inside a call, delegatecalling the chain's official MultiSend, is unwrapped and its calls checked", async () => {
  const SAFE = "0x" + "99".repeat(20);
  const MS = "0x40a2accbd92bca938b02010e17a5b8929b49130d"; // Safe MultiSendCallOnly 1.3.0 (official on Base)
  const packed = (txs: Array<[string, string]>) =>
    "0x" + txs.map(([to, data]) => "00" + to.slice(2) + "0".repeat(64) + ((data.length - 2) / 2).toString(16).padStart(64, "0") + data.slice(2)).join("");
  const execTx = (delegate: string) =>
    call("6a761202", A(delegate), U(0), B(call("8d80ff0a", B(packed([[ADDR.token, approve(ADDR.spender, 10n ** 6n)]])))), U(1), U(0), U(0), U(0),
      A(`0x${"00".repeat(20)}`), A(`0x${"00".repeat(20)}`), B(`0x${"11".repeat(65)}`));
  const table = { [SAFE]: { answer: ANSWERS.noFlags }, [ADDR.token]: { answer: ANSWERS.noFlags }, [ADDR.spender]: { answer: ANSWERS.stop }, "*": { answer: ANSWERS.noFlags } };
  const { gate } = gateWith(table, { onError: "allow" });
  let r = await gate.check(op([c(SAFE, execTx(MS))]), "t");
  assert.equal(r.approve, false);
  assert.equal(r.records[0].rule, "stop (inside the batch)");
  assert.deepEqual(r.records[0].inner?.map((x) => [x.address, x.roles]), [[ADDR.token, ["to"]], [ADDR.spender, ["spender"]], [MS, ["to"]]]);
  assert.match(r.records[0].inner![1].calls[0], /Safe execTransaction > Safe multiSend > approve/);
  // a delegatecall to any other address is not unwrapped: that address is asked, its calls are not read (exposure)
  r = await gate.check(op([c(SAFE, execTx(ADDR.other))]), "t");
  assert.equal(r.records[0].inner?.some((x) => x.address === ADDR.spender), false);
});

test("gate/0.5 inner: the checks inside run in parallel with `to`, inside one time budget", async () => {
  const { gate } = gateWith({ "*": { answer: ANSWERS.noFlags, delayMs: 300 } }, { timeoutMs: 1500 });
  const t0 = Date.now();
  const r = await gate.check(op([c(MULTICALL3, aggregate3(...tokens(4).map((t) => [t, transfer(ADDR.person, 1)] as [string, string])))]), "t");
  assert.equal(r.approve, true, r.reason);
  assert.equal(r.records[0].inner?.length, 4);
  assert.ok(Date.now() - t0 < 1200, `took ${Date.now() - t0} ms`);
});
