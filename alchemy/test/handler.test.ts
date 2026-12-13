// SPDX-License-Identifier: MIT
/**
 * Alchemy Gas Manager webhook: payload shaped like the docs example
 * ({"userOperation": {}, "policyId": "", "chainId": "", "webhookData": ""}), signed like the docs say
 * (hex HMAC-SHA256 of the raw body, header X-Alchemy-Signature), SafeToCall answers mocked. No network.
 */
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";
import { handlerFromEnv, isValidAlchemySignature } from "../src/handler.ts";
import { A, ARR, approve, B, call, SEL, transfer, TUP, U } from "../src/safetocall/testing/abi-encode.ts";
import { ADDR, ANSWERS, stubFetch, TEST_API_KEY, type Spec } from "../src/safetocall/testing/stub-safetocall.ts";

const SIGNING_KEY = `whsec_${"k".repeat(32)}`; // test value, not a real key

function userOp(callData: string, over: Record<string, unknown> = {}) {
  // EntryPoint v0.7 JSON-RPC form (the docs: "Its shape depends on the EntryPoint version")
  return {
    sender: ADDR.account,
    nonce: "0x0",
    factory: null,
    factoryData: null,
    callData,
    callGasLimit: "0x186a0",
    verificationGasLimit: "0x186a0",
    preVerificationGas: "0xc350",
    maxFeePerGas: "0x3b9aca00",
    maxPriorityFeePerGas: "0x3b9aca00",
    signature: "0x",
    ...over,
  };
}

function body(callData: string, over: Record<string, unknown> = {}, chainId: unknown = "8453") {
  return JSON.stringify({ userOperation: userOp(callData, over), policyId: "00000000-0000-0000-0000-000000000000", chainId, webhookData: "" });
}

function signed(raw: string, signature = createHmac("sha256", SIGNING_KEY).update(raw, "utf8").digest("hex")) {
  return new Request("https://hooks.example/sponsor", { method: "POST", headers: { "content-type": "application/json", "x-alchemy-signature": signature }, body: raw });
}

function setup(table: Record<string, Spec>, env: Record<string, string> = {}) {
  const stub = stubFetch(table, { rpcUrl: "https://rpc.example/base", rpc: { [ADDR.person]: "0x" } });
  const lines: string[] = [];
  const handler = handlerFromEnv({ ALCHEMY_WEBHOOK_SIGNING_KEY: SIGNING_KEY, SAFETOCALL_API_KEY: TEST_API_KEY, STC_TIMEOUT_MS: "400", ...env }, { fetch: stub.fetch, log: (l) => lines.push(l) });
  return { stub, lines, handler };
}

async function run(handler: (r: Request) => Promise<Response>, raw: string) {
  const res = await handler(signed(raw));
  return { status: res.status, json: (await res.json()) as Record<string, unknown> };
}

const single = (to: string, data = "0x") => call(SEL.execute, A(to), U(0), B(data));

test("signature: Web Crypto check equals Alchemy's node:crypto example", async () => {
  const raw = body(single(ADDR.target));
  const sig = createHmac("sha256", SIGNING_KEY).update(raw, "utf8").digest("hex");
  assert.equal(await isValidAlchemySignature(raw, sig, SIGNING_KEY), true);
  assert.equal(await isValidAlchemySignature(raw + " ", sig, SIGNING_KEY), false);
  assert.equal(await isValidAlchemySignature(raw, sig.toUpperCase(), SIGNING_KEY), false);
  assert.equal(await isValidAlchemySignature(raw, null, SIGNING_KEY), false);
});

test("missing, wrong or stale signature -> 401 and SafeToCall is not asked", async () => {
  const { handler, stub } = setup({ "*": { answer: ANSWERS.noFlags } });
  const raw = body(single(ADDR.target));
  let res = await handler(new Request("https://h/", { method: "POST", body: raw }));
  assert.equal(res.status, 401);
  res = await handler(signed(raw, "0".repeat(64)));
  assert.equal(res.status, 401);
  res = await handler(signed(raw.replace("8453", "1"), createHmac("sha256", SIGNING_KEY).update(raw).digest("hex")));
  assert.equal(res.status, 401);
  assert.equal(stub.seen.length, 0);
});

test("not configured -> refuses to start; GET -> 405", async () => {
  assert.throws(() => handlerFromEnv({ SAFETOCALL_API_KEY: TEST_API_KEY }), /ALCHEMY_WEBHOOK_SIGNING_KEY/);
  const { handler } = setup({});
  assert.equal((await handler(new Request("https://h/", { method: "GET" }))).status, 405);
});

test("no_flags_found -> 200 {approved: true}; exactly the documented answer shape", async () => {
  const { handler, stub, lines } = setup({ [ADDR.target]: { answer: ANSWERS.noFlags } });
  const r = await run(handler, body(single(ADDR.target, "0xd0e30db0")));
  assert.equal(r.status, 200);
  assert.deepEqual(r.json, { approved: true });
  assert.equal(stub.seen.length, 1);
  assert.match(stub.seen[0].url, /\/v1\/contract\/8453\/0x2222222222222222222222222222222222222222$/);
  assert.equal(stub.seen[0].headers.authorization, `Bearer ${TEST_API_KEY}`);
  assert.equal(stub.seen[0].headers["user-agent"], "safetocall-recipe-alchemy/0.1.0 (recipe safetocall)");
  const line = JSON.parse(lines[0]);
  assert.equal(line.approve, true);
  assert.equal(line.records[0].schema, "safetocall-send/0.1");
  assert.equal(line.records[0].method, "alchemy-gas-manager:sponsorship");
  assert.ok(!lines[0].includes(TEST_API_KEY));
});

test("stop -> approved false; caution -> false by default, true with STC_ON_CAUTION=allow", async () => {
  assert.deepEqual((await run(setup({ [ADDR.target]: { answer: ANSWERS.stop } }).handler, body(single(ADDR.target)))).json, { approved: false });
  assert.deepEqual((await run(setup({ [ADDR.target]: { answer: ANSWERS.caution } }).handler, body(single(ADDR.target)))).json, { approved: false });
  assert.deepEqual((await run(setup({ [ADDR.target]: { answer: ANSWERS.caution } }, { STC_ON_CAUTION: "allow" }).handler, body(single(ADDR.target)))).json, { approved: true });
  // stop cannot be let through by any option
  const all = { STC_ON_CAUTION: "allow", STC_ON_ERROR: "allow", STC_ON_SELF_CALL: "allow", STC_ON_UNSUPPORTED_CHAIN: "allow" };
  assert.deepEqual((await run(setup({ [ADDR.target]: { answer: ANSWERS.stop } }, all).handler, body(single(ADDR.target)))).json, { approved: false });
});

test("timeout, partial, 429, 500, network error -> false (fail closed); STC_ON_ERROR=allow -> true", async () => {
  const specs: Spec[] = [{ hang: true }, { answer: ANSWERS.partial }, { status: 429, headers: { "retry-after": "60" } }, { status: 500 }, { network: true }];
  for (const spec of specs) {
    assert.deepEqual((await run(setup({ [ADDR.target]: spec }).handler, body(single(ADDR.target)))).json, { approved: false }, JSON.stringify(spec));
    assert.deepEqual((await run(setup({ [ADDR.target]: spec }, { STC_ON_ERROR: "allow" }).handler, body(single(ADDR.target)))).json, { approved: true }, JSON.stringify(spec));
  }
});

test("executeBatch with approve(spender): a stop on the spender denies the whole UserOperation", async () => {
  const cd = call(SEL.executeBatchTuples, ARR(TUP(A(ADDR.token), U(0), B(approve(ADDR.spender))), TUP(A(ADDR.target), U(0), B("0x"))));
  const { handler, stub, lines } = setup({ [ADDR.token]: { answer: ANSWERS.noFlags }, [ADDR.target]: { answer: ANSWERS.noFlags }, [ADDR.spender]: { answer: ANSWERS.stop } });
  assert.deepEqual((await run(handler, body(cd))).json, { approved: false });
  assert.equal(stub.seen.length, 3);
  assert.match(JSON.parse(lines[0]).reason, /stop/);
  // the same batch with every address clean is approved
  const ok = setup({ "*": { answer: ANSWERS.noFlags } });
  assert.deepEqual((await run(ok.handler, body(cd))).json, { approved: true });
});

test("callData this gate cannot read -> false; plain transfer to a person with STC_RPC_URL -> true without a check", async () => {
  assert.deepEqual((await run(setup({ "*": { answer: ANSWERS.noFlags } }).handler, body("0xdeadbeef00"))).json, { approved: false });
  const { handler, stub } = setup({ "*": { answer: ANSWERS.caution } }, { STC_RPC_URL_8453: "https://rpc.example/base" });
  const cd = call(SEL.execute, A(ADDR.person), U(10n ** 15n), B("0x"));
  assert.deepEqual((await run(handler, body(cd))).json, { approved: true });
  assert.equal(stub.seen.filter((s) => s.url.includes("/v1/contract/")).length, 0);
});

test("ERC-20 transfer: only the token (to) is checked, not the recipient", async () => {
  const { handler, stub } = setup({ [ADDR.token]: { answer: ANSWERS.noFlags } });
  assert.deepEqual((await run(handler, body(single(ADDR.token, transfer(ADDR.person))))).json, { approved: true });
  assert.deepEqual(stub.seen.map((s) => s.url.split("/").pop()), [ADDR.token]);
});

test("EIP-7702 (EntryPoint v0.8 eip7702Auth): false unless the delegate is in STC_TRUSTED_DELEGATES", async () => {
  const over = { factory: "0x7702000000000000000000000000000000000000", eip7702Auth: { chainId: "0x2105", address: ADDR.delegate, nonce: "0x0", yParity: "0x0", r: "0x01", s: "0x02" } };
  assert.deepEqual((await run(setup({ "*": { answer: ANSWERS.noFlags } }).handler, body(single(ADDR.target), over))).json, { approved: false });
  assert.deepEqual(
    (await run(setup({ "*": { answer: ANSWERS.noFlags } }, { STC_TRUSTED_DELEGATES: ADDR.delegate }).handler, body(single(ADDR.target), over))).json,
    { approved: true },
  );
});

test("first operation of a new account (factory) is approved when its calls pass; account self-call needs STC_ON_SELF_CALL=allow", async () => {
  const deploy = { factory: ADDR.factory, factoryData: "0x5fbfb9cf" };
  assert.deepEqual((await run(setup({ "*": { answer: ANSWERS.noFlags } }).handler, body(single(ADDR.target), deploy))).json, { approved: true });
  const self = call(SEL.execute, A(ADDR.account), U(0), B("0x9517e29f"));
  assert.deepEqual((await run(setup({ "*": { answer: ANSWERS.noFlags } }).handler, body(self))).json, { approved: false });
  assert.deepEqual((await run(setup({ "*": { answer: ANSWERS.noFlags } }, { STC_ON_SELF_CALL: "allow" }).handler, body(self))).json, { approved: true });
});

test("chainId as \"8453\", \"0x2105\", 8453 or \"base-mainnet\"; an unsupported or unreadable chain -> false", async () => {
  for (const chainId of ["8453", "0x2105", 8453, "base-mainnet"]) {
    const { handler, stub } = setup({ "*": { answer: ANSWERS.noFlags } });
    assert.deepEqual((await run(handler, body(single(ADDR.target), {}, chainId))).json, { approved: true }, String(chainId));
    assert.match(stub.seen[0].url, /\/v1\/contract\/8453\//);
  }
  assert.deepEqual((await run(setup({ "*": { answer: ANSWERS.noFlags } }).handler, body(single(ADDR.target), {}, "324"))).json, { approved: false });
  assert.deepEqual((await run(setup({ "*": { answer: ANSWERS.noFlags } }).handler, body(single(ADDR.target), {}, ""))).json, { approved: false });
});

test("a signed body that is not the documented shape -> false, not a crash", async () => {
  const { handler } = setup({ "*": { answer: ANSWERS.noFlags } });
  for (const raw of ["[]", "{}", '{"userOperation": "x", "chainId": "8453"}', "not json"]) {
    const r = await run(handler, raw);
    assert.equal(r.status, 200, raw);
    assert.deepEqual(r.json, { approved: false }, raw);
  }
});

test("gate rules: a standing authority fact sponsors a oneshot call; an unlimited approve (exposure) does not; STC_STRICT=true denies both", async () => {
  const standing = { "*": { answer: ANSWERS.cautionStanding } };
  assert.deepEqual((await run(setup(standing).handler, body(single(ADDR.target, transfer(ADDR.person, 5))))).json, { approved: true });
  assert.deepEqual((await run(setup(standing).handler, body(single(ADDR.token, approve(ADDR.spender, (1n << 256n) - 1n))))).json, { approved: false });
  assert.deepEqual((await run(setup(standing, { STC_STRICT: "true" }).handler, body(single(ADDR.target, transfer(ADDR.person, 5))))).json, { approved: false });
  assert.deepEqual((await run(setup({ "*": { answer: ANSWERS.cautionChange } }).handler, body(single(ADDR.target)))).json, { approved: false });
});
