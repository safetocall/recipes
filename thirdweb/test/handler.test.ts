// SPDX-License-Identifier: MIT
/**
 * thirdweb server verifier: body shaped like the docs' "Backend endpoint specification"
 * ({clientId, chainId, userOp: {sender, targets, gasLimit, gasPrice, data?: {targets, callDatas, values}}}),
 * SafeToCall answers mocked. No network.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { callsFromBody, handlerFromEnv } from "../src/handler.ts";
import { approve, transfer } from "../src/safetocall/testing/abi-encode.ts";
import { ADDR, ANSWERS, stubFetch, TEST_API_KEY, type Spec } from "../src/safetocall/testing/stub-safetocall.ts";

const SECRET = "test-secret-0123456789-abcdefgh"; // test value
const HEADER = "x-safetocall-verifier-secret";

function body(calls: Array<[string, string, string]> | null, over: Record<string, unknown> = {}) {
  return JSON.stringify({
    clientId: "client_placeholder",
    chainId: 8453,
    userOp: {
      sender: ADDR.account,
      targets: (calls ?? [[ADDR.target, "0", "0x"]]).map((c) => c[0]),
      gasLimit: "150000",
      gasPrice: "1000000000",
      ...(calls ? { data: { targets: calls.map((c) => c[0]), values: calls.map((c) => c[1]), callDatas: calls.map((c) => c[2]) } } : {}),
    },
    ...over,
  });
}

function setup(table: Record<string, Spec>, env: Record<string, string> = {}) {
  const stub = stubFetch(table);
  const lines: string[] = [];
  const handler = handlerFromEnv({ THIRDWEB_VERIFIER_SECRET: SECRET, SAFETOCALL_API_KEY: TEST_API_KEY, STC_TIMEOUT_MS: "400", ...env }, { fetch: stub.fetch, log: (l) => lines.push(l) });
  return { stub, lines, handler };
}
async function run(handler: (r: Request) => Promise<Response>, raw: string, headers: Record<string, string> = { [HEADER]: SECRET }) {
  const res = await handler(
    new Request("https://verifier.example/verify-transaction", { method: "POST", headers: { "content-type": "application/json", referer: "https://api.thirdweb.com", ...headers }, body: raw }),
  );
  return { status: res.status, json: (await res.json()) as { isAllowed?: boolean; reason?: string; error?: string } };
}

test("shared-secret header: missing or wrong -> 401; too short a secret refuses to start", async () => {
  const { handler, stub } = setup({ "*": { answer: ANSWERS.noFlags } });
  assert.equal((await run(handler, body([[ADDR.target, "0", "0x"]]), {})).status, 401);
  assert.equal((await run(handler, body([[ADDR.target, "0", "0x"]]), { [HEADER]: `${SECRET}x` })).status, 401);
  assert.equal(stub.seen.length, 0);
  assert.throws(() => handlerFromEnv({ THIRDWEB_VERIFIER_SECRET: "short" }), /24 characters/);
  assert.equal((await handler(new Request("https://h/", { method: "GET", headers: { [HEADER]: SECRET } }))).status, 405);
});

test("no_flags_found -> {isAllowed: true, reason}; the reason never calls anything safe", async () => {
  const { handler, stub, lines } = setup({ [ADDR.target]: { answer: ANSWERS.noFlags } });
  const r = await run(handler, body([[ADDR.target, "0", "0xd0e30db0"]]));
  assert.equal(r.status, 200);
  assert.equal(r.json.isAllowed, true);
  assert.match(r.json.reason!, /no flags found/);
  assert.ok(!/\bsafe\b/i.test(r.json.reason!));
  assert.equal(stub.seen[0].headers["user-agent"], "safetocall-recipe-thirdweb/0.1.0 (recipe safetocall)");
  assert.equal(JSON.parse(lines[0]).records[0].method, "thirdweb:server-verifier");
});

test("stop -> false with the stop reason; caution -> false by default, true with STC_ON_CAUTION=allow", async () => {
  let r = await run(setup({ [ADDR.target]: { answer: ANSWERS.stop } }).handler, body([[ADDR.target, "0", "0x"]]));
  assert.equal(r.json.isAllowed, false);
  assert.match(r.json.reason!, /stop/);
  r = await run(setup({ [ADDR.target]: { answer: ANSWERS.caution } }).handler, body([[ADDR.target, "0", "0x"]]));
  assert.equal(r.json.isAllowed, false);
  assert.match(r.json.reason!, /gate=held \(oneshot\)/); // no caution texts listed: the gate rules hold it
  r = await run(setup({ [ADDR.target]: { answer: ANSWERS.caution } }, { STC_STRICT: "true" }).handler, body([[ADDR.target, "0", "0x"]]));
  assert.equal(r.json.isAllowed, false);
  assert.match(r.json.reason!, /onCaution=block/);
  r = await run(setup({ [ADDR.target]: { answer: ANSWERS.caution } }, { STC_ON_CAUTION: "allow" }).handler, body([[ADDR.target, "0", "0x"]]));
  assert.equal(r.json.isAllowed, true);
});

test("timeout, partial, 429, 500, network -> false; STC_ON_ERROR=allow -> true (fail open, in the reason)", async () => {
  for (const spec of [{ hang: true }, { answer: ANSWERS.partial }, { status: 429 }, { status: 500 }, { network: true }] as Spec[]) {
    assert.equal((await run(setup({ [ADDR.target]: spec }).handler, body([[ADDR.target, "0", "0x"]]))).json.isAllowed, false, JSON.stringify(spec));
    const open = await run(setup({ [ADDR.target]: spec }, { STC_ON_ERROR: "allow" }).handler, body([[ADDR.target, "0", "0x"]]));
    assert.equal(open.json.isAllowed, true, JSON.stringify(spec));
    assert.match(open.json.reason!, /fail open/);
  }
});

test("batch with approve: token and spender are checked; a caution on the spender denies", async () => {
  const { handler, stub } = setup({ [ADDR.token]: { answer: ANSWERS.noFlags }, [ADDR.spender]: { answer: ANSWERS.caution }, [ADDR.target]: { answer: ANSWERS.noFlags } });
  const r = await run(handler, body([
    [ADDR.token, "0", approve(ADDR.spender)],
    [ADDR.target, "0x0", "0x"],
  ]));
  assert.equal(r.json.isAllowed, false);
  assert.deepEqual(stub.seen.map((s) => s.url.split("/").pop()).sort(), [ADDR.spender, ADDR.target, ADDR.token].sort());
});

test("ERC-20 transfer: the token is checked, the recipient is not", async () => {
  const { handler, stub } = setup({ [ADDR.token]: { answer: ANSWERS.noFlags } });
  assert.equal((await run(handler, body([[ADDR.token, "0", transfer(ADDR.person)]]))).json.isAllowed, true);
  assert.deepEqual(stub.seen.map((s) => s.url.split("/").pop()), [ADDR.token]);
});

test("without userOp.data: targets are still checked (a stop denies) but the answer is no verdict -> false by default", async () => {
  let r = await run(setup({ [ADDR.target]: { answer: ANSWERS.noFlags } }).handler, body(null));
  assert.equal(r.json.isAllowed, false);
  assert.match(r.json.reason!, /userOp.data is missing/);
  r = await run(setup({ [ADDR.target]: { answer: ANSWERS.stop } }, { STC_ON_ERROR: "allow" }).handler, body(null));
  assert.equal(r.json.isAllowed, false);
  assert.match(r.json.reason!, /stop/);
});

test("callsFromBody: mismatched arrays and extra targets are problems", () => {
  assert.match(callsFromBody({ data: { targets: [ADDR.target], callDatas: [], values: [] } }).problems[0], /lengths differ/);
  assert.match(callsFromBody({ targets: [ADDR.target, ADDR.other], data: { targets: [ADDR.target], callDatas: ["0x"], values: ["0"] } }).problems[0], /not in userOp.data/);
  assert.match(callsFromBody({}).problems[0], /neither data nor targets/);
});

test("THIRDWEB_CLIENT_ID set: another client id -> false without a check; unsupported chain -> false", async () => {
  const { handler, stub } = setup({ "*": { answer: ANSWERS.noFlags } }, { THIRDWEB_CLIENT_ID: "client_mine" });
  const r = await run(handler, body([[ADDR.target, "0", "0x"]]));
  assert.equal(r.json.isAllowed, false);
  assert.equal(stub.seen.length, 0);
  assert.equal((await run(setup({ "*": { answer: ANSWERS.noFlags } }).handler, body([[ADDR.target, "0", "0x"]], { chainId: 324 }))).json.isAllowed, false);
});

test("a body that is not the documented shape -> 200 isAllowed false", async () => {
  const { handler } = setup({ "*": { answer: ANSWERS.noFlags } });
  for (const raw of ["[]", "{}", "x", '{"chainId": 8453, "userOp": 5}']) {
    const r = await run(handler, raw);
    assert.equal(r.status, 200, raw);
    assert.equal(r.json.isAllowed, false, raw);
  }
});

test("gate rules: a standing authority fact passes a oneshot call; an unlimited approve (exposure) is denied; STC_STRICT=true denies both", async () => {
  const standing = { "*": { answer: ANSWERS.cautionStanding } };
  let r = await run(setup(standing).handler, body([[ADDR.target, "0", transfer(ADDR.person, 5)]]));
  assert.equal(r.json.isAllowed, true, r.json.reason);
  assert.match(r.json.reason!, /gate=pass \(oneshot\)/);
  r = await run(setup(standing).handler, body([[ADDR.token, "0", approve(ADDR.spender, (1n << 256n) - 1n)]]));
  assert.equal(r.json.isAllowed, false);
  assert.match(r.json.reason!, /gate=held \(exposure\)/);
  r = await run(setup(standing, { STC_STRICT: "true" }).handler, body([[ADDR.target, "0", transfer(ADDR.person, 5)]]));
  assert.equal(r.json.isAllowed, false);
  r = await run(setup(standing, { STC_GATE_ACTION: "exposure" }).handler, body([[ADDR.target, "0", transfer(ADDR.person, 5)]]));
  assert.equal(r.json.isAllowed, false);
});
