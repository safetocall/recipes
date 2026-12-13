// SPDX-License-Identifier: MIT
/**
 * Pimlico sponsorship-policy webhook: body shaped like the docs
 * ({type, data: {object: {userOperation, entryPoint, chainId, sponsorshipPolicyId, apiKey}}}), signed the svix way,
 * SafeToCall answers mocked. No network. The developer's Pimlico apiKey must never leave this handler.
 */
import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";
import { test } from "node:test";
import { FINALIZED, handlerFromEnv, REQUESTED } from "../src/handler.ts";
import { base57Decode, PIMLICO_ALPHABET, signingKeyFromSecret, verifyWebhook } from "../src/verify.ts";
import { A, ARR, approve, B, B32, call, encode, SEL, transfer, TUP, U } from "../src/safetocall/testing/abi-encode.ts";
import { ADDR, ANSWERS, stubFetch, TEST_API_KEY, type Spec } from "../src/safetocall/testing/stub-safetocall.ts";

function base57Encode(bytes: Uint8Array): string {
  let zeroes = 0;
  while (zeroes < bytes.length && bytes[zeroes] === 0) zeroes++;
  let n = 0n;
  for (const b of bytes.slice(zeroes)) n = n * 256n + BigInt(b);
  let s = "";
  while (n > 0n) {
    s = PIMLICO_ALPHABET[Number(n % 57n)] + s;
    n /= 57n;
  }
  return PIMLICO_ALPHABET[0].repeat(zeroes) + s;
}

const RAW_SECRET = new Uint8Array(randomBytes(24));
const SECRET = `pim_whsec_${base57Encode(RAW_SECRET)}`; // test value, not a real secret
const PIMLICO_API_KEY = "pim_TESTKEYdoNotLeak1234567890"; // placeholder for the apiKey field
const NOW = 1_765_650_000;

function sign(raw: string, secret = SECRET, id = "msg_test_1", ts = NOW) {
  const key = signingKeyFromSecret(secret);
  const sig = createHmac("sha256", key).update(`${id}.${ts}.${raw}`).digest("base64");
  return { "svix-id": id, "svix-timestamp": String(ts), "svix-signature": `v1,${sig}` };
}

function payload(callData: string, type = REQUESTED, over: Record<string, unknown> = {}) {
  return JSON.stringify({
    type,
    data: {
      object: {
        userOperation: {
          sender: ADDR.account,
          nonce: "0x0",
          callData,
          callGasLimit: "0x186a0",
          verificationGasLimit: "0x186a0",
          preVerificationGas: "0xc350",
          maxFeePerGas: "0x3b9aca00",
          maxPriorityFeePerGas: "0x3b9aca00",
          signature: "0x",
          ...over,
        },
        entryPoint: "0x0000000071727De22E5E9d8BAf0edAc6f37da032",
        chainId: 8453,
        sponsorshipPolicyId: "sp_placeholder",
        apiKey: PIMLICO_API_KEY,
        paymasterContext: null,
      },
    },
  });
}

function setup(table: Record<string, Spec>, env: Record<string, string> = {}) {
  const stub = stubFetch(table);
  const lines: string[] = [];
  const handler = handlerFromEnv({ PIMLICO_WEBHOOK_SECRET: SECRET, SAFETOCALL_API_KEY: TEST_API_KEY, STC_TIMEOUT_MS: "400", ...env }, { fetch: stub.fetch, log: (l) => lines.push(l), now: () => NOW });
  return { stub, lines, handler };
}
async function run(handler: (r: Request) => Promise<Response>, raw: string, headers = sign(raw)) {
  const res = await handler(new Request("https://hooks.example/pimlico", { method: "POST", headers: { "content-type": "application/json", ...headers }, body: raw }));
  return { status: res.status, json: (await res.json()) as Record<string, unknown> };
}
const single = (to: string, data = "0x") => call(SEL.execute, A(to), U(0), B(data));

test("svix signature: the published svix example verifies (whsec_ form)", async () => {
  // svix docs / test suite example
  const key = signingKeyFromSecret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw");
  const h = new Headers({ "svix-id": "msg_p5jXN8AQM9LWM0D4loKWxJek", "svix-timestamp": "1614265330", "svix-signature": "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=" });
  assert.deepEqual(await verifyWebhook('{"test": 2432232314}', h, key, 1614265330), { ok: true });
  assert.equal((await verifyWebhook('{"test": 2432232315}', h, key, 1614265330)).ok, false);
});

test("pim_whsec_ secret: base57 round trip; leading zero bytes; 'w' is refused", () => {
  assert.deepEqual(base57Decode(base57Encode(RAW_SECRET)), RAW_SECRET);
  assert.deepEqual(base57Decode("11"), new Uint8Array([0, 0]));
  assert.throws(() => base57Decode("abcw"), /outside the Pimlico alphabet/);
  assert.throws(() => signingKeyFromSecret("nope"), /pim_whsec_/);
});

test("signature missing, wrong, old or from another secret -> 401; SafeToCall not asked", async () => {
  const { handler, stub } = setup({ "*": { answer: ANSWERS.noFlags } });
  const raw = payload(single(ADDR.target));
  assert.equal((await run(handler, raw, {} as never)).status, 401);
  assert.equal((await run(handler, raw, { ...sign(raw), "svix-signature": "v1,AAAA" })).status, 401);
  assert.equal((await run(handler, raw, sign(raw, SECRET, "m", NOW - 301))).status, 401);
  assert.equal((await run(handler, raw, sign(raw, SECRET, "m", NOW + 301))).status, 401);
  const other = `pim_whsec_${base57Encode(new Uint8Array(randomBytes(24)))}`;
  assert.equal((await run(handler, raw, sign(raw, other))).status, 401);
  assert.equal((await run(handler, raw.replace("8453", "1"), sign(raw))).status, 401);
  assert.equal(stub.seen.length, 0);
  // webhook-* header names are accepted too
  const h = sign(raw);
  assert.equal((await run(handler, raw, { "webhook-id": h["svix-id"], "webhook-timestamp": h["svix-timestamp"], "webhook-signature": h["svix-signature"] } as never)).status, 200);
});

test("requested + no_flags_found -> {sponsor: true}; the Pimlico apiKey is never sent or logged", async () => {
  const { handler, stub, lines } = setup({ [ADDR.target]: { answer: ANSWERS.noFlags } });
  const r = await run(handler, payload(single(ADDR.target)));
  assert.equal(r.status, 200);
  assert.deepEqual(r.json, { sponsor: true });
  assert.equal(stub.seen.length, 1);
  for (const s of stub.seen) assert.ok(!JSON.stringify(s).includes(PIMLICO_API_KEY), "apiKey sent to SafeToCall");
  for (const l of lines) assert.ok(!l.includes(PIMLICO_API_KEY), "apiKey in the log");
  assert.equal(stub.seen[0].headers["user-agent"], "safetocall-recipe-pimlico/0.1.0 (recipe safetocall)");
  assert.equal(JSON.parse(lines[0]).sponsorship_policy_id, "sp_placeholder");
});

test("stop -> false; caution -> false (default) / true (STC_ON_CAUTION=allow); no verdict -> false", async () => {
  const raw = payload(single(ADDR.target));
  assert.deepEqual((await run(setup({ [ADDR.target]: { answer: ANSWERS.stop } }).handler, raw)).json, { sponsor: false });
  assert.deepEqual((await run(setup({ [ADDR.target]: { answer: ANSWERS.caution } }).handler, raw)).json, { sponsor: false });
  assert.deepEqual((await run(setup({ [ADDR.target]: { answer: ANSWERS.caution } }, { STC_ON_CAUTION: "allow" }).handler, raw)).json, { sponsor: true });
  for (const spec of [{ hang: true }, { answer: ANSWERS.partial }, { status: 429 }, { status: 502 }, { network: true }] as Spec[]) {
    assert.deepEqual((await run(setup({ [ADDR.target]: spec }).handler, raw)).json, { sponsor: false }, JSON.stringify(spec));
  }
});

test("ERC-7579 batch (Kernel v3 / Nexus) with approve: the spender is checked too", async () => {
  // execute(bytes32 mode = 0x01..., bytes executionCalldata = abi.encode(Execution[]))
  const exec = call(SEL.execute7579, B32("0x01"), B(encode(ARR(TUP(A(ADDR.token), U(0), B(approve(ADDR.spender)))))));
  const { handler, stub } = setup({ [ADDR.token]: { answer: ANSWERS.noFlags }, [ADDR.spender]: { answer: ANSWERS.caution } });
  assert.deepEqual((await run(handler, payload(exec))).json, { sponsor: false });
  assert.deepEqual(stub.seen.map((s) => s.url.split("/").pop()).sort(), [ADDR.spender, ADDR.token].sort());
});

test("finalized -> 200 {} without a check; unknown type -> 400; GET -> 405; bad JSON -> 400", async () => {
  const { handler, stub } = setup({ "*": { answer: ANSWERS.stop } });
  const fin = payload(single(ADDR.target), FINALIZED);
  assert.deepEqual(await run(handler, fin), { status: 200, json: {} });
  const unk = payload(single(ADDR.target), "flash_fund.sponsorship.requested");
  assert.deepEqual(await run(handler, unk), { status: 400, json: { error: "Unknown webhook type" } });
  assert.equal(stub.seen.length, 0);
  assert.equal((await handler(new Request("https://h/", { method: "GET" }))).status, 405);
  assert.equal((await run(handler, "not json")).status, 400);
  assert.throws(() => handlerFromEnv({ SAFETOCALL_API_KEY: TEST_API_KEY }), /PIMLICO_WEBHOOK_SECRET/);
});

test("gate rules: a standing authority fact sponsors a oneshot call; an unlimited approve (exposure) does not; STC_STRICT=true denies both", async () => {
  const standing = { "*": { answer: ANSWERS.cautionStanding } };
  assert.deepEqual((await run(setup(standing).handler, payload(single(ADDR.target, transfer(ADDR.person, 5))))).json, { sponsor: true });
  assert.deepEqual((await run(setup(standing).handler, payload(single(ADDR.token, approve(ADDR.spender, (1n << 256n) - 1n))))).json, { sponsor: false });
  assert.deepEqual((await run(setup(standing, { STC_STRICT: "true" }).handler, payload(single(ADDR.target, transfer(ADDR.person, 5))))).json, { sponsor: false });
});
