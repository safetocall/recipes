// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { test } from "node:test";
import { decodeAccountCallData, SAFE_MULTISEND } from "../src/userop.ts";
import { viewFromCalls, viewFromUserOperation } from "../src/view.ts";
import { A, ARR, approve, B, B32, call, encode, SEL, transfer, TUP, U } from "../src/testing/abi-encode.ts";
import { ADDR } from "../src/testing/stub-safetocall.ts";

const T = ADDR.target;
const S = ADDR.spender;
const TOK = ADDR.token;
const short = (calls: Array<{ to: string; value: bigint; data: string; kind: string }>) => calls.map((c) => [c.to, c.value, c.data, c.kind]);

test("execute(address,uint256,bytes): one call", () => {
  const d = decodeAccountCallData(call(SEL.execute, A(T), U(5), B("0xd0e30db0")), ADDR.account);
  assert.deepEqual(d.problems, []);
  assert.equal(d.format, "execute(address,uint256,bytes)");
  assert.deepEqual(short(d.calls), [[T, 5n, "0xd0e30db0", "call"]]);
});

test("empty callData: no calls, no problems", () => {
  for (const cd of ["0x", "", undefined, null]) assert.deepEqual(decodeAccountCallData(cd, ADDR.account), { calls: [], problems: [], format: null });
});

test("executeBatch(address[],bytes[]) and the empty func form", () => {
  const d = decodeAccountCallData(call(SEL.executeBatchNoValue, ARR(A(TOK), A(T)), ARR(B(approve(S)), B("0x"))), null);
  assert.deepEqual(d.problems, []);
  assert.deepEqual(short(d.calls), [
    [TOK, 0n, approve(S), "call"],
    [T, 0n, "0x", "call"],
  ]);
  const e = decodeAccountCallData(call(SEL.executeBatchNoValue, ARR(A(TOK), A(T)), ARR()), null);
  assert.deepEqual(short(e.calls).map((c) => c[2]), ["0x", "0x"]);
});

test("executeBatch(address[],uint256[],bytes[]) incl. empty values; length mismatch is a problem", () => {
  const d = decodeAccountCallData(call(SEL.executeBatchArrays, ARR(A(TOK), A(T)), ARR(U(0), U(7)), ARR(B(transfer(S)), B("0x"))), null);
  assert.deepEqual(short(d.calls), [
    [TOK, 0n, transfer(S), "call"],
    [T, 7n, "0x", "call"],
  ]);
  const e = decodeAccountCallData(call(SEL.executeBatchArrays, ARR(A(TOK)), ARR(), ARR(B("0x1234"))), null);
  assert.deepEqual(short(e.calls), [[TOK, 0n, "0x1234", "call"]]);
  const bad = decodeAccountCallData(call(SEL.executeBatchArrays, ARR(A(TOK), A(T)), ARR(U(1)), ARR()), null);
  assert.equal(bad.calls.length, 0);
  assert.match(bad.problems[0], /2 targets, 1 values/);
});

test("executeBatch((address,uint256,bytes)[]) (Coinbase Smart Wallet, Modular Account)", () => {
  const d = decodeAccountCallData(call(SEL.executeBatchTuples, ARR(TUP(A(TOK), U(0), B(approve(S))), TUP(A(T), U(3), B("0xabcdef01")))), null);
  assert.deepEqual(d.problems, []);
  assert.deepEqual(short(d.calls), [
    [TOK, 0n, approve(S), "call"],
    [T, 3n, "0xabcdef01", "call"],
  ]);
  assert.deepEqual(d.calls.map((c) => c.via), ["executeBatch[0]", "executeBatch[1]"]);
});

test("ERC-7579 execute(bytes32,bytes): single, batch, static, delegatecall, unknown call type", () => {
  const single = `0x${T.slice(2)}${(9n).toString(16).padStart(64, "0")}d0e30db0`;
  let d = decodeAccountCallData(call(SEL.execute7579, B32("0x00"), B(single)), null);
  assert.deepEqual(short(d.calls), [[T, 9n, "0xd0e30db0", "call"]]);
  const batch = encode(ARR(TUP(A(TOK), U(0), B(approve(S))), TUP(A(T), U(1), B("0x"))));
  d = decodeAccountCallData(call(SEL.execute7579, B32("0x01"), B(batch)), null);
  assert.deepEqual(d.problems, []);
  assert.deepEqual(short(d.calls), [
    [TOK, 0n, approve(S), "call"],
    [T, 1n, "0x", "call"],
  ]);
  d = decodeAccountCallData(call(SEL.execute7579, B32("0xfe"), B(single)), null);
  assert.equal(d.calls[0].kind, "staticcall");
  d = decodeAccountCallData(call(SEL.execute7579, B32("0xff"), B(`0x${T.slice(2)}abcd`)), null);
  assert.deepEqual(short(d.calls), [[T, 0n, "0xabcd", "delegatecall"]]);
  assert.match(d.problems[0], /delegatecall/);
  d = decodeAccountCallData(call(SEL.execute7579, B32("0x02"), B(single)), null);
  assert.equal(d.calls.length, 0);
  assert.match(d.problems[0], /call type 0x02/);
});

test("Kernel v2 / Safe 4337 module: operation 0 = call, 1 = delegatecall (problem), Safe MultiSend batch is read", () => {
  let d = decodeAccountCallData(call(SEL.executeKernelV2, A(T), U(0), B("0x12345678"), U(0)), null);
  assert.deepEqual(short(d.calls), [[T, 0n, "0x12345678", "call"]]);
  d = decodeAccountCallData(call(SEL.executeKernelV2, A(T), U(0), B("0x12345678"), U(1)), null);
  assert.equal(d.calls[0].kind, "delegatecall");
  assert.match(d.problems[0], /delegatecall to 0x2222/);

  const ms = [...SAFE_MULTISEND][4];
  const tx = (op: number, to: string, value: bigint, data: string) =>
    op.toString(16).padStart(2, "0") + to.slice(2) + value.toString(16).padStart(64, "0") + ((data.length - 2) / 2).toString(16).padStart(64, "0") + data.slice(2);
  const packed = `0x${tx(0, TOK, 0n, approve(S))}${tx(0, T, 2n, "0x")}`;
  const msData = call(SEL.multiSend, B(packed));
  d = decodeAccountCallData(call(SEL.safeExecuteUserOp, A(ms), U(0), B(msData), U(1)), null);
  assert.deepEqual(d.problems, []);
  assert.deepEqual(short(d.calls), [
    [TOK, 0n, approve(S), "call"],
    [T, 2n, "0x", "call"],
  ]);
  // a delegatecall inside the batch is a problem
  const packed2 = `0x${tx(1, T, 0n, "0xaabbccdd")}`;
  d = decodeAccountCallData(call(SEL.safeExecuteUserOp, A(ms), U(0), B(call(SEL.multiSend, B(packed2))), U(1)), null);
  assert.match(d.problems.join(" "), /delegatecall to 0x2222/);
  // multiSend shape to an address that is not a Safe MultiSend: not read as a batch
  d = decodeAccountCallData(call(SEL.safeExecuteUserOp, A(ADDR.other), U(0), B(msData), U(1)), null);
  assert.equal(d.calls[0].to, ADDR.other);
  assert.match(d.problems[0], /delegatecall/);
});

test("executeUserOp prefix (EntryPoint v0.7) and self-calls are read through", () => {
  const inner = call(SEL.execute, A(T), U(0), B("0x01020304"));
  let d = decodeAccountCallData(`0x${SEL.executeUserOpPrefix}${inner.slice(2)}`, ADDR.account);
  assert.deepEqual(short(d.calls), [[T, 0n, "0x01020304", "call"]]);
  assert.equal(d.calls[0].via, "executeUserOp > execute");
  // execute(self, 0, executeBatch(...)) -> the inner batch
  const batch = call(SEL.executeBatchTuples, ARR(TUP(A(TOK), U(0), B(approve(S)))));
  d = decodeAccountCallData(call(SEL.execute, A(ADDR.account), U(0), B(batch)), ADDR.account);
  assert.deepEqual(short(d.calls), [[TOK, 0n, approve(S), "call"]]);
  // a self-call that is not an execute format stays a call to the account (the gate decides)
  d = decodeAccountCallData(call(SEL.execute, A(ADDR.account), U(0), B("0x9517e29f")), ADDR.account);
  assert.deepEqual(short(d.calls), [[ADDR.account, 0n, "0x9517e29f", "call"]]);
});

test("unknown selector, short data, bad offsets, odd hex, too deep, too many items are problems", () => {
  assert.match(decodeAccountCallData("0xdeadbeef", null).problems[0], /selector 0xdeadbeef/);
  assert.match(decodeAccountCallData("0x1234", null).problems[0], /no function selector/);
  assert.match(decodeAccountCallData("0x123", null).problems[0], /not a 0x hex string/);
  const good = call(SEL.execute, A(T), U(0), B("0x01"));
  assert.match(decodeAccountCallData(good.slice(0, 2 + 8 + 64 * 2), null).problems[0], /did not decode/);
  const badOffset = `0x${SEL.execute}${"0".repeat(24)}${T.slice(2)}${"0".repeat(64)}${"f".repeat(64)}`;
  assert.match(decodeAccountCallData(badOffset, null).problems[0], /outside the data|did not decode/);
  const dirtyAddress = `0x${SEL.execute}${"1".repeat(24)}${T.slice(2)}${"0".repeat(64)}${(96).toString(16).padStart(64, "0")}${"0".repeat(64)}`;
  assert.match(decodeAccountCallData(dirtyAddress, null).problems[0], /malformed address/);
  let nested = call(SEL.execute, A(T), U(0), B("0x01"));
  for (let i = 0; i < 5; i++) nested = call(SEL.execute, A(ADDR.account), U(0), B(nested));
  assert.match(decodeAccountCallData(nested, ADDR.account).problems.join(" "), /nested more than 3/);
  const many = call(SEL.executeBatchTuples, ARR(...Array.from({ length: 65 }, () => TUP(A(T), U(0), B("0x")))));
  assert.match(decodeAccountCallData(many, null).problems[0], /65 items/);
});

test("viewFromUserOperation: v0.6 initCode, v0.7 factory, v0.8 eip7702Auth, chain id forms", () => {
  const callData = call(SEL.execute, A(T), U(0), B("0x"));
  let v = viewFromUserOperation({ sender: ADDR.account, callData, initCode: `${ADDR.factory}abcd` }, "0x2105");
  assert.equal(v.chainId, 8453);
  assert.equal(v.accountSetup, true);
  v = viewFromUserOperation({ sender: ADDR.account, callData, factory: ADDR.factory, factoryData: "0x" }, 8453);
  assert.equal(v.accountSetup, true);
  v = viewFromUserOperation({ sender: ADDR.account, callData, factory: null }, "8453");
  assert.equal(v.accountSetup, false);
  v = viewFromUserOperation(
    { sender: ADDR.account, callData, factory: "0x7702000000000000000000000000000000000000", eip7702Auth: { address: ADDR.delegate, chainId: "0x2105", nonce: "0x0", r: "0x1", s: "0x2", yParity: "0x0" } },
    "base-mainnet",
  );
  assert.equal(v.chainId, 8453);
  assert.equal(v.accountSetup, false);
  assert.deepEqual(v.delegates, [ADDR.delegate]);
  v = viewFromUserOperation({ sender: ADDR.account, callData }, "base");
  assert.equal(v.chainId, null);
  assert.match(v.chainProblem ?? "", /not a number/);
  v = viewFromUserOperation("nope", 1);
  assert.deepEqual(v.problems, ["userOperation is not an object"]);
});

test("viewFromCalls (thirdweb form): checks types; reads self-call batches", () => {
  const v = viewFromCalls(8453, ADDR.account, [
    { to: TOK, value: "0", data: approve(S), via: "data[0]" },
    { to: T, value: "0x10", data: "0x", via: "data[1]" },
    { to: "nope", value: "0", data: "0x", via: "data[2]" },
    { to: T, value: "-1", data: "0x", via: "data[3]" },
    { to: T, value: "0", data: "zz", via: "data[4]" },
  ]);
  assert.deepEqual(short(v.calls), [
    [TOK, 0n, approve(S), "call"],
    [T, 16n, "0x", "call"],
  ]);
  assert.equal(v.problems.length, 3);
});
