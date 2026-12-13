// SPDX-License-Identifier: MIT
/**
 * What the gate needs from a platform payload: chain, sender, calls, problems, EIP-7702 delegates, deployment.
 * viewFromUserOperation reads an ERC-4337 UserOperation in its JSON-RPC form (EntryPoint v0.6 `initCode`,
 * v0.7 / v0.8 `factory`, v0.8 `eip7702Auth`), as Alchemy Gas Manager and Pimlico send it.
 */
import { parseChainId } from "./env.ts";
import type { OpView } from "./gate.ts";
import { decodeAccountCallData, expandSelfCalls, type AccountCall } from "./userop.ts";

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
/** EntryPoint v0.8 marks an EIP-7702 account with this factory value. */
const EIP7702_FACTORY = /^0x7702(0{36})?$/i;

export function viewFromUserOperation(userOp: unknown, chainIdRaw: unknown): OpView {
  const [chainId, chainProblem] = parseChainId(chainIdRaw);
  const view: OpView = { chainId, ...(chainProblem ? { chainProblem } : {}), sender: null, calls: [], problems: [], delegates: [], accountSetup: false };
  if (!isObj(userOp)) {
    view.problems.push("userOperation is not an object");
    return view;
  }
  if (typeof userOp.sender === "string" && ADDRESS_RE.test(userOp.sender)) view.sender = userOp.sender.toLowerCase();
  else view.problems.push("userOperation.sender is not a 0x address");

  if (!("callData" in userOp)) view.problems.push("userOperation has no callData");
  const decoded = decodeAccountCallData(userOp.callData, view.sender);
  view.calls = decoded.calls;
  view.problems.push(...decoded.problems);

  // account deployment: v0.6 initCode, v0.7 / v0.8 factory (0x7702 = EIP-7702 marker, not a factory)
  const initCode = userOp.initCode;
  const factory = userOp.factory;
  if (typeof initCode === "string" && initCode !== "" && initCode !== "0x" && !EIP7702_FACTORY.test(initCode.slice(0, 42))) view.accountSetup = true;
  if (typeof factory === "string" && ADDRESS_RE.test(factory) && !EIP7702_FACTORY.test(factory) && !/^0x0{40}$/.test(factory)) view.accountSetup = true;

  // EIP-7702 authorization (RPC form `eip7702Auth`, viem form `authorization`)
  for (const key of ["eip7702Auth", "authorization"]) {
    const auth = userOp[key];
    if (auth === undefined || auth === null) continue;
    const addr = isObj(auth) ? (auth.address ?? auth.contractAddress) : undefined;
    if (typeof addr === "string" && ADDRESS_RE.test(addr)) {
      if (!view.delegates.includes(addr.toLowerCase())) view.delegates.push(addr.toLowerCase());
    } else view.problems.push(`userOperation.${key} has no delegate address`);
  }
  const f = typeof factory === "string" ? factory : typeof initCode === "string" ? initCode.slice(0, 42) : "";
  if (EIP7702_FACTORY.test(f) && !view.delegates.length) view.problems.push("EIP-7702 account marker without an authorization delegate");
  return view;
}

/** For platforms that send the calls already split (thirdweb): targets / callDatas / values. */
export function viewFromCalls(
  chainIdRaw: unknown,
  sender: unknown,
  calls: Array<{ to: unknown; value: unknown; data: unknown; via: string }>,
  problems: string[] = [],
): OpView {
  const [chainId, chainProblem] = parseChainId(chainIdRaw);
  const s = typeof sender === "string" && ADDRESS_RE.test(sender) ? sender.toLowerCase() : null;
  const view: OpView = { chainId, ...(chainProblem ? { chainProblem } : {}), sender: s, calls: [], problems: [...problems], delegates: [], accountSetup: false };
  if (!s) view.problems.push("sender is not a 0x address");
  const ok: AccountCall[] = [];
  for (const c of calls) {
    if (typeof c.to !== "string" || !ADDRESS_RE.test(c.to)) {
      view.problems.push(`${c.via}: target is not a 0x address`);
      continue;
    }
    if (typeof c.data !== "string" || !/^0x(?:[0-9a-fA-F]{2})*$/.test(c.data)) {
      view.problems.push(`${c.via}: calldata is not a 0x hex string`);
      continue;
    }
    let value: bigint;
    try {
      if (typeof c.value === "number" && Number.isSafeInteger(c.value) && c.value >= 0) value = BigInt(c.value);
      else if (typeof c.value === "string" && /^(0x[0-9a-fA-F]+|\d+)$/.test(c.value.trim())) value = BigInt(c.value.trim());
      else if (c.value === undefined || c.value === null || c.value === "") value = 0n;
      else throw new Error("bad value");
    } catch {
      view.problems.push(`${c.via}: value is not a non-negative integer`);
      continue;
    }
    ok.push({ to: c.to.toLowerCase(), value, data: c.data.toLowerCase(), via: c.via, kind: "call" });
  }
  const expanded = expandSelfCalls(ok, s);
  view.calls = expanded.calls;
  view.problems.push(...expanded.problems);
  return view;
}
