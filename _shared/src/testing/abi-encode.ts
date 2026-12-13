// SPDX-License-Identifier: MIT
/** Test helper: a minimal ABI encoder for building smart-account calldata in tests (not used at run time). */
export type V =
  | { t: "address"; v: string }
  | { t: "uint"; v: bigint | number }
  | { t: "bytes32"; v: string }
  | { t: "bytes"; v: string }
  | { t: "array"; items: V[] }
  | { t: "tuple"; items: V[] };

const pad = (hex: string) => hex.padStart(64, "0");
const strip = (hex: string) => hex.replace(/^0x/i, "").toLowerCase();

function dynamic(x: V): boolean {
  if (x.t === "bytes" || x.t === "array") return true;
  if (x.t === "tuple") return x.items.some(dynamic);
  return false;
}

function enc(x: V): string {
  switch (x.t) {
    case "address":
      return pad(strip(x.v));
    case "uint":
      return pad(BigInt(x.v).toString(16));
    case "bytes32":
      return strip(x.v).padEnd(64, "0");
    case "bytes": {
      const d = strip(x.v);
      const padded = d.padEnd(Math.ceil(d.length / 64) * 64, "0");
      return pad((d.length / 2).toString(16)) + padded;
    }
    case "array":
      return pad(x.items.length.toString(16)) + tuple(x.items);
    case "tuple":
      return tuple(x.items);
  }
}

export function tuple(items: V[]): string {
  let heads = "";
  let tails = "";
  const headSize = items.length * 32;
  for (const it of items) {
    if (dynamic(it)) {
      heads += pad((headSize + tails.length / 2).toString(16));
      tails += enc(it);
    } else heads += enc(it);
  }
  return heads + tails;
}

export const A = (v: string): V => ({ t: "address", v });
export const U = (v: bigint | number): V => ({ t: "uint", v });
export const B = (v: string): V => ({ t: "bytes", v });
export const B32 = (v: string): V => ({ t: "bytes32", v });
export const ARR = (...items: V[]): V => ({ t: "array", items });
export const TUP = (...items: V[]): V => ({ t: "tuple", items });

/** "0x" + selector + ABI-encoded params. */
export function call(selector: string, ...params: V[]): string {
  return `0x${strip(selector)}${tuple(params)}`;
}

/** abi.encode(params) without a selector. */
export function encode(...params: V[]): string {
  return `0x${tuple(params)}`;
}

export const SEL = {
  execute: "b61d27f6",
  executeKernelV2: "51945447",
  safeExecuteUserOp: "7bb37428",
  executeBatchNoValue: "18dfb3c7",
  executeBatchArrays: "47e1da2a",
  executeBatchTuples: "34fcd5be",
  execute7579: "e9ae5c53",
  executeUserOpPrefix: "8dd7712f",
  multiSend: "8d80ff0a",
  approve: "095ea7b3",
  transfer: "a9059cbb",
} as const;

/** ERC-20 approve(spender, amount). */
export const approve = (spender: string, amount: bigint | number = 1) => call(SEL.approve, A(spender), U(amount));
/** ERC-20 transfer(to, amount): not an approval, only `to` (the token) is checked. */
export const transfer = (to: string, amount: bigint | number = 1) => call(SEL.transfer, A(to), U(amount));
