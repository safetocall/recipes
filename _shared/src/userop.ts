// SPDX-License-Identifier: MIT
/**
 * The calls inside a smart-account UserOperation, read from its `callData`.
 *
 * A sponsorship webhook receives the UserOperation as the account will run it. The contract the
 * user actually reaches is not `sender` (that is the account) but the target of the account's
 * execute / executeBatch call. This file reads those targets for the common account formats, with
 * no ABI library (fixed layouts, constant selectors, every offset bounds-checked):
 *
 *   0xb61d27f6 execute(address,uint256,bytes)                       SimpleAccount, LightAccount, Coinbase Smart
 *                                                                    Wallet, Alchemy Modular Account v1/v2, thirdweb
 *   0x0000189a execute_ncC(address,uint256,bytes)                   Biconomy v2
 *   0x9e5d4c49 executeCall(address,uint256,bytes)                   older accounts
 *   0x51945447 execute(address,uint256,bytes,uint8)                 Kernel v2 (uint8 = call / delegatecall)
 *   0x7bb37428 executeUserOp(address,uint256,bytes,uint8)           Safe 4337 module (+ MultiSend batches)
 *   0x541d63c8 executeUserOpWithErrorString(address,uint256,bytes,uint8)   Safe 4337 module
 *   0x18dfb3c7 executeBatch(address[],bytes[])                      SimpleAccount v0.6, LightAccount v1
 *   0x47e1da2a executeBatch(address[],uint256[],bytes[])            SimpleAccount v0.7, LightAccount v2, thirdweb
 *   0x00004680 executeBatch_y6U(address[],uint256[],bytes[])        Biconomy v2
 *   0x34fcd5be executeBatch((address,uint256,bytes)[])              Coinbase Smart Wallet, Modular Account, Kernel v2
 *   0xe9ae5c53 execute(bytes32,bytes)                               ERC-7579 (Kernel v3, Nexus, Safe7579, ...)
 *   0x8dd7712f executeUserOp(PackedUserOperation,bytes32)           EntryPoint v0.7 prefix (Modular Account v2)
 *
 * Anything else is a problem, not a guess: the gate treats a problem as "no verdict" (blocked by
 * default). A delegatecall is returned as a call (so a stop on its target still blocks) and as a
 * problem (its code runs inside the account; a contract check of the target does not cover that),
 * except a Safe batch through the canonical MultiSend contracts, whose inner calls are read.
 */

export interface AccountCall {
  /** Lower-case 0x address. */
  to: string;
  value: bigint;
  /** Lower-case 0x hex calldata ("0x" when empty). */
  data: string;
  /** Where the call was found, for the record: "execute", "executeBatch[2]", "execute(7579 batch)[0]", ... */
  via: string;
  kind: "call" | "delegatecall" | "staticcall";
}

export interface DecodedCalls {
  calls: AccountCall[];
  /** Parts that could not be read. Each one makes the gate's answer "no verdict". */
  problems: string[];
  /** Name of the outer execute format, or null. */
  format: string | null;
}

export class AbiError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AbiError";
  }
}

const MAX_ITEMS = 64;
const MAX_DEPTH = 3;

export const FORMATS: Readonly<Record<string, string>> = Object.freeze({
  b61d27f6: "execute(address,uint256,bytes)",
  "0000189a": "execute_ncC(address,uint256,bytes)",
  "9e5d4c49": "executeCall(address,uint256,bytes)",
  "51945447": "execute(address,uint256,bytes,uint8)",
  "7bb37428": "executeUserOp(address,uint256,bytes,uint8)",
  "541d63c8": "executeUserOpWithErrorString(address,uint256,bytes,uint8)",
  "18dfb3c7": "executeBatch(address[],bytes[])",
  "47e1da2a": "executeBatch(address[],uint256[],bytes[])",
  "00004680": "executeBatch_y6U(address[],uint256[],bytes[])",
  "34fcd5be": "executeBatch((address,uint256,bytes)[])",
  e9ae5c53: "execute(bytes32,bytes) (ERC-7579)",
  "8dd7712f": "executeUserOp(PackedUserOperation,bytes32)",
});

/** Safe MultiSend / MultiSendCallOnly v1.3.0 (canonical + eip155) and v1.4.1 (canonical), from safe-global/safe-deployments. */
export const SAFE_MULTISEND: ReadonlySet<string> = new Set([
  "0x40a2accbd92bca938b02010e17a5b8929b49130d",
  "0xa1dabef33b3b82c7814b6d82a79e50f4ac44102b",
  "0xa238cbeb142c10ef7ad8442c6d1f9e89e07e7761",
  "0x998739bfdaadde7c933b942a68053933098f9eda",
  "0x9641d764fc13c8b624c04430c7356c1c7c8102e2",
  "0x38869bf66a61cf6bdb996a6ae40d5853fd43b526",
]);
const MULTISEND_SELECTOR = "8d80ff0a"; // multiSend(bytes)

class Reader {
  readonly hex: string;
  readonly size: number;
  constructor(hex: string) {
    this.hex = hex;
    this.size = hex.length / 2;
  }
  word(off: number): string {
    if (!Number.isSafeInteger(off) || off < 0 || off + 32 > this.size) throw new AbiError(`read past the end (byte ${off} of ${this.size})`);
    return this.hex.slice(off * 2, off * 2 + 64);
  }
  uint(off: number): bigint {
    return BigInt(`0x${this.word(off)}`);
  }
  /** An offset or a length: must point inside the data. */
  num(off: number): number {
    const v = this.uint(off);
    if (v > BigInt(this.size)) throw new AbiError(`offset or length ${v} is outside the data`);
    return Number(v);
  }
  address(off: number): string {
    const w = this.word(off);
    if (!/^0{24}/.test(w)) throw new AbiError("malformed address word");
    return `0x${w.slice(24)}`;
  }
  /** Dynamic `bytes` whose head is at base + head (offset relative to base). */
  bytes(base: number, head: number): string {
    const start = base + this.num(base + head);
    const len = this.num(start);
    const from = start + 32;
    if (from + len > this.size) throw new AbiError(`bytes of length ${len} run past the end`);
    return `0x${this.hex.slice(from * 2, (from + len) * 2)}`;
  }
  /** Dynamic array whose head is at base + head: item count and where the items start. */
  array(base: number, head: number): { n: number; at: number } {
    const start = base + this.num(base + head);
    const n = this.num(start);
    if (n > MAX_ITEMS) throw new AbiError(`${n} items (at most ${MAX_ITEMS} are read)`);
    return { n, at: start + 32 };
  }
  /** `(address,uint256,bytes)[]` whose head is at base + head. */
  executions(base: number, head: number): Array<{ to: string; value: bigint; data: string }> {
    const { n, at } = this.array(base, head);
    const out: Array<{ to: string; value: bigint; data: string }> = [];
    for (let i = 0; i < n; i++) {
      const t = at + this.num(at + 32 * i);
      out.push({ to: this.address(t), value: this.uint(t + 32), data: this.bytes(t, 64) });
    }
    return out;
  }
}

const HEX_RE = /^0x(?:[0-9a-fA-F]{2})*$/;

/** Reads the calls a smart account will make from a UserOperation's callData. */
export function decodeAccountCallData(callData: unknown, sender: string | null | undefined): DecodedCalls {
  const out: DecodedCalls = { calls: [], problems: [], format: null };
  if (callData === undefined || callData === null || callData === "" || callData === "0x") return out;
  if (typeof callData !== "string" || !HEX_RE.test(callData)) {
    out.problems.push("callData is not a 0x hex string");
    return out;
  }
  walk(callData.toLowerCase(), "", 0, normalizeSender(sender), out);
  return out;
}

/**
 * For calls that come already split (thirdweb sends targets / callDatas / values): reads calls the
 * account makes to itself that are again an execute format; leaves every other call as it is.
 */
export function expandSelfCalls(calls: AccountCall[], sender: string | null | undefined): DecodedCalls {
  const out: DecodedCalls = { calls: [], problems: [], format: null };
  const s = normalizeSender(sender);
  for (const c of calls) emit({ ...c, to: c.to.toLowerCase(), data: c.data.toLowerCase() }, 0, s, out);
  return out;
}

function normalizeSender(sender: string | null | undefined): string | null {
  return typeof sender === "string" && /^0x[0-9a-fA-F]{40}$/.test(sender) ? sender.toLowerCase() : null;
}

function emit(call: AccountCall, depth: number, sender: string | null, out: DecodedCalls): void {
  // A call from the account to itself that is again an execute format: read the calls inside it.
  if (sender && call.to === sender && call.kind === "call" && call.data.length >= 10 && FORMATS[call.data.slice(2, 10)]) {
    walk(call.data, `${call.via} > self`, depth + 1, sender, out);
    return;
  }
  out.calls.push(call);
}

function delegatecall(to: string, data: string, via: string, depth: number, sender: string | null, out: DecodedCalls): void {
  if (SAFE_MULTISEND.has(to)) {
    if (data.slice(2, 10) !== MULTISEND_SELECTOR) {
      out.problems.push(`${via}: delegatecall to Safe MultiSend ${to} without a multiSend(bytes) call`);
      return;
    }
    multiSend(data, `${via} > multiSend`, depth, sender, out);
    return;
  }
  out.calls.push({ to, value: 0n, data, via, kind: "delegatecall" });
  out.problems.push(`${via}: delegatecall to ${to}: its code runs inside the account; a contract check does not cover that`);
}

function multiSend(data: string, via: string, depth: number, sender: string | null, out: DecodedCalls): void {
  const packed = new Reader(data.slice(10)).bytes(0, 0).slice(2);
  let p = 0;
  let i = 0;
  while (p < packed.length) {
    if (i >= MAX_ITEMS) throw new AbiError(`more than ${MAX_ITEMS} MultiSend transactions`);
    // operation (1 byte) | to (20) | value (32) | data length (32) | data
    if (p + (1 + 20 + 32 + 32) * 2 > packed.length) throw new AbiError("MultiSend transaction header runs past the end");
    const op = parseInt(packed.slice(p, p + 2), 16);
    const to = `0x${packed.slice(p + 2, p + 42)}`;
    const value = BigInt(`0x${packed.slice(p + 42, p + 106)}`);
    const len = BigInt(`0x${packed.slice(p + 106, p + 170)}`);
    const from = p + 170;
    if (BigInt(from) + len * 2n > BigInt(packed.length)) throw new AbiError("MultiSend transaction data runs past the end");
    const inner = `0x${packed.slice(from, from + Number(len) * 2)}`;
    const v = `${via}[${i}]`;
    if (op === 0) emit({ to, value, data: inner, via: v, kind: "call" }, depth, sender, out);
    else if (op === 1) delegatecall(to, inner, v, depth + 1, sender, out);
    else throw new AbiError(`MultiSend operation ${op} is unknown`);
    p = from + Number(len) * 2;
    i++;
  }
}

function walk(data: string, via: string, depth: number, sender: string | null, out: DecodedCalls): void {
  const where = via || "callData";
  if (depth > MAX_DEPTH) {
    out.problems.push(`${where}: nested more than ${MAX_DEPTH} levels`);
    return;
  }
  const hex = data.slice(2);
  if (hex.length < 8) {
    out.problems.push(`${where}: ${hex.length / 2} bytes, no function selector`);
    return;
  }
  const sel = hex.slice(0, 8);
  const name = FORMATS[sel];
  if (!name) {
    out.problems.push(`${where}: selector 0x${sel} is not a smart-account execute format this gate reads`);
    return;
  }
  if (depth === 0 && out.format === null) out.format = name;
  const r = new Reader(hex.slice(8));
  const label = (short: string) => (via ? `${via} > ${short}` : short);
  try {
    switch (sel) {
      case "b61d27f6":
      case "0000189a":
      case "9e5d4c49":
        emit({ to: r.address(0), value: r.uint(32), data: r.bytes(0, 64), via: label(name.split("(")[0]), kind: "call" }, depth, sender, out);
        return;
      case "51945447":
      case "7bb37428":
      case "541d63c8": {
        const to = r.address(0);
        const value = r.uint(32);
        const inner = r.bytes(0, 64);
        const op = r.uint(96);
        const v = label(name.split("(")[0]);
        if (op === 0n) emit({ to, value, data: inner, via: v, kind: "call" }, depth, sender, out);
        else if (op === 1n) delegatecall(to, inner, v, depth, sender, out);
        else throw new AbiError(`operation ${op} is unknown`);
        return;
      }
      case "18dfb3c7": {
        const dest = r.array(0, 0);
        const func = r.array(0, 32);
        if (func.n !== 0 && func.n !== dest.n) throw new AbiError(`${dest.n} targets but ${func.n} calldatas`);
        for (let i = 0; i < dest.n; i++) {
          const d = func.n === 0 ? "0x" : r.bytes(func.at, 32 * i);
          emit({ to: r.address(dest.at + 32 * i), value: 0n, data: d, via: label(`executeBatch[${i}]`), kind: "call" }, depth, sender, out);
        }
        return;
      }
      case "47e1da2a":
      case "00004680": {
        const dest = r.array(0, 0);
        const vals = r.array(0, 32);
        const func = r.array(0, 64);
        if ((vals.n !== 0 && vals.n !== dest.n) || (func.n !== 0 && func.n !== dest.n)) {
          throw new AbiError(`${dest.n} targets, ${vals.n} values, ${func.n} calldatas`);
        }
        for (let i = 0; i < dest.n; i++) {
          emit(
            {
              to: r.address(dest.at + 32 * i),
              value: vals.n === 0 ? 0n : r.uint(vals.at + 32 * i),
              data: func.n === 0 ? "0x" : r.bytes(func.at, 32 * i),
              via: label(`${name.split("(")[0]}[${i}]`),
              kind: "call",
            },
            depth,
            sender,
            out,
          );
        }
        return;
      }
      case "34fcd5be":
        r.executions(0, 0).forEach((e, i) => emit({ ...e, via: label(`executeBatch[${i}]`), kind: "call" }, depth, sender, out));
        return;
      case "e9ae5c53": {
        const mode = r.word(0);
        const callType = mode.slice(0, 2);
        const exec = r.bytes(0, 32).slice(2);
        if (callType === "01") {
          new Reader(exec).executions(0, 0).forEach((e, i) => emit({ ...e, via: label(`execute(7579 batch)[${i}]`), kind: "call" }, depth, sender, out));
          return;
        }
        if (callType === "00" || callType === "fe") {
          if (exec.length < (20 + 32) * 2) throw new AbiError("ERC-7579 single execution is shorter than 52 bytes");
          const call: AccountCall = {
            to: `0x${exec.slice(0, 40)}`,
            value: BigInt(`0x${exec.slice(40, 104)}`),
            data: `0x${exec.slice(104)}`,
            via: label(callType === "00" ? "execute(7579 single)" : "execute(7579 static)"),
            kind: callType === "00" ? "call" : "staticcall",
          };
          emit(call, depth, sender, out);
          return;
        }
        if (callType === "ff") {
          if (exec.length < 40) throw new AbiError("ERC-7579 delegatecall execution is shorter than 20 bytes");
          delegatecall(`0x${exec.slice(0, 40)}`, `0x${exec.slice(40)}`, label("execute(7579 delegatecall)"), depth, sender, out);
          return;
        }
        throw new AbiError(`ERC-7579 call type 0x${callType} is unknown`);
      }
      case "8dd7712f":
        // EntryPoint v0.7 IAccountExecute: the account runs callData[4:] (Modular Account v2 runs it as a call to itself).
        walk(`0x${hex.slice(8)}`, label("executeUserOp"), depth + 1, sender, out);
        return;
    }
  } catch (error) {
    if (!(error instanceof AbiError)) throw error;
    out.problems.push(`${where}: ${name} did not decode: ${error.message}`);
  }
}
