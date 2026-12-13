// SPDX-License-Identifier: MIT
// The vendored gate (src/safetocall/) must be byte-identical to recipes_1213/_shared/src, and its psch/ copy to
// integrations/pre-send-guard/ts/src. Skipped when this recipe folder is used on its own (copied elsewhere).
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const shared = join(here, "..", "..", "_shared", "src");
const vendored = join(here, "..", "src", "safetocall");
const psch = join(here, "..", "..", "..", "pre-send-guard", "ts", "src");
const files = (dir: string): string[] => readdirSync(dir).flatMap((n) => (statSync(join(dir, n)).isDirectory() ? files(join(dir, n)) : [join(dir, n)]));

test("vendored gate == _shared/src", { skip: !existsSync(shared) && "not inside recipes_1213" }, () => {
  const want = files(shared).map((f) => relative(shared, f)).sort();
  assert.deepEqual(files(vendored).map((f) => relative(vendored, f)).sort(), want);
  for (const rel of want) assert.ok(readFileSync(join(shared, rel)).equals(readFileSync(join(vendored, rel))), `${rel} drifted: run node ../_shared/sync.mjs`);
});

test("psch copy == pre-send-guard/ts/src", { skip: !existsSync(psch) && "pre-send-guard not next to recipes_1213" }, () => {
  for (const f of ["core.ts", "calldata.ts", "providers.ts"]) {
    assert.ok(readFileSync(join(psch, f)).equals(readFileSync(join(vendored, "psch", f))), `psch/${f} drifted`);
  }
});
