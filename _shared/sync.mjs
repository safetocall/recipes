// SPDX-License-Identifier: MIT
// Copies the shared gate into each TypeScript recipe (src/safetocall/), and the psch/0.1 core from
// integrations/pre-send-guard/ts/src into _shared/src/psch/. Byte for byte; each recipe's
// test/vendor-sync.test.ts fails when a copy drifts.
//   node _shared/sync.mjs           copy
//   node _shared/sync.mjs --check   report drift, exit 1 if any
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const shared = dirname(fileURLToPath(import.meta.url));
const root = dirname(shared);
const psch = join(root, "..", "pre-send-guard", "ts", "src");
const RECIPES = ["alchemy", "thirdweb", "pimlico"];
const check = process.argv.includes("--check");
let drift = 0;

function files(dir) {
  return readdirSync(dir).flatMap((n) => (statSync(join(dir, n)).isDirectory() ? files(join(dir, n)) : [join(dir, n)]));
}
function put(src, dst) {
  const same = existsSync(dst) && readFileSync(src).equals(readFileSync(dst));
  if (same) return;
  if (check) {
    drift++;
    console.log(`drift: ${relative(root, dst)}`);
    return;
  }
  mkdirSync(dirname(dst), { recursive: true });
  copyFileSync(src, dst);
  console.log(`copied ${relative(root, dst)}`);
}

if (existsSync(psch)) for (const f of ["core.ts", "calldata.ts", "providers.ts"]) put(join(psch, f), join(shared, "src", "psch", f));
for (const r of RECIPES) for (const f of files(join(shared, "src"))) put(f, join(root, r, "src", "safetocall", relative(join(shared, "src"), f)));
if (check) {
  console.log(drift ? `${drift} file(s) drifted` : "no drift");
  process.exit(drift ? 1 : 0);
}
