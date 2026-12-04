// Runs the self-test vectors stored in public/offline-model.json through src/offline.ts and compares with the Python scores.
// Needs Node 22.6 or later (it reads the TypeScript file directly): npm run test:offline
import { readFileSync } from "node:fs";
import { offlineScore } from "../src/offline.ts";

const model = JSON.parse(readFileSync(new URL("../public/offline-model.json", import.meta.url), "utf8"));
let bad = 0;
for (const v of model.selftest) {
  const got = offlineScore(model, v.text);
  const ok = Math.abs(got - v.p) <= 0.002;
  if (!ok) bad++;
  console.log(`${ok ? "ok  " : "FAIL"} python=${v.p} ts=${got.toFixed(4)}  ${v.text.slice(0, 60)}`);
}
if (!model.selftest.length) { console.log("FAIL no self-test vectors in the model file"); bad++; }
console.log(bad ? `${bad} vector(s) differ` : `${model.selftest.length} vectors match within 0.002`);
process.exit(bad ? 1 : 0);
