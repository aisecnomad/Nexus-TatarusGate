// Differential test: RFC 8785 number serialisation in tatarus-canon versus
// the JavaScript engine running this script (ECMAScript is the reference).
//
//   cargo build --release -p tatarus-canon --example es_number_oracle
//   node tools/differential/es-numbers.mjs target/release/examples/es_number_oracle 1000000
//
// Exits non-zero on the first disagreement and prints the bit pattern.
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";

const [oracle, countArg] = process.argv.slice(2);
const count = Number(countArg ?? 200000);
const view = new DataView(new ArrayBuffer(8));
const lines = [];
const expected = new Map();

function add(hex) {
  view.setBigUint64(0, BigInt("0x" + hex));
  const v = view.getFloat64(0);
  expected.set(hex, Number.isFinite(v) ? String(v) : "nonfinite");
  lines.push(hex);
}

// Random bit patterns cover every exponent; random integers and decimals
// cover the ranges where ties between 17-digit candidates are common.
const buf = randomBytes(count * 8);
for (let i = 0; i < count; i++) add(buf.subarray(i * 8, i * 8 + 8).toString("hex"));
for (let i = 0; i < count / 4; i++) {
  view.setFloat64(0, Math.floor(Math.random() * 2 ** 53) / 2 ** Math.floor(Math.random() * 12));
  add(view.getBigUint64(0).toString(16).padStart(16, "0"));
}

const run = spawnSync(oracle, { input: lines.join("\n") + "\n", maxBuffer: 1 << 30 });
if (run.status !== 0) {
  console.error(run.stderr.toString());
  process.exit(2);
}
let checked = 0;
for (const row of run.stdout.toString().trim().split("\n")) {
  const [hex, got] = row.split(" ");
  if (expected.get(hex) !== got) {
    console.error(`MISMATCH bits=${hex} js=${expected.get(hex)} rust=${got}`);
    process.exit(1);
  }
  checked++;
}
console.log(`ok: ${checked} doubles agree with ${process.version}`);
