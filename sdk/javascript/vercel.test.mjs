import assert from "node:assert/strict";
import test from "node:test";
import { generateText } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { z } from "zod";
import { bindTools, registerVercel } from "./vercel.mjs";

const definitions = execute => ({
  notes: { description: "read notes", inputSchema: z.object({ id: z.number() }), execute },
});
const model = () => new MockLanguageModelV3({ doGenerate: async () => ({
  content: [{ type: "tool-call", toolCallId: "example", toolName: "notes", input: '{"id":7}' }],
  finishReason: { unified: "tool-calls" },
  usage: { inputTokens: { total: 1 }, outputTokens: { total: 1 } },
  warnings: [],
}) });

test("native AI SDK runner checks input and output and suppresses denied results", async () => {
  for (const deny of ["before", "after", "none"]) {
    let calls = 0;
    const checks = [];
    const tools = bindTools(definitions(async args => {
      calls++;
      assert.equal(args.id, 7);
      return { result: "sample-output" };
    }), async check => {
      checks.push(check);
      if (check.op === deny) throw new Error("tool_denied");
    });
    const answer = await generateText({ tools, model: model(), prompt: "read", maxRetries: 0 });
    assert.equal(calls, deny === "before" ? 0 : 1);
    assert.equal(checks[0].name, "notes");
    if (calls) assert.equal(checks[0].callId, checks[1].callId);
    assert.equal(answer.toolResults.length, deny === "none" ? 1 : 0);
    assert.equal(JSON.stringify(answer.response.messages).includes("sample-output"), deny === "none");
  }
});

test("snapshots are stable during both checks and malformed values never execute", async () => {
  const input = { id: 7 };
  const output = { id: 8 };
  let calls = 0;
  const tools = bindTools(definitions(args => {
    calls++;
    assert.equal(args.id, 7);
    return output;
  }), async check => {
    if (check.op === "before") input.id++;
    else output.id++;
  });
  assert.equal((await tools.notes.execute(input)).id, 8);
  let touched = false;
  const accessor = { get id() { touched = true; return 7; } };
  for (const invalid of [accessor, NaN, 2 ** 53, Array(2), new Date(), undefined]) {
    await assert.rejects(tools.notes.execute(invalid), /unsupported_tool_value/);
  }
  assert.equal(calls, 1);
  assert.equal(touched, false);
  assert.throws(() => bindTools({ x: { ...definitions(() => {}).notes, toModelOutput() {} } }, async () => {}));
});

test("unreachable daemon fails registration", async () => {
  await assert.rejects(registerVercel({
    python: process.env.PYTHON, socketPath: "/nonexistent/tatarus.sock", daemonUid: 0, txn: "test",
  }), /engine_unavailable/);
});

test("snapshot enforces reserved key, V9 float band, key+value node budget, and depth 30 headroom", async () => {
  let calls = 0;
  const tools = bindTools(definitions(async () => {
    calls++;
    return { ok: true };
  }), async () => {});

  // Reserved serde_json key and V9 unsafe integer band must fail before execution.
  for (const bad of [
    { "$serde_json::private::Number": "1" },
    1e20,
    -1e20,
  ]) {
    await assert.rejects(tools.notes.execute(bad), /unsupported_tool_value/);
  }

  // Object with 10,000 entries = 1 + 10,000 keys + 10,000 values = 20,001 nodes > 20,000.
  const wide = Object.create(null);
  for (let i = 0; i < 10000; i++) wide[`k${i}`] = i;
  await assert.rejects(tools.notes.execute(wide), /unsupported_tool_value/);

  // Depth 31 fails snapshot headroom (max 30); depth 30 succeeds.
  let depth31 = 1;
  for (let i = 0; i < 31; i++) depth31 = [depth31];
  await assert.rejects(tools.notes.execute(depth31), /unsupported_tool_value/);
  assert.equal(calls, 0);

  let depth30 = 1;
  for (let i = 0; i < 30; i++) depth30 = [depth30];
  assert.equal((await tools.notes.execute(depth30)).ok, true);
  assert.equal(calls, 1);
});

test("registerVercel rejects negative or >uint32 daemonUid and snapshot counts UTF-8 bytes", async () => {
  for (const daemonUid of [-1, 0x100000000, 1.5, NaN]) {
    await assert.rejects(registerVercel({
      python: process.execPath, socketPath: "/nonexistent/tatarus.sock", daemonUid, txn: "test",
    }), /unsupported_tool_value/);
  }
  const tools = bindTools(definitions(async () => ({ ok: true })), async () => {});
  // 400_000 3-byte UTF-8 chars is 400k UTF-16 code units (<1 MiB) but 1.2 MB UTF-8 (>1 MiB).
  const multibyte = "\u4e2d".repeat(400_000);
  await assert.rejects(tools.notes.execute(multibyte), /unsupported_tool_value/);
});
