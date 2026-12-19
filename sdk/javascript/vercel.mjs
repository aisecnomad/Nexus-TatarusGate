/** Linux cooperative AI SDK tools with an authenticated Engine registration. */
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { isAbsolute } from "node:path";
import { fileURLToPath } from "node:url";
import { types } from "node:util";
import { tool } from "ai";

const bridge = fileURLToPath(new URL("./bridge.py", import.meta.url));
const limit = 1024 * 1024;
const unavailable = () => new Error("engine_unavailable");
const invalid = () => { throw new Error("unsupported_tool_value"); };

const RESERVED_KEY = "$serde_json::private::Number";
const MAX_SNAPSHOT_DEPTH = 30;

// Capture only ordinary JSON data. Getters, toJSON, asynchronous iterables,
// sparse arrays, reserved sentinel keys and numbers which would silently change
// on the wire (including -0 and the V9 unsafe integer band [2^53, 1e21)) fail.
function snapshot(value) {
  let budget = 20000;
  let size = 0;
  function copy(x, depth) {
    if (depth > MAX_SNAPSHOT_DEPTH || --budget < 0) invalid();
    if (x === null || typeof x === "boolean") return x;
    if (typeof x === "string") {
      size += Buffer.byteLength(x, "utf8");
      if (size > limit || !x.isWellFormed()) invalid();
      return x;
    }
    if (
      typeof x === "number" &&
      Number.isFinite(x) &&
      (!Number.isInteger(x) || Number.isSafeInteger(x)) &&
      !(Math.abs(x) >= 2 ** 53 && Math.abs(x) < 1e21) &&
      !Object.is(x, -0)
    ) return x;
    if (typeof x !== "object" || types.isProxy(x)) invalid();
    const array = Array.isArray(x);
    const proto = Object.getPrototypeOf(x);
    if (array ? proto !== Array.prototype : proto !== Object.prototype && proto !== null) invalid();
    const out = array ? [] : Object.create(null);
    const keys = Reflect.ownKeys(x);
    if (array) {
      if (keys.length !== x.length + 1 || x.length > budget) invalid();
    } else if (keys.length * 2 > budget) {
      invalid();
    }
    for (const key of keys) {
      if (array && key === "length") continue;
      if (typeof key !== "string" || !key.isWellFormed() || (array && key !== String(out.length))) invalid();
      if (!array) {
        if (key === RESERVED_KEY || --budget < 0) invalid();
      }
      size += Buffer.byteLength(key, "utf8");
      const desc = Object.getOwnPropertyDescriptor(x, key);
      if (size > limit || !desc.enumerable || !Object.hasOwn(desc, "value")) invalid();
      out[key] = copy(desc.value, depth + 1);
    }
    return out;
  }
  return copy(value, 0);
}

function exchange(python, request) {
  const input = JSON.stringify(request);
  if (Buffer.byteLength(input) > limit) invalid();
  return new Promise((resolve, reject) => {
    // No shell, inherited credentials, command-line data or unbounded output.
    const child = execFile(python, ["-I", "-S", "-B", bridge], {
      env: {}, timeout: 3000, killSignal: "SIGKILL", maxBuffer: 1024,
    }, (err, stdout) => {
      if (err) return reject(err.code === 2 ? new Error("tool_denied") : unavailable());
      try { resolve(JSON.parse(stdout)); } catch { reject(unavailable()); }
    });
    child.stdin.on("error", () => reject(unavailable()));
    child.stdin.end(input);
  });
}

/** Register once at startup. Bind tools by the actual map key used by the SDK. */
export async function registerVercel({ python, socketPath, daemonUid, txn }) {
  if (!isAbsolute(python) || !isAbsolute(socketPath) ||
      !Number.isSafeInteger(daemonUid) || daemonUid < 0 || daemonUid > 0xFFFFFFFF ||
      typeof txn !== "string" || txn.length === 0) invalid();
  const endpoint = { socketPath, daemonUid };
  const handle = await exchange(python, { ...endpoint, op: "register", txn });
  if (typeof handle?.session !== "string" || !Number.isFinite(handle.expires)) throw unavailable();
  return definitions => bindTools(definitions, async request => {
    const response = await exchange(python, {
      ...request, ...endpoint, session: handle.session, expires: handle.expires,
    });
    if (response?.allowed !== true) throw unavailable();
  });
}

// The host invokes registerVercel. This pure binding is also exercised with
// AI SDK's native generateText runner independently of the socket transport.
export function bindTools(definitions, check) {
  const tools = Object.create(null);
  for (const [name, definition] of Object.entries(definitions)) {
    const { description, inputSchema, execute } = definition;
    if (!name || typeof execute !== "function" || !inputSchema ||
        Object.keys(definition).some(k => !["description", "inputSchema", "execute"].includes(k))) invalid();
    tools[name] = tool({
      description, inputSchema,
      execute: async (args, options) => {
        const call = { name, callId: randomUUID().replaceAll("-", "") };
        const input = snapshot(args);
        options?.abortSignal?.throwIfAborted();
        await check({ ...call, op: "before", value: input });
        options?.abortSignal?.throwIfAborted();
        let result;
        try { result = await execute(input, { abortSignal: options?.abortSignal }); }
        catch { throw new Error("tool_failed"); }
        const output = snapshot(result);
        await check({ ...call, op: "after", value: output });
        options?.abortSignal?.throwIfAborted();
        return output;
      },
    });
    Object.freeze(tools[name]);
  }
  return Object.freeze(tools);
}
