// Runs the signing page's script (`PAGE_SCRIPT`, written to the file named by
// argv[2] by `the_page_script_runs_against_stand_ins_under_node`) against
// stand-ins for the browser: a `document`, `navigator.credentials`, `fetch` and
// `PaymentRequest` that record what the script does and answer as each case
// says. It checks the script's control flow: which ceremony runs when, what is
// posted, when the payment dialog is told how it went, and what the approver
// is told. No real WebAuthn or Payment Request implementation is involved, so
// it says nothing about what a browser does with the arguments it is given.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const script = fs.readFileSync(process.argv[2], "utf8");
assert.ok(script.startsWith("(function () {"), "the script is the page's script");

const CHALLENGE = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"; // 32 bytes
const CREDENTIAL = "AQIDBA"; // 4 bytes
const base = {
  challenge: CHALLENGE,
  challengeId: "AAAAAAAAAAAAAAAAAAAAAA",
  rule: "finance::wire_hold",
  rpId: "approve.eval.example",
  timeout: "120000",
  credentials: CREDENTIAL,
};
const terms = {
  payee: "acct_991",
  currency: "USD",
  amount: "2500",
  instrumentName: "TatarusGate approval",
  instrumentIcon: "https://approve.eval.example/instrument.png",
};
const buffer = (...bytes) => new Uint8Array(bytes).buffer;
const assertion = () => ({
  rawId: buffer(1, 2, 3, 4),
  response: {
    authenticatorData: buffer(5, 6),
    clientDataJSON: buffer(7, 8),
    signature: buffer(9, 10),
  },
});

async function run(sc) {
  const events = [];
  const status = { textContent: "" };
  const handlers = {};
  const button = {
    disabled: false,
    addEventListener(type, fn) {
      handlers[type] = fn;
    },
  };
  const elements = {
    approval: { dataset: sc.dataset },
    status,
    approve: button,
    "entry-code": sc.entryCode === undefined ? null : { value: sc.entryCode },
  };
  const posted = [];
  const sandbox = {
    document: { getElementById: (id) => elements[id] ?? null },
    atob,
    btoa,
    location: { pathname: "/t/apr-00000000-0000-4000-8000-000000000001" },
    navigator: {
      credentials: {
        get(options) {
          events.push("credentials.get");
          sandbox.__options = options;
          return sc.standard ? sc.standard() : Promise.resolve(assertion());
        },
      },
    },
    fetch(url, init) {
      events.push("fetch");
      posted.push({ url, init });
      return sc.fetch ? sc.fetch() : Promise.resolve({ ok: true });
    },
  };
  if (sc.payment) {
    sandbox.PaymentRequest = function PaymentRequest(methods, details) {
      events.push("new PaymentRequest");
      if (sc.payment.constructorThrows) {
        throw new Error("unsupported");
      }
      sandbox.__payment = { methods, details };
      this.canMakePayment = () => {
        events.push("canMakePayment");
        return Promise.resolve(sc.payment.can !== false);
      };
      this.show = () => {
        events.push("show");
        return sc.payment.show
          ? sc.payment.show()
          : Promise.resolve({
              details: assertion(),
              complete: (result) => {
                events.push(`complete:${result}`);
                return sc.payment.completeRejects
                  ? Promise.reject(new Error("closed"))
                  : Promise.resolve();
              },
            });
      };
    };
  }
  vm.runInNewContext(script, sandbox);
  assert.equal(typeof handlers.click, "function", "the button has a click handler");
  handlers.click();
  assert.equal(button.disabled, true, "disabled at once");
  await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));
  return { events, status: status.textContent, enabled: !button.disabled, posted, sandbox };
}

let passed = 0;
async function check(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`ok   ${name}`);
  } catch (error) {
    console.log(`FAIL ${name}\n${error.stack}`);
    process.exitCode = 1;
  }
}

const NEEDS = "This approval needs a browser that can show the payment dialog. Nothing was approved.";
const NOT_COMPLETED = "Not completed. Nothing was approved.";
const RECORDED = "Recorded. You can close this page.";
const NOT_RECORDED = "Not recorded. Nothing was approved.";

await check("required, no PaymentRequest: stops, no fallback, button enabled", async () => {
  const r = await run({ dataset: { ...base, ...terms, requirePayment: "true" } });
  assert.deepEqual(r.events, []);
  assert.equal(r.status, NEEDS);
  assert.equal(r.enabled, true);
});

await check("required, dialog cannot be made: stops, no fallback", async () => {
  const r = await run({
    dataset: { ...base, ...terms, requirePayment: "true" },
    payment: { can: false },
  });
  assert.deepEqual(r.events, ["new PaymentRequest", "canMakePayment"]);
  assert.equal(r.status, NEEDS);
  assert.equal(r.enabled, true);
});

await check("required, PaymentRequest constructor throws: stops, no fallback", async () => {
  const r = await run({
    dataset: { ...base, ...terms, requirePayment: "true" },
    payment: { constructorThrows: true },
  });
  assert.deepEqual(r.events, ["new PaymentRequest"]);
  assert.equal(r.status, NEEDS);
  assert.equal(r.enabled, true);
});

await check("required, no credential list: stops (the dialog needs credential ids)", async () => {
  const r = await run({
    dataset: { ...base, ...terms, credentials: "", requirePayment: "true" },
    payment: {},
  });
  assert.deepEqual(r.events, []);
  assert.equal(r.status, NEEDS);
});

await check("required, no payee on the page: stops, the standard ceremony is not run", async () => {
  const r = await run({ dataset: { ...base, requirePayment: "true" }, payment: {} });
  assert.deepEqual(r.events, []);
  assert.equal(r.status, NEEDS);
});

await check("not required, no PaymentRequest: the standard ceremony runs (APR-077)", async () => {
  const r = await run({ dataset: { ...base, ...terms } });
  assert.deepEqual(r.events, ["credentials.get", "fetch"]);
  assert.equal(r.status, RECORDED);
  assert.equal(r.posted[0].url, "/t/apr-00000000-0000-4000-8000-000000000001/assertion");
  assert.equal(JSON.parse(r.posted[0].init.body).ceremony, "assertion");
});

await check("not required, dialog cannot be made: the standard ceremony runs", async () => {
  const r = await run({ dataset: { ...base, ...terms }, payment: { can: false } });
  assert.deepEqual(r.events, ["new PaymentRequest", "canMakePayment", "credentials.get", "fetch"]);
  assert.equal(r.status, RECORDED);
});

await check("not required, PaymentRequest constructor throws: the standard ceremony runs", async () => {
  const r = await run({
    dataset: { ...base, ...terms },
    payment: { constructorThrows: true },
  });
  assert.deepEqual(r.events, ["new PaymentRequest", "credentials.get", "fetch"]);
  assert.equal(r.status, RECORDED);
});

await check("no terms on the page: the standard ceremony, never the dialog", async () => {
  const r = await run({ dataset: { ...base }, payment: {} });
  assert.deepEqual(r.events, ["credentials.get", "fetch"]);
});

await check("payment: complete is called only after the server answered, with success", async () => {
  const r = await run({ dataset: { ...base, ...terms, requirePayment: "true" }, payment: {} });
  assert.deepEqual(r.events, ["new PaymentRequest", "canMakePayment", "show", "fetch", "complete:success"]);
  assert.equal(r.status, RECORDED);
  assert.equal(JSON.parse(r.posted[0].init.body).ceremony, "payment");
  const { methods, details } = r.sandbox.__payment;
  assert.equal(methods[0].supportedMethods, "secure-payment-confirmation");
  assert.equal(methods[0].data.payeeName, "acct_991");
  assert.equal(methods[0].data.rpId, "approve.eval.example");
  assert.equal(methods[0].data.instrument.displayName, "TatarusGate approval");
  assert.equal(methods[0].data.instrument.icon, "https://approve.eval.example/instrument.png");
  assert.equal(methods[0].data.credentialIds.length, 1);
  assert.equal(methods[0].data.challenge.length, 32);
  // (Objects made inside the script's own context have another prototype, so compare as JSON.)
  assert.equal(
    JSON.stringify(details.total),
    JSON.stringify({ label: "Total", amount: { currency: "USD", value: "2500" } }),
  );
});

await check("payment: a refusal from the server completes with fail and says nothing was approved", async () => {
  const r = await run({
    dataset: { ...base, ...terms },
    payment: {},
    fetch: () => Promise.resolve({ ok: false }),
  });
  assert.deepEqual(r.events, ["new PaymentRequest", "canMakePayment", "show", "fetch", "complete:fail"]);
  assert.equal(r.status, NOT_RECORDED);
});

await check("payment: a post that fails completes with fail, and the approver may try again", async () => {
  const r = await run({
    dataset: { ...base, ...terms },
    payment: {},
    fetch: () => Promise.reject(new Error("network")),
  });
  assert.deepEqual(r.events, ["new PaymentRequest", "canMakePayment", "show", "fetch", "complete:fail"]);
  assert.equal(r.status, NOT_COMPLETED);
  assert.equal(r.enabled, true);
});

await check("payment: a dialog that cannot be told how it went changes nothing", async () => {
  const r = await run({
    dataset: { ...base, ...terms },
    payment: { completeRejects: true },
  });
  assert.equal(r.status, RECORDED);
});

await check("payment: the approver closes the dialog: nothing is posted, button enabled", async () => {
  const r = await run({
    dataset: { ...base, ...terms, requirePayment: "true" },
    payment: { show: () => Promise.reject(new Error("NotAllowedError")) },
  });
  assert.deepEqual(r.events, ["new PaymentRequest", "canMakePayment", "show"]);
  assert.equal(r.status, NOT_COMPLETED);
  assert.equal(r.enabled, true);
});

await check("a synchronous throw while reading the credential list reaches the handler", async () => {
  const r = await run({ dataset: { ...base, ...terms, credentials: "!!!not base64!!!" } });
  assert.deepEqual(r.events, []);
  assert.equal(r.status, NOT_COMPLETED);
  assert.equal(r.enabled, true);
});

await check("standard ceremony: options and the body that is posted", async () => {
  const r = await run({ dataset: { ...base }, entryCode: "ABCD-EFGH" });
  const options = r.sandbox.__options.publicKey;
  assert.equal(options.rpId, "approve.eval.example");
  assert.equal(options.userVerification, "required");
  assert.equal(options.timeout, 120000);
  assert.equal(options.challenge.length, 32);
  assert.equal(options.allowCredentials.length, 1);
  assert.equal(options.allowCredentials[0].type, "public-key");
  const { init } = r.posted[0];
  assert.equal(init.method, "POST");
  assert.equal(init.credentials, "omit");
  assert.equal(init.redirect, "error");
  assert.equal(init.referrerPolicy, "no-referrer");
  assert.equal(init.headers["content-type"], "application/json");
  const body = JSON.parse(init.body);
  assert.deepEqual(Object.keys(body).sort(), [
    "authenticatorData", "ceremony", "challengeId", "clientDataJSON", "code",
    "credentialId", "rule", "signature",
  ]);
  assert.equal(body.code, "ABCD-EFGH");
  assert.equal(body.credentialId, "AQIDBA");
  assert.equal(body.challengeId, base.challengeId);
  assert.equal(body.rule, base.rule);
});

await check("no entry code box: no code member is posted", async () => {
  const r = await run({ dataset: { ...base } });
  assert.equal("code" in JSON.parse(r.posted[0].init.body), false);
});

await check("an empty credential list lets the authenticator offer any credential", async () => {
  const r = await run({ dataset: { ...base, credentials: "" } });
  assert.equal(JSON.stringify(r.sandbox.__options.publicKey.allowCredentials), "[]");
});

await check("the status is only ever set as text (no markup path)", async () => {
  assert.equal(/innerHTML|outerHTML|insertAdjacent|document\.write|eval\(|Function\(/.test(script), false);
});

console.log(`${passed} checks passed`);
