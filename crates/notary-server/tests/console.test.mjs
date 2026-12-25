// The console in a real browser, against a running server:
//
//     NOTARY_TEST_SERVER_URL=http://127.0.0.1:8080 node --test crates/notary-server/tests/console.test.mjs
//
// Needs Node 22 and Chrome or Chromium (CHROME_PATH, if it is at an unusual place); nothing to install.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { after, before } from "node:test";

import { escrowEvidence, buildEvidenceRoot, decryptSecret } from "../../../mcp/notary-mcp/src/crypto.mjs";

const server = process.env.NOTARY_TEST_SERVER_URL;
const chromePath = [
  process.env.CHROME_PATH,
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
].find((file) => file && existsSync(file));
// In CI a missing browser is a failure, not a reason to test nothing.
const skip = !server ? "NOTARY_TEST_SERVER_URL not set" : !chromePath && !process.env.CI ? "no Chrome found" : false;

/** The little of the DevTools protocol that these tests need. */
class Browser {
  #next = 1;
  #waiting = new Map();
  #listeners = new Set();

  static async start() {
    const browser = new Browser();
    browser.profile = mkdtempSync(path.join(tmpdir(), "notary-console-"));
    browser.process = spawn(chromePath, [
      "--headless=new", "--remote-debugging-port=0", `--user-data-dir=${browser.profile}`,
      "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
      // A CI container has no namespaces for the sandbox; the only page opened is our own.
      ...(process.env.CI ? ["--no-sandbox"] : []),
    ]);
    const address = await new Promise((resolve, reject) => {
      let text = "";
      browser.process.stderr.on("data", (chunk) => {
        text += chunk;
        const [, url] = text.match(/DevTools listening on (ws:\S+)/) ?? [];
        if (url) resolve(url);
      });
      browser.process.on("error", reject);
      browser.process.on("exit", () => reject(new Error(`Chrome did not start: ${text}`)));
    });
    browser.socket = new WebSocket(address);
    await new Promise((resolve, reject) => Object.assign(browser.socket, { onopen: resolve, onerror: reject }));
    browser.socket.onmessage = ({ data }) => browser.#receive(JSON.parse(data));
    return browser;
  }

  #receive(message) {
    if (!message.id) return this.#listeners.forEach((listener) => listener(message));
    const { resolve, reject } = this.#waiting.get(message.id);
    this.#waiting.delete(message.id);
    if (message.error) reject(new Error(message.error.message));
    else resolve(message.result);
  }

  send(method, params = {}, sessionId) {
    const id = this.#next++;
    this.socket.send(JSON.stringify({ id, method, params, sessionId }));
    return new Promise((resolve, reject) => this.#waiting.set(id, { resolve, reject }));
  }

  /** A page with storage of its own: another person at another computer. */
  async person() {
    const { browserContextId } = await this.send("Target.createBrowserContext");
    const { targetId } = await this.send("Target.createTarget", { url: "about:blank", browserContextId });
    const { sessionId } = await this.send("Target.attachToTarget", { targetId, flatten: true });
    const page = new Page((method, params) => this.send(method, params, sessionId));
    this.#listeners.add((message) => message.sessionId === sessionId && page.event(message));
    for (const domain of ["Page", "Runtime", "Log"]) await page.send(`${domain}.enable`);
    await page.send("Page.addScriptToEvaluateOnNewDocument", {
      source: `window.saved = []; const create = URL.createObjectURL;
        URL.createObjectURL = (blob) => { blob.text().then((t) => saved.push(JSON.parse(t))); return create(blob); };`,
    });
    await page.open("/app");
    return page;
  }

  async stop() {
    const gone = new Promise((resolve) => this.process.on("exit", resolve));
    await this.send("Browser.close").catch(() => this.process.kill());
    await gone;
    rmSync(this.profile, { recursive: true, force: true, maxRetries: 5 });
  }
}

async function eventually(isTrue) {
  const until = Date.now() + 10_000;
  while (Date.now() < until) {
    if (await isTrue()) return true;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return false;
}

class Page {
  problems = [];
  questions = [];

  constructor(send) {
    this.send = send;
  }

  event({ method, params }) {
    if (method === "Page.javascriptDialogOpening") {
      this.questions.push(params.message);
      this.send("Page.handleJavaScriptDialog", { accept: true });
    }
    if (method === "Page.loadEventFired") this.loaded?.();
    if (method === "Runtime.exceptionThrown") this.problems.push(params.exceptionDetails.exception?.description);
    // Also what the content security policy blocked.
    if (method === "Log.entryAdded" && params.entry.level === "error") this.problems.push(params.entry.text);
  }

  async open(where) {
    await this.#load("Page.navigate", { url: server + where });
  }

  async reload() {
    await this.#load("Page.reload");
  }

  async #load(method, params) {
    const loaded = new Promise((resolve) => (this.loaded = resolve));
    await this.send(method, params);
    await loaded;
  }

  /** Runs `code` in the page and returns its value. */
  async run(code) {
    const { result, exceptionDetails } = await this.send("Runtime.evaluate", {
      expression: code, awaitPromise: true, returnByValue: true, userGesture: true,
    });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  }

  value = (id) => this.run(`document.getElementById("${id}").value`);
  text = (id) => this.run(`document.getElementById("${id}").innerText`);
  fill = (id, value) =>
    this.run(`document.getElementById("${id}").value = ${JSON.stringify(typeof value === "string" ? value : JSON.stringify(value))}`);

  /** Chooses files, given as { name: content }, in a file field. */
  choose = (id, files) =>
    this.run(`(() => {
      const chosen = new DataTransfer(), field = document.getElementById("${id}");
      for (const [name, content] of Object.entries(${JSON.stringify(files)})) chosen.items.add(new File([JSON.stringify(content)], name));
      field.files = chosen.files;
      field.dispatchEvent(new Event("change"));
    })()`);
  /** The last file the page downloaded for which `isIt` holds. */
  downloaded = async (isIt) => (await this.run("saved")).findLast(isIt);

  /**
   * Presses a visible button with that text, waits until `id` shows something that matches and
   * returns it. A button is disabled while its action runs.
   */
  async press(label, id, expected) {
    const press = `(() => {
      const button = [...document.querySelectorAll("button")]
        .find((b) => b.textContent.trim() === ${JSON.stringify(label)} && b.offsetParent && !b.disabled);
      button?.click();
      return Boolean(button);
    })()`;
    if (!(await eventually(() => this.run(press)))) assert.fail(`there is no button "${label}"`);
    return id && this.shows(id, expected);
  }

  async shows(id, expected) {
    let text;
    const found = await eventually(async () => expected.test((text = await this.text(id))));
    return found ? text : assert.fail(`#${id} shows "${text}" instead of ${expected}`);
  }
}

let browser;
before(async () => {
  if (!skip) browser = await Browser.start();
});
after(() => browser?.stop());

async function newPerson(passphrase = "") {
  const page = await browser.person();
  await page.fill("keyPass", passphrase);
  await page.press("Generate new key pair", "keysStatus", /New key pair generated/);
  await page.press("Register on this notary", "keysStatus", /is registered/);
  page.key = await page.value("keyIdOut");
  assert.match(page.key, /^ed25519:/);
  return page;
}
const isFine = (...pages) => pages.forEach((page) => assert.deepEqual(page.problems, []));
const secretInTheOpen = (page) => page.run('JSON.stringify(localStorage).includes("signing_secret_hex")');

/** Fills in the form and notarizes. Returns the ID and the terms proof. */
async function notarize(page, { terms, parties, label = "", amount = "" }) {
  await page.press("Commitments");
  await page.run(`(() => {
    const set = (field, value) => { field.value = value; field.dispatchEvent(new Event("change")); };
    set(document.getElementById("nTermsMode"), "fields");
    const terms = ${JSON.stringify(Object.entries(terms))}, parties = ${JSON.stringify(parties)};
    for (const [box, add, rows] of [["nFields", "btnAddTerm", terms], ["nParties", "btnAddParty", parties]]) {
      document.getElementById(box).replaceChildren();
      rows.forEach((values, i) => {
        document.getElementById(add).click();
        const fields = document.getElementById(box).children[i].querySelectorAll("input:not([type=checkbox])");
        values.forEach((value, k) => { fields[k].value = value; });
      });
    }
  })()`);
  await page.fill("nLabel", label);
  await page.fill("nAmount", amount);
  const created = await page.press("Sign and notarize", "nOut", /Notarized: sha256:/);
  const [cid] = created.match(/sha256:[0-9a-f]{64}/);
  const proof = await page.downloaded((file) => file.terms && file.commitment_id === cid);
  assert.deepEqual(proof.terms, terms);
  return { cid, proof };
}

test("a key with a passphrase opens again only with it", { skip, timeout: 60_000 }, async () => {
  const alice = await newPerson("a long passphrase");
  await alice.reload();
  await alice.shows("activeKeyBadge", /locked/);
  assert.ok(!(await secretInTheOpen(alice)));
  await alice.fill("unlockPass", "a wrong one");
  await alice.press("Unlock key", "keysStatus", /wrong passphrase/);
  await alice.fill("unlockPass", "a long passphrase");
  await alice.press("Unlock key", "keysStatus", /unlocked/);
  assert.equal(await alice.value("keyIdOut"), alice.key);
  isFine(alice);
});

test("a rotated key stays under the passphrase, and so does its backup", { skip, timeout: 60_000 }, async () => {
  const alice = await newPerson("a long passphrase");
  await alice.reload();
  await alice.fill("unlockPass", "a long passphrase");
  await alice.press("Unlock key", "keysStatus", /unlocked/);
  // The field for a new passphrase is empty.
  await alice.press("Rotate key", "keysStatus", /was rotated[\s\S]*encrypted with your passphrase/);
  assert.ok(!(await secretInTheOpen(alice)));
  const key = await alice.value("keyIdOut");
  assert.notEqual(key, alice.key);
  const backup = await alice.downloaded((file) => file.key_id === key);
  assert.ok(!backup.signing_secret_hex);
  // The format of the CLI and notary-mcp.
  assert.equal(decryptSecret("a long passphrase", backup.encrypted).length, 64);

  const other = await browser.person();
  await other.choose("importKeyFile", { "key.json": backup });
  await other.shows("keysStatus", /enter its passphrase/);
  await other.fill("importPass", "a wrong one");
  await other.press("Import", "keysStatus", /wrong passphrase/);
  await other.fill("importPass", "a long passphrase");
  await other.press("Import", "keysStatus", /Imported key[\s\S]*encrypted with your passphrase/);
  assert.equal(await other.value("keyIdOut"), key);
  assert.ok(!(await secretInTheOpen(other)));
  isFine(alice, other);
});

test("two people sign, and the receipt is verified in the browser", { skip, timeout: 90_000 }, async () => {
  const [alice, bob] = [await newPerson(), await newPerson()];
  const terms = { service: "Сайт", price: "1200 EUR" };
  const { cid, proof } = await notarize(alice, {
    terms, parties: [[alice.key, "client"], [bob.key, "studio"]], label: "Website", amount: "1200",
  });

  // Bob finds it among his approvals, and reads the terms before he signs.
  await bob.press("Approvals");
  await bob.shows("approvalsCount", /^1$/);
  assert.match(await bob.shows("approvalsList", new RegExp(cid)), /Amount: 1200 EUR/);
  await bob.press("Review and sign", "cView", /Before you sign, load the terms proof/);
  await bob.choose("cTerms", { "wrong.json": { ...proof, terms: { ...terms, price: "1300 EUR" } } });
  await bob.shows("cView", /do NOT match terms_hash/);
  await bob.choose("cTerms", { "terms.json": proof });
  await bob.shows("cView", /These terms match terms_hash[\s\S]*1200 EUR/);
  await bob.press("Sign as party", "cView", /active/);
  assert.match(bob.questions.join(), /You have compared its terms/);
  assert.equal(await bob.run('document.getElementById("approvalsCount").hidden'), true);
  await bob.shows("cList", /Website\s+bilateral\s+1200 EUR\s+/);

  const report = await bob.press("Verify this receipt", "verifyOut", /^VALID/);
  assert.match(report, /is about this commitment: activated/);
  assert.equal(report.match(/signature of ed25519/g).length, 2);
  await bob.choose("vFiles", { "terms.json": proof, "photo.json": { a: 1 } });
  await bob.shows("verifyOut", /✓ terms.json: Terms proof[\s\S]*✗ photo.json/);
  await bob.press("Verify", "verifyOut", /^VALID[\s\S]*the terms match terms_hash/);
  await bob.fill("vTerms", { ...proof, terms: { ...terms, price: "1300 EUR" } });
  await bob.press("Verify", "verifyOut", /Error: terms_proof does not match/);
  await bob.fill("vTerms", "");
  const receipt = JSON.parse(await bob.value("vReceipt"));
  receipt.signatures.pop();
  await bob.fill("vReceipt", receipt);
  await bob.press("Verify", "verifyOut", /NOT IN FORCE[\s\S]*still without a signature/);
  receipt.checkpoint.tree_size += 1;
  await bob.fill("vReceipt", receipt);
  await bob.press("Verify", "verifyOut", /Error: the signature of the checkpoint is invalid/);

  // Only what is possible now is offered.
  const events = (page) => page.run('[...document.querySelectorAll("#evType option")].map((o) => o.value)');
  await alice.fill("cId", cid);
  await alice.press("Open", "cView", /Record an event/);
  assert.deepEqual(await events(alice), ["fulfilled", "disputed", "revoke"]);
  await alice.run('document.getElementById("evType").value = "disputed"');
  await alice.press("Sign and record", "cOut", /Recorded "disputed"/);
  assert.deepEqual(await events(alice), ["settled", "revoke"]);
  await alice.run('(() => { const s = document.getElementById("cStatus"); s.value = "active"; s.dispatchEvent(new Event("change")); })()');
  await alice.shows("cList", /No commitments here/);
  await alice.press("Show versions", "chainView", /original|in force/);
  await alice.press(cid, "cView", /disputed/);
  isFine(alice, bob);
});

test("a notary cannot swap the commitment that is signed", { skip, timeout: 60_000 }, async () => {
  const [alice, bob] = [await newPerson(), await newPerson()];
  const parties = [[alice.key, "buyer"], [bob.key, "seller"]];
  const honest = await notarize(alice, { terms: { price: "100 EUR" }, parties, amount: "100" });
  const other = await notarize(alice, { terms: { price: "90000 EUR" }, parties, amount: "90000" });
  // The notary answers with another commitment, also one that Bob is a party of.
  await bob.run(`(() => {
    const real = window.fetch;
    window.fetch = (path, options) => {
      if ((options?.method ?? "GET") !== "GET") window.posted = path;
      return real(path, options).then(async (answer) => !path.endsWith(encodeURIComponent("${honest.cid}")) ? answer
        : new Response((await answer.text()).replace('"value":"100"', '"value":"90000"'), { status: answer.status }));
    };
  })()`);
  await bob.press("Commitments");
  await bob.fill("cId", honest.cid);
  await bob.press("Open", "cOut", /different commitment/);
  assert.equal(await bob.text("cView"), "");
  assert.equal(await bob.run("window.posted"), undefined);
  await bob.fill("cId", other.cid);
  await bob.press("Open", "cView", /90000 EUR/);
  isFine(bob);
});

test("a mandate takes effect when the agent accepts it", { skip, timeout: 90_000 }, async () => {
  const [human, agent, shop] = [await newPerson(), await newPerson(), await newPerson()];
  await human.press("Mandates");
  await human.fill("mAgent", agent.key);
  await human.press("Sign and register mandate", "mandatesList", /waiting for the agent to accept/);
  await agent.press("Mandates", "mandatesList", /waiting for the agent to accept/);
  await agent.press("Accept mandate", "mandatesList", /active/);
  await human.press("Refresh my mandates", "mandatesList", /active/);

  // What waits for the agent, its principal reads and signs. The receipt then needs the mandate.
  const { cid } = await notarize(shop, { terms: { item: "phone" }, parties: [[shop.key, "shop"], [agent.key, "buyer"]], amount: "300" });
  await human.press("Approvals");
  await human.press("Review and sign", "cView", new RegExp(cid));
  await human.press("Approve and sign", "cView", /principal of the agent/);
  assert.match(human.questions.join(), /You have NOT compared the terms/);
  await human.press("Verify this receipt", "verifyOut", /^VALID[\s\S]*principal of the agent/);

  await human.press("Mandates");
  await human.press("Revoke mandate", "mandatesList", /revoked/);
  isFine(human, agent, shop);
});

test("two of three holders open escrowed evidence", { skip, timeout: 60_000 }, async () => {
  const [alice, bob, arbiter] = [await newPerson(), await newPerson(), await newPerson()];
  const recipients = [];
  for (const page of [alice, bob, arbiter]) recipients.push({ key_id: page.key, enc_pubkey: await page.value("encPubOut") });
  const bundle = {
    terms: { price: "100 EUR" }, transcript_turns: [{ role: "user", text: "Да" }], page_snapshots: [],
    attachments: [{ name: "a.txt", content_type: "text/plain", data_b64: "0JTQsA==" }], salt: crypto.randomUUID().replaceAll("-", ""),
  };
  const root = buildEvidenceRoot(bundle);
  const envelope = escrowEvidence(Buffer.from(JSON.stringify(bundle)), root, recipients);
  // Stored by the CLI or the agent server in real life; the module of the console signs for us here.
  const stored = await alice.run(`(async () => {
    const { concatBytes, fromHex, sha256Prefixed } = await import("/app/verify.mjs");
    const key = JSON.parse(localStorage.getItem("notary_ui_keyfile_v1"));
    const path = "/v1/evidence/" + encodeURIComponent("${root}");
    const body = JSON.stringify({ storage_mode: "escrowed", envelope: ${JSON.stringify(envelope)} });
    const time = String(Math.floor(Date.now() / 1000)), nonce = crypto.randomUUID();
    const pkcs8 = concatBytes(fromHex("302e020100300506032b657004220420"), fromHex(key.signing_secret_hex));
    const secret = await crypto.subtle.importKey("pkcs8", pkcs8, "Ed25519", false, ["sign"]);
    const text = ["NOTARY-v1/http", "PUT", path, time, nonce, (await sha256Prefixed(body)).slice(7)].join("\\0");
    const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", secret, new TextEncoder().encode(text)));
    const answer = await fetch(path, { method: "PUT", body, headers: {
      "content-type": "application/json", "x-notary-key": key.key_id, "x-notary-timestamp": time, "x-notary-nonce": nonce,
      "x-notary-signature": "ed25519sig:" + btoa(String.fromCharCode(...signature)).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, ""),
    } });
    return answer.status;
  })()`);
  assert.equal(stored, 201);

  for (const page of [alice, arbiter]) {
    await page.press("Evidence");
    await page.fill("eRoot", root);
    await page.press("Open evidence", "eView", /any two of its three holders/);
  }
  await arbiter.run(`document.getElementById("eTo").value = "${alice.key}"`);
  await arbiter.press("Release my share", "eOut", /saved to a file/);
  const share = await arbiter.downloaded((file) => file.released_by);
  await alice.choose("eShare", { "share.json": share });
  const shown = await alice.press("Open evidence", "eView", /matches evidence_root/);
  assert.match(shown, /100 EUR[\s\S]*user: Да[\s\S]*a\.txt/);
  // For Bob the share that was released to Alice is useless.
  await bob.press("Evidence");
  await bob.fill("eRoot", root);
  await bob.choose("eShare", { "share.json": share });
  await bob.press("Open evidence", "eOut", /not encrypted for your key/);
  isFine(alice, bob, arbiter);
});

test("the log is checked against the checkpoint seen before", { skip, timeout: 60_000 }, async () => {
  const page = await newPerson();
  await page.press("Public log");
  await page.press("Refresh and check consistency", "logStatus", /First checkpoint seen/);
  await newPerson();
  await page.press("Refresh and check consistency", "logStatus", /✓ consistent with the checkpoint/);
  assert.match(await page.shows("logEntries", /key_registered/), /key_registered/);
  // A notary that shows another history is caught.
  await page.run(`(() => {
    const name = "notary_ui_last_checkpoint_v1", seen = JSON.parse(localStorage.getItem(name));
    localStorage.setItem(name, JSON.stringify({ ...seen, tree_size: seen.tree_size - 1 }));
  })()`);
  await page.press("Refresh and check consistency", "logStatus", /History check FAILED/);
  isFine(page);
});

const adminToken = process.env.NOTARY_TEST_ADMIN_TOKEN;
test("the operator adds and revokes a witness", { skip: skip || (!adminToken && "NOTARY_TEST_ADMIN_TOKEN is not set"), timeout: 60_000 }, async () => {
  const [page, witness] = [await browser.person(), await newPerson()];
  const id = `witness-${Date.now()}`;
  // Nothing for the operator is shown on the public pages.
  await page.press("Public log");
  assert.ok(!(await page.run("document.body.innerText")).includes("Admin token"));
  await page.run('document.querySelector(\'a[href="#admin"]\').click()');
  await page.fill("wId", id);
  await page.fill("wPubkey", witness.key);
  await page.press("Save witness", "witnessOut", /Enter the admin token first/);
  await page.fill("wAdminToken", adminToken);
  await page.press("Save witness", "witnessOut", /saved/);
  await page.shows("adminWitnesses", new RegExp(id));
  await page.run(`[...document.querySelectorAll("#adminWitnesses tr")].find((r) => r.textContent.includes("${id}")).querySelector("button:last-of-type").click()`);
  await page.shows("witnessOut", /revoked/);
  assert.ok(!(await page.run("JSON.stringify(localStorage)")).includes(adminToken));
  isFine(page, witness);
});

test("both pages speak Russian and have a light theme", { skip, timeout: 60_000 }, async () => {
  const page = await browser.person();
  const choose = (id, value) =>
    page.run(`(() => { const s = document.getElementById("${id}"); s.value = "${value}"; s.dispatchEvent(new Event("change")); })()`);
  await page.press("Commitments");
  await page.run('document.querySelector("#nFields input").value = "Price"');
  await choose("language", "ru");
  // What was already drawn and typed is translated and kept.
  assert.match(await page.text("nFields"), /Что[\s\S]*Убрать/);
  assert.equal(await page.run('document.querySelector("#nFields input").value'), "Price");
  await page.run('document.querySelector("#nFields input").value = ""');
  await page.press("Ключи");
  await choose("theme", "light");
  await page.press("Создать новый ключ", "keysStatus", /Новый ключ создан/);
  await page.press("Соглашения");
  await page.press("Подписать и заверить", "nOut", /Ошибка: Введите условия/);
  await page.open("/");
  assert.match(await page.run("document.body.innerText"), /Докажите, кто, на какие условия/);
  assert.equal(await page.run("document.documentElement.dataset.theme + document.documentElement.lang"), "lightru");
  // Commands name this server, also after the change of language.
  assert.ok((await page.run("document.body.innerText")).includes(`${server}/llm.txt`));
  isFine(page);
});
