import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildEvidenceRoot,
  decryptSecret,
  escrowEvidence,
  generateAgentKeys,
  jcsCanonicalize,
  sealEvidence,
  sha256Prefixed,
  signDomain,
  verifyReceipt,
} from "../src/crypto.mjs";
import { canonicalTimestamp } from "../src/verify.mjs";
import { NotaryMcpServer, TOOL_DEFINITIONS } from "../src/server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, "../bin/notary-mcp.mjs");

test("stdio initialize and tools/list exposes all tools", async () => {
  const child = spawn(process.execPath, [BIN_PATH], {
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, NOTARY_SERVER_URL: "http://127.0.0.1:8080" },
  });

  let stdout = "";
  child.stdout.on("data", (chunk) => {
    stdout += chunk.toString("utf8");
  });

  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n");
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n");
  child.stdin.end();

  await new Promise((resolve) => child.on("close", resolve));
  const lines = stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(lines.length, 2);
  assert.equal(lines[0].result.serverInfo.name, "notary-mcp");
  assert.equal(lines[1].result.tools.length, TOOL_DEFINITIONS.length);
  assert.deepEqual(
    lines[1].result.tools.map((t) => t.name),
    [
      "notary_prepare_commitment",
      "notary_sign_or_propose",
      "notary_list",
      "notary_status",
      "notary_receipt",
      "notary_chain",
      "notary_record_event",
      "notary_verify",
    ],
  );
});

test("HPKE sealing, evidence_root, and auto-keygen work without external deps", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "notary-mcp-test-"));
  const keyFile = path.join(tmpDir, "agent.key");
  try {
    const srv = new NotaryMcpServer({ keyFile, serverUrl: "https://beeqb.com" });
    const loaded = srv._loadOrCreateKey();
    assert.ok(loaded.keyId.startsWith("ed25519:"));
    assert.ok(loaded.encPubkey.startsWith("x25519:"));
    assert.ok(fs.existsSync(keyFile));

    const root = buildEvidenceRoot({ terms: { price: "100 EUR" } });
    assert.ok(root.startsWith("sha256:"));

    const principal = generateAgentKeys();
    const env = sealEvidence(
      Buffer.from('{"terms":{"price":"100 EUR"}}'),
      root,
      [
        { key_id: loaded.keyId, enc_pubkey: loaded.encPubkey },
        { key_id: principal.key_id, enc_pubkey: principal.enc_pubkey },
      ],
      principal.key_id,
    );
    assert.equal(env.cipher, "chacha20poly1305+hpke-x25519");
    assert.equal(env.wrapped_ceks.length, 2);

    assert.throws(() =>
      sealEvidence(
        Buffer.from("{}"),
        root,
        [{ key_id: loaded.keyId, enc_pubkey: loaded.encPubkey }],
        principal.key_id,
      ),
    );

  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("an encrypted key file is opened with the passphrase only", () => {
  const vector = JSON.parse(
    fs.readFileSync(path.resolve(__dirname, "../../../testdata/passphrase.json"), "utf8"),
  );
  assert.equal(
    decryptSecret(vector.passphrase, vector.encrypted).toString("hex"),
    vector.secret_hex,
  );
  assert.throws(() => decryptSecret("other", vector.encrypted), /wrong passphrase/);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-notary-test-"));
  const keyFile = path.join(tmpDir, "agent.key");
  try {
    process.env.NOTARY_KEY_PASSPHRASE_COMMAND = "echo secret";
    const created = new NotaryMcpServer({ keyFile })._loadOrCreateKey();
    assert.ok(!fs.readFileSync(keyFile, "utf8").includes("secret_hex"));
    assert.equal(new NotaryMcpServer({ keyFile })._loadOrCreateKey().keyId, created.keyId);
    delete process.env.NOTARY_KEY_PASSPHRASE_COMMAND;
    assert.throws(() => new NotaryMcpServer({ keyFile })._loadOrCreateKey(), /is encrypted/);
  } finally {
    delete process.env.NOTARY_KEY_PASSPHRASE_COMMAND;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("escrowed evidence takes three different holders", () => {
  // That two of them can open it, the Rust tests check with testdata/escrow.json.
  const holders = [1, 2, 3].map(() => generateAgentKeys());
  const seal = (list) => escrowEvidence(Buffer.from("{}"), "sha256:00", list);
  assert.equal(seal(holders).version, 2);
  assert.throws(() => seal(holders.slice(1)));
  assert.throws(() => seal([holders[0], holders[1], holders[0]]));
});

const testdata = (name) => JSON.parse(fs.readFileSync(path.resolve(__dirname, "../../../testdata", name), "utf8"));

test("receipts are judged as in every other language", async () => {
  for (const { name, accepted, refused, input } of testdata("receipts.json").cases) {
    const report = verifyReceipt({
      receipt: input.receipt,
      commitment: input.commitment,
      publicKeys: input.public_keys,
      mandates: input.mandates,
      allowIncomplete: input.allow_incomplete,
      disclosure: input.disclosure,
      termsProof: input.terms_proof,
      witnesses: input.witnesses,
      minWitnesses: input.min_witnesses,
    });
    if (refused) {
      await assert.rejects(report, (e) => e.message.includes(refused) || assert.fail(`${name}: ${e.message}`), name);
      continue;
    }
    const got = await report.catch((e) => assert.fail(`${name}: ${e.message}`));
    for (const [field, value] of Object.entries(accepted)) {
      assert.deepEqual(field === "warnings" ? got.warnings.length : got[field], value, `${name}: ${field}`);
    }
    assert.equal(got.disclosure_verified, Boolean(input.disclosure), name);
    assert.equal(got.terms_verified, Boolean(input.terms_proof), name);
  }
});

test("canonical JSON and times are written as in every other language", () => {
  for (const { input, canonical } of testdata("jcs.json")) {
    assert.equal(jcsCanonicalize(JSON.parse(input)), canonical);
  }
  for (const { input, canonical } of testdata("timestamps.json")) {
    if (canonical === null) assert.throws(() => canonicalTimestamp(input), /invalid timestamp/, input);
    else assert.equal(canonicalTimestamp(input), canonical);
  }
});

test("evidence roots agree with the Rust library", () => {
  for (const { bundle, evidence_root } of testdata("evidence.json")) {
    assert.equal(buildEvidenceRoot(bundle), evidence_root);
  }
});

test("the console and the TypeScript SDK carry the same verifier", () => {
  const read = (file) => fs.readFileSync(path.resolve(__dirname, file), "utf8");
  for (const copy of ["../../../crates/notary-server/ui/verify.mjs", "../../../sdk/typescript/src/verify.mjs"]) {
    assert.equal(read(copy), read("../src/verify.mjs"), copy);
  }
});

test("notifications get no answer, and a failed tool is a result", async () => {
  const srv = new NotaryMcpServer({ keyFile: "/nonexistent", serverUrl: "http://127.0.0.1:1" });
  assert.equal(await srv.handleRequest({ jsonrpc: "2.0", method: "notifications/cancelled" }), null);
  const resp = await srv.handleRequest({
    jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "notary_verify", arguments: {} },
  });
  assert.equal(resp.result.isError, true);
});

test("live: prepare, sign and verify under a mandate", { skip: !process.env.NOTARY_TEST_SERVER_URL }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "notary-mcp-live-"));
  const serverUrl = process.env.NOTARY_TEST_SERVER_URL;
  try {
    const human = new NotaryMcpServer({ keyFile: path.join(dir, "h.key"), serverUrl });
    const h = await human._ensureRegistered();
    const agent = new NotaryMcpServer({ keyFile: path.join(dir, "a.key"), serverUrl, principalKeyId: h.keyId, principalEncPubkey: h.encPubkey });
    const a = await agent._ensureRegistered();
    const payload = {
      version: 1, principal: h.keyId, agent: a.keyId, scope: { kinds: ["purchase"] },
      limits: { max_amount: { currency: "EUR", value: "400" } }, confirm: { above: { currency: "EUR", value: "150" } },
      valid_from: "2026-01-01T00:00:00Z", valid_until: "2099-01-01T00:00:00Z",
    };
    const mandate_id = sha256Prefixed(jcsCanonicalize(payload));
    const signature = signDomain(h.privObj, `NOTARY-v1/mandate\0${mandate_id}`);
    const reg = await human._signedHttp("POST", "/v1/mandates", { ...payload, mandate_id, signature });
    assert.equal(reg.status, 201, JSON.stringify(reg.data));
    agent.mandateId = mandate_id;

    const buy = (value) =>
      agent.callTool("notary_prepare_commitment", {
        kind: "purchase", terms: { item: "Билет ✈", price: 1.5, n: value }, amount: { currency: "EUR", value },
        valid_until: "2099-01-01T00:00:00+00:00",
        parties: [{ key_id: a.keyId, role: "buyer", must_sign: true }],
      });
    const cheap = await buy("100");
    const receipt = await agent.callTool("notary_sign_or_propose", { commitment: cheap.commitment });
    assert.equal(receipt.event, "activated");
    const listed = await human._signedHttp("GET", "/v1/mandates");
    const report = await agent.callTool("notary_verify", {
      receipt, commitment: cheap.commitment, mandates: listed.data.mandates.map((m) => m.mandate),
      terms_proof: { terms: { item: "Билет ✈", price: 1.5, n: "100" }, salt: cheap.terms_proof.salt },
    });
    assert.equal(report.terms_verified, true);
    assert.deepEqual(report.warnings, []);
    const mine = await agent.callTool("notary_list", { status: "active" });
    assert.deepEqual(mine.commitments.map((c) => c.commitment_id), [cheap.commitment_id]);
    // The server computes the root of public evidence itself.
    await agent.callTool("notary_prepare_commitment", {
      kind: "purchase", storage_mode: "public", terms: { item: "open" }, parties: cheap.commitment.parties,
      transcript_turns: [{ role: "user", text: "Да" }],
    });

    const dear = await buy("200");
    const wait = await agent.callTool("notary_sign_or_propose", { commitment: dear.commitment });
    assert.equal(wait.action_required, "needs_human");
    const yacht = await buy("401");
    await assert.rejects(agent.callTool("notary_sign_or_propose", { commitment: yacht.commitment }), /mandate_exceeded/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
