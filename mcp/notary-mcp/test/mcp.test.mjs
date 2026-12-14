import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildEvidenceRoot,
  generateAgentKeys,
  sealEvidence,
  verifyInclusionProof,
} from "../src/crypto.mjs";
import { NotaryMcpServer, TOOL_DEFINITIONS } from "../src/server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, "../bin/notary-mcp.mjs");

test("stdio initialize and tools/list exposes all 7 tools", async () => {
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

    // Single-leaf inclusion proof
    assert.equal(verifyInclusionProof(root, 0, 1, [], root), true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
