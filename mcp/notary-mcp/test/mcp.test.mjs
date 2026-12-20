import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildEvidenceRoot,
  computeCommitmentId,
  computePartiesHash,
  computeTermsHash,
  ed25519KeyFromSeedHex,
  generateAgentKeys,
  hashLeaf,
  jcsCanonicalize,
  sealEvidence,
  signCommitment,
  signDomain,
  verifyInclusionProof,
  verifyReceipt,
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

test("verifyReceipt enforces trusted witness signatures and quorum", () => {
  const notaryKeys = generateAgentKeys();
  const aliceKeys = generateAgentKeys();
  const w1Keys = generateAgentKeys();
  const notary = ed25519KeyFromSeedHex(notaryKeys.signing_secret_hex);
  const alice = ed25519KeyFromSeedHex(aliceKeys.signing_secret_hex);
  const w1 = ed25519KeyFromSeedHex(w1Keys.signing_secret_hex);

  const now = "2026-12-19T08:00:00.123456Z";
  const terms = { deal: "witness" };
  const salt = Buffer.alloc(16, 7);
  const commitment = {
    version: 1,
    kind: "unilateral",
    terms_hash: computeTermsHash(salt, terms),
    storage_mode: "public",
    parties: [{ key_id: alice.keyId, role: "issuer", must_sign: true }],
    prev: null,
  };
  const cid = computeCommitmentId(commitment);
  const pHash = computePartiesHash(commitment.parties);
  const leafPayload = { entry_type: "commitment_activated", version: 1, commitment_id: cid, timestamp: now };
  const leafHash = "sha256:" + hashLeaf(Buffer.from(jcsCanonicalize(leafPayload), "utf8")).toString("hex");
  const cpPayload = {
    version: 1,
    notary_id: "notary.test",
    notary_key_id: notary.keyId,
    tree_size: 1,
    root_hash: leafHash,
    timestamp: now,
  };
  const cpJcs = jcsCanonicalize(cpPayload);
  const cpSig = signDomain(notary.privObj, `NOTARY-v1/checkpoint\0${cpJcs}`);
  const wSig = signDomain(w1.privObj, `NOTARY-v1/witness\0${cpJcs}\0${now}`);

  const receipt = {
    commitment_id: cid,
    leaf_index: 0,
    leaf_hash: leafHash,
    leaf_payload: leafPayload,
    inclusion_proof: [],
    checkpoint: {
      ...cpPayload,
      signature: cpSig,
      witness_cosignatures: [
        {
          witness_id: "w1",
          witness_key_id: w1.keyId,
          timestamp: now,
          signature: wSig,
        },
      ],
    },
    signatures: [
      {
        party_key_id: alice.keyId,
        signature: signCommitment(alice.privObj, cid, commitment.terms_hash, pHash),
      },
    ],
  };
  const publicKeys = [{ notary_key_id: notary.keyId, pubkey: notary.keyId }];
  const witnesses = [{ witness_id: "w1", pubkey: w1.keyId, active: true }];

  const ok = verifyReceipt({ receipt, commitment, publicKeys, witnesses, minWitnesses: 1 });
  assert.deepEqual(ok.verified_witnesses, ["w1"]);

  // Quorum not met
  assert.throws(() =>
    verifyReceipt({ receipt, commitment, publicKeys, witnesses, minWitnesses: 2 }),
  );

  // Tampered witness timestamp
  const badReceipt = structuredClone(receipt);
  badReceipt.checkpoint.witness_cosignatures[0].timestamp = "2026-12-19T08:00:05.123456Z";
  assert.throws(() =>
    verifyReceipt({ receipt: badReceipt, commitment, publicKeys, witnesses, minWitnesses: 1 }),
  );
});
