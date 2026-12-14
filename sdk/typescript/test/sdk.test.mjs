import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
  jcsCanonicalize,
  termsHash,
  generateEd25519KeyPair,
  commitmentId,
  partiesHash,
  signCommitment,
  signEvent,
  signMandate,
  verifyDomain,
  sha256Prefixed,
  NotaryClient,
} from "../src/index.ts";

test("TypeScript SDK JCS, termsHash, commitmentId, and Ed25519 domain separation", () => {
  const a = { b: 2, a: 1, nested: { z: true, a: [3, 2, 1] } };
  const b = { nested: { a: [3, 2, 1], z: true }, a: 1, b: 2 };
  assert.equal(jcsCanonicalize(a), jcsCanonicalize(b));
  assert.equal(jcsCanonicalize(a), '{"a":1,"b":2,"nested":{"a":[3,2,1],"z":true}}');

  const salt = Buffer.alloc(16, 7);
  const tHash = termsHash(a, salt);
  assert.ok(tHash.startsWith("sha256:"));

  const kp = generateEd25519KeyPair();
  assert.ok(kp.keyId.startsWith("ed25519:"));

  const parties = [{ key_id: kp.keyId, role: "issuer", must_sign: true }];
  const commitment = {
    version: 1,
    kind: "unilateral",
    terms_hash: tHash,
    storage_mode: "sealed",
    parties,
    prev: null,
  };
  const cid = commitmentId(commitment);
  const pHash = partiesHash(parties);
  const sig = signCommitment(kp, cid, tHash, pHash);
  assert.equal(verifyDomain(kp.keyId, Buffer.from(`NOTARY-v1/commit\0${cid}${tHash}${pHash}`, "utf8"), sig), true);
  assert.equal(verifyDomain(kp.keyId, Buffer.from("NOTARY-v1/commit\0wrong", "utf8"), sig), false);
});

test("TypeScript SDK NotaryClient covers all endpoints", async () => {
  const seen = [];
  const server = http.createServer((req, res) => {
    seen.push(`${req.method} ${req.url}`);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, path: req.url }));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  const client = new NotaryClient(`http://127.0.0.1:${addr.port}`);
  const kp = generateEd25519KeyPair();
  const kp2 = generateEd25519KeyPair();

  await client.healthz();
  await client.readyz();
  await client.wellKnown();
  await client.keys.register(kp);
  await client.keys.rotate(kp, kp2);
  await client.keys.revoke(kp2);
  await client.keys.attest(kp, kp2.keyId, { provider_id: "p1", identity_level: "L3", cert_fingerprint: "fp", provider_signature: "sig" });
  await client.identity.registerProvider(kp, "p1", "L3", "adm");
  await client.mandates.create(kp, { mandate_id: "sha256:00" });
  await client.mandates.list(kp);
  await client.mandates.revoke(kp, "sha256:00");
  await client.approvals.pending(kp);
  await client.commitments.create(kp, { commitment: {} }, "idem-1");
  await client.commitments.get(kp, "sha256:01");
  await client.commitments.chain(kp, "sha256:01");
  await client.commitments.sign(kp, "sha256:01", { signature: "s" });
  await client.commitments.event(kp, "sha256:01", { event_type: "fulfilled", signature: signEvent(kp, "sha256:01", "fulfilled") });
  await client.commitments.verifyDisclosure("sha256:01", { leaf_index: 0 });
  await client.commitments.webhooks.register(kp, "sha256:01", "https://example.com/hook");
  await client.commitments.webhooks.list(kp, "sha256:01");
  await client.receipts.get(kp, "sha256:01");
  await client.evidence.put(kp, "sha256:02", { storage_mode: "public", public_bundle: {} });
  await client.evidence.get(kp, "sha256:02");
  await client.log.checkpoint();
  await client.log.inclusionProof(0, 1);
  await client.log.consistencyProof(1, 2);
  await client.log.entries(0, 10);
  await client.log.witness({ tree_size: 1 });
  await client.federation.listPeers();
  await client.federation.registerPeer({ notary_id: "n2" }, "https://n2.example", "adm");
  await client.federation.cosign({ tree_size: 1 });
  await client.federation.verifyReceipt({ receipt: {}, commitment: {} });

  server.close();
  assert.equal(seen.length, 32);
  assert.ok(seen.includes("GET /v1/commitments/sha256%3A01/chain"));
  assert.ok(seen.includes("GET /healthz"));
  assert.ok(seen.includes("POST /v1/federation/verify-receipt"));
  assert.ok(seen.includes("PUT /v1/evidence/sha256%3A02"));
});

test("TypeScript SDK live E2E against running notary-server (when NOTARY_TEST_SERVER_URL is set)", async (t) => {
  const baseUrl = process.env.NOTARY_TEST_SERVER_URL;
  if (!baseUrl) {
    t.skip("NOTARY_TEST_SERVER_URL not set");
    return;
  }
  const client = new NotaryClient(baseUrl);
  const kp = generateEd25519KeyPair();

  const h = await client.healthz();
  assert.equal(h.status, 200);
  const reg = await client.keys.register(kp);
  assert.equal(reg.status, 201);

  const tHash = termsHash({ item: "TS Live E2E", amount: "42 EUR" });
  const parties = [{ key_id: kp.keyId, role: "issuer", must_sign: true }];
  const commitment = {
    version: 1,
    kind: "unilateral",
    terms_hash: tHash,
    storage_mode: "public",
    parties,
    prev: null,
  };
  const cid = commitmentId(commitment);
  const pHash = partiesHash(parties);
  const sig = signCommitment(kp, cid, tHash, pHash);

  const created = await client.commitments.create(kp, { commitment, signature: sig, signed_by: "human" });
  assert.equal(created.status, 201);
  assert.equal(created.data.event, "activated");

  const got = await client.commitments.get(kp, cid);
  assert.equal(got.status, 200);
  assert.equal(got.data.status, "active");

  const ev = await client.commitments.event(kp, cid, {
    event_type: "fulfilled",
    payload_hash: null,
    signature: signEvent(kp, cid, "fulfilled"),
  });
  assert.equal(ev.status, 200);
  assert.equal(ev.data.event, "fulfilled");

  const rec = await client.receipts.get(kp, cid);
  assert.equal(rec.status, 200);
  assert.equal(rec.data.commitment_id, cid);
  const _ = signMandate;
  const __ = sha256Prefixed;
});
