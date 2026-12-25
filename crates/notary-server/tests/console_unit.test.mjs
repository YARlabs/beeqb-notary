// The parts of the console that need neither a browser nor a server:
//
//     node --test crates/notary-server/tests/console_unit.test.mjs
import assert from "node:assert/strict";
import { createCipheriv, randomBytes, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

import * as mcp from "../../../mcp/notary-mcp/src/crypto.mjs";
import {
  aeadOpen, aeadSeal, decryptSecret, encryptSecret, evidenceRoot, openEvidence, releaseShare,
} from "../ui/crypto.mjs";
import { fromHex, toHex } from "../ui/verify.mjs";

const read = (file) => readFileSync(new URL(file, import.meta.url), "utf8");
const vector = (name) => JSON.parse(read(`../../../testdata/${name}.json`));
const holder = (h) => ({ key_id: h.key_id, enc_pubkey: h.enc_pubkey, enc_secret: fromHex(h.enc_secret_hex) });
globalThis.crypto ??= webcrypto;

test("ChaCha20-Poly1305 agrees with OpenSSL at every length", () => {
  for (const length of [0, 1, 15, 16, 17, 63, 64, 65, 200, 1000, 100_000]) {
    for (const aadLength of [0, 5, 16, 71]) {
      const [key, nonce, text, aad] = [32, 12, length, aadLength].map((n) => new Uint8Array(randomBytes(n)));
      const cipher = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
      cipher.setAAD(aad, { plaintextLength: length });
      const expected = Buffer.concat([cipher.update(text), cipher.final(), cipher.getAuthTag()]);
      const sealed = aeadSeal(key, nonce, text, aad);
      assert.equal(toHex(sealed), expected.toString("hex"));
      assert.deepEqual(aeadOpen(key, nonce, sealed, aad), text);
      sealed[length >> 1] ^= 1;
      assert.equal(aeadOpen(key, nonce, sealed, aad), null);
    }
  }
});

test("key files of the CLI open here, and ours open there", async () => {
  const { passphrase, secret_hex, encrypted } = vector("passphrase");
  assert.equal(toHex(await decryptSecret(passphrase, encrypted)), secret_hex);
  await assert.rejects(decryptSecret("wrong", encrypted), /wrong passphrase/);
  await assert.rejects(decryptSecret(passphrase, { ...encrypted, log_n: 30 }), /unknown way/);
  const ours = await encryptSecret(passphrase, fromHex(secret_hex));
  assert.equal(mcp.decryptSecret(passphrase, ours).toString("hex"), secret_hex);
});

test("any two holders open escrowed evidence, one does not", async () => {
  const { envelope, holders, plaintext } = vector("escrow");
  const people = holders.map(holder);
  for (const a of people) {
    await assert.rejects(openEvidence(envelope, a), /second holder/);
    for (const b of people) {
      const released = await releaseShare(envelope, b, a);
      const opening = openEvidence(envelope, a, released);
      if (a === b) await assert.rejects(opening, /same one/);
      else assert.deepEqual(await opening, JSON.parse(plaintext));
      const third = people.find((p) => p !== a && p !== b);
      await assert.rejects(openEvidence(envelope, third, released), /not encrypted for your key/);
    }
  }
});

test("sealed evidence opens for its recipients only", async () => {
  const [me, other] = vector("escrow").holders;
  const bundle = { terms: { price: "100 EUR" }, salt: "07".repeat(16) };
  const root = await evidenceRoot(bundle);
  const envelope = mcp.sealEvidence(Buffer.from(JSON.stringify(bundle)), root, [me]);
  assert.deepEqual(await openEvidence(envelope, holder(me)), bundle);
  await assert.rejects(openEvidence(envelope, holder(other)), /not encrypted for your key/);
  await assert.rejects(openEvidence({ ...envelope, evidence_root: root.replace(/.$/, "x") }, holder(me)));
});

test("evidence_root is the one of the server", async () => {
  for (const { bundle, evidence_root } of vector("evidence")) assert.equal(await evidenceRoot(bundle), evidence_root);
});

test("every text of the pages has a Russian translation", async () => {
  globalThis.localStorage ??= { getItem: () => null };
  const { RU } = await import("../ui/page.mjs");
  // Names of fields that stay as they are.
  const names = ["commitment_id", "evidence_root", "witness_id"];
  const used = new Set();
  for (const file of ["index.html", "landing.html"]) {
    const marked = /<(\w+)(?:\s[^>]*)?\sdata-t(?:\s[^>]*)?>([\s\S]*?)<\/\1>/g;
    for (const [, , text] of read(`../ui/${file}`).matchAll(marked)) used.add(text.replace(/\s+/g, " ").trim());
  }
  const scripts = ["console", "page"].map((name) => read(`../ui/${name}.mjs`)).join("\n");
  for (const [, text] of scripts.matchAll(/\bt\('((?:[^'\\]|\\.)*)'/g)) used.add(text);
  const fields = scripts.match(/const NAMES = \{(.*?)\};/)[1];
  for (const [, text] of fields.matchAll(/: '([^']*)'/g)) used.add(text);
  for (const text of ["pending", "amended", "revoked", "withdrawn", "expired", "withdraw", "revoke"]) used.add(text);
  // Errors of the crypto module are shown through t() as well.
  for (const [, text] of read("../ui/crypto.mjs").matchAll(/new Error\("([^"]*)"\)/g)) used.add(text);

  const missing = [...used].filter((text) => !Object.hasOwn(RU, text) && !names.includes(text));
  assert.deepEqual(missing, []);
  assert.deepEqual(Object.keys(RU).filter((text) => !used.has(text)), [], "translations nobody uses");
  const holes = (text) => (text.match(/\{\d\}/g) || []).sort().join();
  for (const [english, russian] of Object.entries(RU)) assert.equal(holes(russian), holes(english), english);
});
