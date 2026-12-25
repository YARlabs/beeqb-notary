import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  randomBytes,
  scryptSync,
  sign,
} from "node:crypto";

import { jcsCanonicalize, normalizeCommitment } from "./verify.mjs";

export { jcsCanonicalize, mandateIsGenuine, normalizeCommitment, verifyReceipt } from "./verify.mjs";

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");

const HPKE_INFO = Buffer.from("NOTARY-v1/hpke-cek", "utf8");
const HPKE_SHARE_INFO = Buffer.from("NOTARY-v1/hpke-share", "utf8");
// RFC 9180 suite_id for KEM=0x0020 (DHKEM(X25519, HKDF-SHA256)),
// KDF=0x0001 (HKDF-SHA256), AEAD=0x0003 (ChaCha20Poly1305)
const HPKE_KEM_SUITE_ID = Buffer.from("4b454d0020", "hex"); // "KEM" || 0x0020
const HPKE_SUITE_ID = Buffer.from("48504b45002000010003", "hex"); // "HPKE" || 0x0020 || 0x0001 || 0x0003
const HPKE_VERSION = Buffer.from("HPKE-v1", "utf8");

export function sha256(data) {
  return createHash("sha256").update(data).digest();
}

export function sha256Prefixed(data) {
  return "sha256:" + createHash("sha256").update(data).digest("hex");
}

export function parseSha256Prefixed(s) {
  if (typeof s !== "string" || !s.startsWith("sha256:")) {
    throw new Error(`expected sha256:... hash, got: ${s}`);
  }
  const buf = Buffer.from(s.slice(7), "hex");
  if (buf.length !== 32) {
    throw new Error(`invalid sha256 hex length in: ${s}`);
  }
  return buf;
}

export function computeTermsHash(salt, terms) {
  const canonical = Buffer.from(jcsCanonicalize(terms), "utf8");
  return sha256Prefixed(Buffer.concat([salt, canonical]));
}

export function computeCommitmentId(commitment) {
  return sha256Prefixed(Buffer.from(jcsCanonicalize(normalizeCommitment(commitment)), "utf8"));
}

export function computePartiesHash(parties) {
  return sha256Prefixed(Buffer.from(jcsCanonicalize(parties), "utf8"));
}

export function generateAgentKeys() {
  const ed = generateKeyPairSync("ed25519");
  const edPubDer = ed.publicKey.export({ type: "spki", format: "der" });
  const edPrivDer = ed.privateKey.export({ type: "pkcs8", format: "der" });
  const edPubRaw = edPubDer.subarray(edPubDer.length - 32);
  const edPrivRaw = edPrivDer.subarray(edPrivDer.length - 32);

  const x = generateKeyPairSync("x25519");
  const xPubDer = x.publicKey.export({ type: "spki", format: "der" });
  const xPrivDer = x.privateKey.export({ type: "pkcs8", format: "der" });
  const xPubRaw = xPubDer.subarray(xPubDer.length - 32);
  const xPrivRaw = xPrivDer.subarray(xPrivDer.length - 32);

  return {
    key_id: "ed25519:" + edPubRaw.toString("base64url"),
    signing_secret_hex: edPrivRaw.toString("hex"),
    enc_pubkey: "x25519:" + xPubRaw.toString("base64url"),
    enc_secret_hex: xPrivRaw.toString("hex"),
  };
}

export function ed25519KeyFromSeedHex(seedHex) {
  const seed = Buffer.from(seedHex, "hex");
  if (seed.length !== 32) throw new Error("signing_secret_hex must be 32 bytes");
  const privDer = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
  const privObj = createPrivateKey({ key: privDer, format: "der", type: "pkcs8" });
  const pubDer = createPublicKey(privObj).export({ type: "spki", format: "der" });
  const pubRaw = pubDer.subarray(pubDer.length - 32);
  return {
    keyId: "ed25519:" + pubRaw.toString("base64url"),
    privObj,
  };
}

export function signDomain(privObj, msg) {
  const sig = sign(null, Buffer.isBuffer(msg) ? msg : Buffer.from(msg, "utf8"), privObj);
  return "ed25519sig:" + sig.toString("base64url");
}

export function signCommitment(privObj, cid, termsHash, partiesHash) {
  return signDomain(privObj, `NOTARY-v1/commit\0${cid}${termsHash}${partiesHash}`);
}

export function signEvent(privObj, cid, eventType, payloadHash = "") {
  return signDomain(privObj, `NOTARY-v1/event\0${cid}\0${eventType}\0${payloadHash}`);
}

export function signMandateAcceptance(privObj, mandateId) {
  return signDomain(privObj, `NOTARY-v1/mandate-accept\0${mandateId}`);
}

// --- RFC 9162 Merkle Tree ---

export function hashLeaf(data) {
  return sha256(Buffer.concat([Buffer.from([0x00]), data]));
}

export function hashNode(left, right) {
  return sha256(Buffer.concat([Buffer.from([0x01]), left, right]));
}

function largestPow2LessThan(n) {
  let k = 1;
  while ((k << 1) < n) k <<= 1;
  return k;
}

function merkleRootSlice(leaves) {
  if (leaves.length === 0) return sha256(Buffer.alloc(0));
  if (leaves.length === 1) return leaves[0];
  const k = largestPow2LessThan(leaves.length);
  const left = merkleRootSlice(leaves.slice(0, k));
  const right = merkleRootSlice(leaves.slice(k));
  return hashNode(left, right);
}

export function buildEvidenceRoot(bundle) {
  const leafHashes = [];
  const pushJson = (obj) => {
    const bytes = Buffer.from(jcsCanonicalize(obj), "utf8");
    leafHashes.push(hashLeaf(bytes));
  };
  pushJson({ kind: "terms", value: bundle.terms });
  (bundle.transcript_turns || []).forEach((turn, i) =>
    pushJson({ kind: "transcript_turn", index: i, value: turn }),
  );
  (bundle.attachments || []).forEach((att, i) =>
    pushJson({ kind: "attachment", index: i, value: att }),
  );
  (bundle.page_snapshots || []).forEach((snap, i) =>
    pushJson({ kind: "page_snapshot", index: i, value: snap }),
  );
  // evidence_root is public in the log: without a salt, short terms could be guessed from it.
  if (bundle.salt) pushJson({ kind: "salt", value: bundle.salt });
  return "sha256:" + merkleRootSlice(leafHashes).toString("hex");
}

// --- RFC 9180 HPKE Base (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305) ---

function labeledExtract(suiteId, salt, label, ikm) {
  const key = salt && salt.length > 0 ? salt : Buffer.alloc(32);
  const labeledIkm = Buffer.concat([HPKE_VERSION, suiteId, Buffer.from(label, "utf8"), ikm]);
  return createHmac("sha256", key).update(labeledIkm).digest();
}

function labeledExpand(suiteId, prk, label, info, len) {
  const lBytes = Buffer.alloc(2);
  lBytes.writeUInt16BE(len, 0);
  const labeledInfo = Buffer.concat([lBytes, HPKE_VERSION, suiteId, Buffer.from(label, "utf8"), info]);
  const out = [];
  let prev = Buffer.alloc(0);
  let counter = 1;
  while (Buffer.concat(out).length < len) {
    prev = createHmac("sha256", prk)
      .update(Buffer.concat([prev, labeledInfo, Buffer.from([counter++])]))
      .digest();
    out.push(prev);
  }
  return Buffer.concat(out).subarray(0, len);
}

function hpkeSealSingleRecipient(recipientEncPubkey, info, plaintext, aad) {
  if (typeof recipientEncPubkey !== "string" || !recipientEncPubkey.startsWith("x25519:")) {
    throw new Error(`invalid X25519 enc_pubkey: ${recipientEncPubkey}`);
  }
  const pkR = Buffer.from(recipientEncPubkey.slice("x25519:".length), "base64url");
  if (pkR.length !== 32) {
    throw new Error("X25519 enc_pubkey must be 32 bytes");
  }
  const pkRObj = createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, pkR]),
    format: "der",
    type: "spki",
  });

  // DHKEM(X25519, HKDF-SHA256) Encap
  const ephem = generateKeyPairSync("x25519");
  const ephemPubDer = ephem.publicKey.export({ type: "spki", format: "der" });
  const pkE = ephemPubDer.subarray(ephemPubDer.length - 32);
  const dh = diffieHellman({ privateKey: ephem.privateKey, publicKey: pkRObj });
  const kemContext = Buffer.concat([pkE, pkR]);
  const eaePrk = labeledExtract(HPKE_KEM_SUITE_ID, Buffer.alloc(0), "eae_prk", dh);
  const sharedSecret = labeledExpand(HPKE_KEM_SUITE_ID, eaePrk, "shared_secret", kemContext, 32);

  // KeySchedule Base (mode = 0x00, psk = "", psk_id = "")
  const pskIdHash = labeledExtract(HPKE_SUITE_ID, Buffer.alloc(0), "psk_id_hash", Buffer.alloc(0));
  const infoHash = labeledExtract(HPKE_SUITE_ID, Buffer.alloc(0), "info_hash", info);
  const ksContext = Buffer.concat([Buffer.from([0x00]), pskIdHash, infoHash]);
  const secret = labeledExtract(HPKE_SUITE_ID, sharedSecret, "secret", Buffer.alloc(0));
  const key = labeledExpand(HPKE_SUITE_ID, secret, "key", ksContext, 32);
  const baseNonce = labeledExpand(HPKE_SUITE_ID, secret, "base_nonce", ksContext, 12);

  // AEAD ChaCha20Poly1305 (seq = 0 -> nonce = baseNonce)
  const cipher = createCipheriv("chacha20-poly1305", key, baseNonce, { authTagLength: 16 });
  cipher.setAAD(aad, { plaintextLength: plaintext.length });
  const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    encappedKey: pkE,
    sealed: Buffer.concat([enc, tag]),
  };
}

export function sealEvidence(plaintextBuf, evidenceRoot, recipients, requiredPrincipalKeyId) {
  if (requiredPrincipalKeyId && !recipients.some((r) => r.key_id === requiredPrincipalKeyId)) {
    throw new Error(`missing required principal recipient: ${requiredPrincipalKeyId}`);
  }
  if (!recipients || recipients.length === 0) {
    throw new Error("at least one recipient is required for sealed evidence");
  }

  const cek = randomBytes(32);
  return {
    version: 1,
    cipher: "chacha20poly1305+hpke-x25519",
    ...encryptFor(plaintextBuf, evidenceRoot, cek, recipients, HPKE_INFO, () => cek),
  };
}

/**
 * Encrypt evidence so that no single holder can read it: any two of the three have to agree, for
 * example both parties, or one party and an arbiter.
 */
export function escrowEvidence(plaintextBuf, evidenceRoot, holders) {
  const distinct = (field) => new Set(holders.map((h) => h[field])).size;
  if (holders.length !== 3 || distinct("key_id") !== 3 || distinct("enc_pubkey") !== 3) {
    throw new Error(
      "escrowed evidence needs exactly three different recipients, any two of whom can open it",
    );
  }
  const cek = randomBytes(32);
  const shares = shamirSplit2of3(cek);
  return {
    version: 2,
    cipher: "chacha20poly1305+shamir-2-of-3+hpke-x25519",
    ...encryptFor(plaintextBuf, evidenceRoot, cek, holders, HPKE_SHARE_INFO, (i) => shares[i]),
  };
}

/** Three shares of the key over GF(256): x, then secret + coefficient * x for every byte. */
function shamirSplit2of3(secret) {
  const coefficients = randomBytes(secret.length);
  const double = (a) => ((a << 1) ^ (a & 0x80 ? 0x11b : 0)) & 0xff;
  const times = [null, (a) => a, double, (a) => double(a) ^ a];
  return [1, 2, 3].map((x) =>
    Buffer.from([x, ...secret.map((byte, i) => byte ^ times[x](coefficients[i]))]),
  );
}

function encryptFor(plaintextBuf, evidenceRoot, cek, recipients, info, secretFor) {
  const nonce = randomBytes(12);
  const aad = Buffer.from(evidenceRoot, "utf8");

  const cipher = createCipheriv("chacha20-poly1305", cek, nonce, { authTagLength: 16 });
  cipher.setAAD(aad, { plaintextLength: plaintextBuf.length });
  const enc = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  const ciphertext = Buffer.concat([enc, tag]);

  const wrapped_ceks = recipients.map((r, i) => {
    const { encappedKey, sealed } = hpkeSealSingleRecipient(r.enc_pubkey, info, secretFor(i), aad);
    return {
      recipient_key_id: r.key_id,
      recipient_enc_pubkey: r.enc_pubkey,
      encapped_key_b64: encappedKey.toString("base64"),
      wrapped_cek_b64: sealed.toString("base64"),
    };
  });

  return {
    evidence_root: evidenceRoot,
    nonce_b64: nonce.toString("base64"),
    ciphertext_b64: ciphertext.toString("base64"),
    wrapped_ceks,
  };
}

// --- Secrets under a passphrase, as in notary-core/src/passphrase.rs ---

const scryptKey = (passphrase, salt, log_n, r, p) =>
  scryptSync(passphrase, salt, 32, { N: 2 ** log_n, r, p, maxmem: 256 * 1024 * 1024 });

export function encryptSecret(passphrase, secret) {
  const [salt, nonce] = [randomBytes(16), randomBytes(12)];
  const [log_n, r, p] = [15, 8, 3];
  const key = scryptKey(passphrase, salt, log_n, r, p);
  const cipher = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  const ciphertext = Buffer.concat([cipher.update(secret), cipher.final(), cipher.getAuthTag()]);
  return {
    kdf: "scrypt",
    log_n,
    r,
    p,
    salt: salt.toString("base64url"),
    nonce: nonce.toString("base64url"),
    ciphertext: ciphertext.toString("base64url"),
  };
}

export function decryptSecret(passphrase, encrypted) {
  const { kdf, log_n, r, p } = encrypted;
  if (kdf !== "scrypt" || !(log_n <= 20 && r <= 32 && p <= 16)) {
    throw new Error("the key is encrypted in an unknown way");
  }
  const bytes = (field) => Buffer.from(encrypted[field], "base64url");
  const key = scryptKey(passphrase, bytes("salt"), log_n, r, p);
  const data = bytes("ciphertext");
  try {
    const cipher = createDecipheriv("chacha20-poly1305", key, bytes("nonce"), { authTagLength: 16 });
    cipher.setAuthTag(data.subarray(-16));
    return Buffer.concat([cipher.update(data.subarray(0, -16)), cipher.final()]);
  } catch {
    throw new Error("wrong passphrase, or the encrypted key is damaged");
  }
}
