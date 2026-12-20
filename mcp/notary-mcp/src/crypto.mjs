import {
  createCipheriv,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
} from "node:crypto";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");

const HPKE_INFO = Buffer.from("NOTARY-v1/hpke-cek", "utf8");
// RFC 9180 suite_id for KEM=0x0020 (DHKEM(X25519, HKDF-SHA256)),
// KDF=0x0001 (HKDF-SHA256), AEAD=0x0003 (ChaCha20Poly1305)
const HPKE_KEM_SUITE_ID = Buffer.from("4b454d0020", "hex"); // "KEM" || 0x0020
const HPKE_SUITE_ID = Buffer.from("48504b45002000010003", "hex"); // "HPKE" || 0x0020 || 0x0001 || 0x0003
const HPKE_VERSION = Buffer.from("HPKE-v1", "utf8");

export function jcsCanonicalize(val) {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return "[" + val.map(jcsCanonicalize).join(",") + "]";
  const keys = Object.keys(val)
    .filter((k) => val[k] !== undefined)
    .sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + jcsCanonicalize(val[k])).join(",") + "}";
}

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
  return sha256Prefixed(Buffer.from(jcsCanonicalize(commitment), "utf8"));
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

export function verifyDomain(keyId, msg, sigStr) {
  if (typeof keyId !== "string" || !keyId.startsWith("ed25519:")) return false;
  if (typeof sigStr !== "string" || !sigStr.startsWith("ed25519sig:")) return false;
  try {
    const rawPub = Buffer.from(keyId.slice("ed25519:".length), "base64url");
    if (rawPub.length !== 32) return false;
    const spki = Buffer.concat([ED25519_SPKI_PREFIX, rawPub]);
    const pubObj = createPublicKey({ key: spki, format: "der", type: "spki" });
    const sigBytes = Buffer.from(sigStr.slice("ed25519sig:".length), "base64url");
    return verify(null, Buffer.isBuffer(msg) ? msg : Buffer.from(msg, "utf8"), pubObj, sigBytes);
  } catch {
    return false;
  }
}

export function signCommitment(privObj, cid, termsHash, partiesHash) {
  return signDomain(privObj, `NOTARY-v1/commit\0${cid}${termsHash}${partiesHash}`);
}

export function signEvent(privObj, cid, eventType, payloadHash = "") {
  return signDomain(privObj, `NOTARY-v1/event\0${cid}\0${eventType}\0${payloadHash}`);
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
  return "sha256:" + merkleRootSlice(leafHashes).toString("hex");
}

export function verifyInclusionProof(leafHashHex, leafIndex, treeSize, proofHexes, expectedRootHex) {
  const leaf = parseSha256Prefixed(leafHashHex);
  const expectedRoot = parseSha256Prefixed(expectedRootHex);
  if (treeSize === 0 || leafIndex >= treeSize) return false;

  if (treeSize === 1) {
    return proofHexes.length === 0 && leaf.equals(expectedRoot);
  }

  let fn = leafIndex;
  let sn = treeSize - 1;
  let r = leaf;

  for (const pStr of proofHexes) {
    const p = parseSha256Prefixed(pStr);
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      r = hashNode(p, r);
      while (fn !== 0 && (fn & 1) === 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      r = hashNode(r, p);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && r.equals(expectedRoot);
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

function hpkeSealSingleRecipient(recipientEncPubkey, plaintext, aad) {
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
  const infoHash = labeledExtract(HPKE_SUITE_ID, Buffer.alloc(0), "info_hash", HPKE_INFO);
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
  const nonce = randomBytes(12);
  const aad = Buffer.from(evidenceRoot, "utf8");

  const cipher = createCipheriv("chacha20-poly1305", cek, nonce, { authTagLength: 16 });
  cipher.setAAD(aad, { plaintextLength: plaintextBuf.length });
  const enc = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  const ciphertext = Buffer.concat([enc, tag]);

  const wrapped_ceks = recipients.map((r) => {
    const { encappedKey, sealed } = hpkeSealSingleRecipient(r.enc_pubkey, cek, aad);
    return {
      recipient_key_id: r.key_id,
      recipient_enc_pubkey: r.enc_pubkey,
      encapped_key_b64: encappedKey.toString("base64"),
      wrapped_cek_b64: sealed.toString("base64"),
    };
  });

  return {
    version: 1,
    cipher: "chacha20poly1305+hpke-x25519",
    evidence_root: evidenceRoot,
    nonce_b64: nonce.toString("base64"),
    ciphertext_b64: ciphertext.toString("base64"),
    wrapped_ceks,
  };
}

function normalizeWitnessTimestamp(tsStr) {
  if (typeof tsStr !== "string") {
    throw new Error(`invalid witness timestamp: ${tsStr}`);
  }
  const m = tsStr.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|\+00:00)$/);
  if (!m) {
    return new Date(tsStr).toISOString().replace(/\.000Z$/, "Z");
  }
  const base = m[1];
  const fracRaw = (m[2] || "").slice(0, 6).replace(/0+$/, "");
  return fracRaw ? `${base}.${fracRaw}Z` : `${base}Z`;
}

export function verifyReceipt({
  receipt,
  commitment,
  publicKeys,
  termsProof,
  witnesses,
  minWitnesses = 0,
}) {
  const cid = computeCommitmentId(commitment);
  if (receipt.commitment_id !== cid) {
    throw new Error(`commitment_id mismatch: receipt=${receipt.commitment_id}, computed=${cid}`);
  }

  const cp = receipt.checkpoint;
  const keyMatch = publicKeys.find((k) => (k.notary_key_id || k.key_id) === cp.notary_key_id);
  if (!keyMatch) {
    throw new Error(`notary key ${cp.notary_key_id} not found in pinned notary public_keys`);
  }
  const cpPayload = {
    version: cp.version ?? 1,
    notary_id: cp.notary_id,
    notary_key_id: cp.notary_key_id,
    tree_size: cp.tree_size,
    root_hash: cp.root_hash,
    timestamp: cp.timestamp,
  };
  const cpJcs = jcsCanonicalize(cpPayload);
  const cpMsg = Buffer.from(`NOTARY-v1/checkpoint\0${cpJcs}`, "utf8");
  if (!verifyDomain(keyMatch.pubkey || keyMatch.notary_key_id, cpMsg, cp.signature)) {
    throw new Error("checkpoint signature verification failed");
  }

  const expectedLeafHash = "sha256:" + hashLeaf(Buffer.from(jcsCanonicalize(receipt.leaf_payload), "utf8")).toString("hex");
  if (receipt.leaf_hash !== expectedLeafHash) {
    throw new Error("leaf_hash mismatch with leaf_payload");
  }

  if (!verifyInclusionProof(receipt.leaf_hash, receipt.leaf_index, cp.tree_size, receipt.inclusion_proof || [], cp.root_hash)) {
    throw new Error("merkle inclusion proof verification failed");
  }

  const pHash = computePartiesHash(commitment.parties || []);
  const verifiedParties = [];
  for (const s of receipt.signatures || []) {
    const commitMsg = Buffer.from(`NOTARY-v1/commit\0${cid}${commitment.terms_hash}${pHash}`, "utf8");
    if (!verifyDomain(s.party_key_id, commitMsg, s.signature)) {
      throw new Error(`party signature verification failed for ${s.party_key_id}`);
    }
    verifiedParties.push(s.party_key_id);
  }

  let termsVerified = false;
  if (termsProof) {
    if (!termsProof.salt || termsProof.terms === undefined) {
      throw new Error("terms_proof must contain 'terms' and 'salt'");
    }
    const salt = Buffer.from(termsProof.salt, "hex");
    if (salt.length !== 16) throw new Error("terms_proof.salt must be 16 bytes (32 hex chars)");
    if (computeTermsHash(salt, termsProof.terms) !== commitment.terms_hash) {
      throw new Error("terms_proof does not match commitment.terms_hash");
    }
    termsVerified = true;
  }

  const verifiedWitnesses = [];
  const trustedList = Array.isArray(witnesses) ? witnesses : [];
  const requiredWitnesses = Number.isInteger(minWitnesses)
    ? minWitnesses
    : trustedList.length > 0
      ? 1
      : 0;
  if (trustedList.length > 0 || requiredWitnesses > 0) {
    for (const cosig of cp.witness_cosignatures || []) {
      const tw = trustedList.find(
        (w) => (w.active ?? true) && w.witness_id === cosig.witness_id,
      );
      if (!tw) continue;
      if (tw.pubkey !== cosig.witness_key_id) {
        throw new Error(
          `witness key mismatch for '${cosig.witness_id}': receipt has '${cosig.witness_key_id}', trusted '${tw.pubkey}'`,
        );
      }
      const normTs = normalizeWitnessTimestamp(cosig.timestamp);
      const ok =
        verifyDomain(tw.pubkey, `NOTARY-v1/witness\0${cpJcs}\0${normTs}`, cosig.signature) ||
        verifyDomain(tw.pubkey, `NOTARY-v1/federation\0${cpJcs}`, cosig.signature) ||
        verifyDomain(tw.pubkey, `NOTARY-v1/witness\0${cpJcs}`, cosig.signature);
      if (!ok) {
        throw new Error(`invalid witness cosignature from '${cosig.witness_id}'`);
      }
      if (!verifiedWitnesses.includes(cosig.witness_id)) {
        verifiedWitnesses.push(cosig.witness_id);
      }
    }
    if (verifiedWitnesses.length < requiredWitnesses) {
      throw new Error(
        `witness quorum not met: verified ${verifiedWitnesses.length}, required ${requiredWitnesses}`,
      );
    }
  }

  return {
    commitment_id: cid,
    notary_id: cp.notary_id,
    notary_key_id: cp.notary_key_id,
    notary_key_pinned: true,
    tree_size: cp.tree_size,
    leaf_index: receipt.leaf_index,
    verified_parties: verifiedParties,
    verified_witnesses: verifiedWitnesses,
    terms_verified: termsVerified,
  };
}
