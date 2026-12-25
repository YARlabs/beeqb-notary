// Offline verification of receipts, by the same rules as notary-core/src/verify.rs.
//
// The console, the MCP server (mcp/notary-mcp/src) and the TypeScript SDK (sdk/typescript/src)
// each carry this file unchanged; their tests compare the copies and run testdata/receipts.json.
// It needs nothing but WebCrypto, which browsers and Node have.

const encoder = new TextEncoder();
const utf8 = (text) => encoder.encode(text);

export const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

export function fromHex(text) {
  if (!/^([0-9a-f]{2})*$/i.test(text)) throw new Error("invalid hex");
  return Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
}

export function concatBytes(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** RFC 8785 canonical JSON. */
export function jcsCanonicalize(val) {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return "[" + val.map(jcsCanonicalize).join(",") + "]";
  const keys = Object.keys(val)
    .filter((k) => val[k] !== undefined)
    .sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + jcsCanonicalize(val[k])).join(",") + "}";
}

// --- Timestamps ---

/** RFC 3339 as nanoseconds since 1970, or null. `Date` stops at milliseconds, the notary does not. */
function instant(text) {
  const m = /^(\d{4})-(\d\d)-(\d\d)[Tt ](\d\d):(\d\d):(\d\d)(?:\.(\d+))?(?:[Zz]|([+-])(\d\d):(\d\d))$/.exec(text);
  if (!m) return null;
  const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number);
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  if (date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day) return null;
  const [offsetHours, offsetMinutes] = [Number(m[9] ?? 0), Number(m[10] ?? 0)];
  if (hour > 23 || minute > 59 || second > 59 || offsetHours > 23 || offsetMinutes > 59) return null;
  const offset = (offsetHours * 3600 + offsetMinutes * 60) * (m[8] === "-" ? -1 : 1);
  const seconds = date.getTime() / 1000 + hour * 3600 + minute * 60 + second - offset;
  return BigInt(seconds) * 1_000_000_000n + BigInt((m[7] ?? "").slice(0, 9).padEnd(9, "0"));
}

function parseTimestamp(text) {
  const at = instant(text);
  if (at === null) throw new Error(`invalid timestamp: ${text}`);
  return at;
}

function writeTimestamp(at) {
  const nanos = ((at % 1_000_000_000n) + 1_000_000_000n) % 1_000_000_000n;
  const date = new Date(Number((at - nanos) / 1_000_000n)).toISOString().replace(".000Z", "");
  let fraction = String(nanos).padStart(9, "0");
  while (fraction.endsWith("000")) fraction = fraction.slice(0, -3);
  return `${date}${fraction && "."}${fraction}Z`;
}

/** The one way the notary writes a point in time; signatures and hashes cover that text. */
export function canonicalTimestamp(text) {
  return writeTimestamp(parseTimestamp(text));
}

// --- Hashes and signatures ---

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}
const hashLeaf = (bytes) => sha256(concatBytes(Uint8Array.of(0), bytes));
const hashNode = (left, right) => sha256(concatBytes(Uint8Array.of(1), left, right));

export async function sha256Prefixed(data) {
  return "sha256:" + toHex(await sha256(typeof data === "string" ? utf8(data) : data));
}

function parseHash(text) {
  if (!/^sha256:[0-9a-fA-F]{64}$/.test(text)) throw new Error(`expected a sha256: hash, got ${text}`);
  return fromHex(text.slice(7));
}

function fromBase64Url(text) {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

/** Whether the owner of `keyId` signed `message` (text or bytes). */
export async function verifySignature(keyId, message, signature) {
  // The last character carries unused bits, which must be zero.
  if (!/^ed25519:[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(keyId)) return false;
  if (!/^ed25519sig:[A-Za-z0-9_-]{85}[AQgw]$/.test(signature)) return false;
  const raw = fromBase64Url(keyId.slice("ed25519:".length));
  const sig = fromBase64Url(signature.slice("ed25519sig:".length));
  const data = typeof message === "string" ? utf8(message) : message;
  try {
    const key = await crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, sig, data);
  } catch (e) {
    // Without Ed25519 nothing can be said about the signature.
    if (e?.name === "NotSupportedError") throw e;
    return false;
  }
}

// --- Merkle proofs (RFC 9162) ---

/** Throws unless the entry with `leafHash` is in the tree of that size and root. */
export async function checkInclusion(leafHash, leafIndex, treeSize, proof, rootHash) {
  if (!Number.isSafeInteger(leafIndex) || !Number.isSafeInteger(treeSize) || leafIndex < 0 || leafIndex >= treeSize) {
    throw new Error("invalid leaf_index or tree_size");
  }
  // BigInt: bitwise operators on numbers stop at 32 bits.
  let fn = BigInt(leafIndex);
  let sn = BigInt(treeSize - 1);
  let r = parseHash(leafHash);
  for (const item of proof) {
    const p = parseHash(item);
    if (sn === 0n) throw new Error("the inclusion proof is too long");
    if ((fn & 1n) === 1n || fn === sn) {
      r = await hashNode(p, r);
      while (fn !== 0n && (fn & 1n) === 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      r = await hashNode(r, p);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  if (sn !== 0n || toHex(r) !== toHex(parseHash(rootHash))) {
    throw new Error("the inclusion proof does not lead to the root of the checkpoint");
  }
}

/** Throws unless the log with the second root continues the one with the first. */
export async function checkConsistency(firstSize, secondSize, firstRoot, secondRoot, proof) {
  if (!Number.isSafeInteger(firstSize) || !Number.isSafeInteger(secondSize) || firstSize <= 0 || firstSize > secondSize) {
    throw new Error("invalid tree sizes");
  }
  const [first, second] = [parseHash(firstRoot), parseHash(secondRoot)];
  if (firstSize === secondSize) {
    if (proof.length || toHex(first) !== toHex(second)) throw new Error("same tree size but different root");
    return;
  }
  let fn = BigInt(firstSize - 1);
  let sn = BigInt(secondSize - 1);
  while ((fn & 1n) === 1n) {
    fn >>= 1n;
    sn >>= 1n;
  }
  const nodes = proof.map(parseHash);
  // A first tree that is a complete subtree is not repeated in the proof.
  let fr = fn === 0n ? first : nodes.shift();
  let sr = fr;
  if (!fr || !nodes.length) throw new Error("the consistency proof is too short");
  for (const p of nodes) {
    if (sn === 0n) throw new Error("the consistency proof is too long");
    if ((fn & 1n) === 1n || fn === sn) {
      fr = await hashNode(p, fr);
      sr = await hashNode(p, sr);
      while (fn !== 0n && (fn & 1n) === 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      sr = await hashNode(sr, p);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  if (sn !== 0n || toHex(fr) !== toHex(first) || toHex(sr) !== toHex(second)) {
    throw new Error("the consistency proof does not match the roots");
  }
}

// --- Commitments and mandates ---

/** Same field rules as the server, so commitment_id matches whatever shape the JSON came in. */
export function normalizeCommitment(c) {
  if (!c || typeof c !== "object") throw new Error("commitment must be a JSON object");
  const out = {
    version: c.version ?? 1,
    kind: c.kind,
    terms_hash: c.terms_hash,
    storage_mode: c.storage_mode ?? "sealed",
    parties: (c.parties || []).map((p) => {
      const must_sign = p.must_sign ?? false;
      if (typeof must_sign !== "boolean") throw new Error("must_sign must be true or false");
      return { key_id: p.key_id, role: p.role, must_sign };
    }),
    prev: c.prev ?? null,
  };
  for (const k of ["evidence_root", "quorum", "valid_until", "meta"]) {
    if (c[k] !== undefined && c[k] !== null) out[k] = c[k];
  }
  if (out.valid_until) out.valid_until = canonicalTimestamp(out.valid_until);
  return out;
}

/** a > b for decimal strings, without rounding. */
function decimalAbove(a, b) {
  const parts = [a, b].map((v) => {
    const m = /^(\d+)(?:\.(\d+))?$/.exec(String(v));
    if (!m) throw new Error(`not a decimal number: ${v}`);
    return [m[1], m[2] || ""];
  });
  const scale = Math.max(...parts.map((p) => p[1].length));
  const [x, y] = parts.map((p) => BigInt(p[0] + p[1].padEnd(scale, "0")));
  return x > y;
}

/** Parties whose signature is still needed before the commitment is in force. */
export function missingSignatures(commitment, signed) {
  const open = commitment.parties.filter((p) => !signed.includes(p.key_id));
  const count = commitment.parties.length - open.length;
  let needed = null;
  if (commitment.kind === "multilateral" && commitment.quorum !== undefined) needed = Math.max(commitment.quorum, 1);
  else if (!commitment.parties.some((p) => p.must_sign)) needed = 1;
  if (needed !== null) return count >= needed ? [] : open.map((p) => p.key_id);
  return open.filter((p) => p.must_sign).map((p) => p.key_id);
}

/** The mandate is what its principal signed, and what its agent accepted if it says so. */
export async function mandateIsGenuine(m) {
  const { mandate_id, signature, agent_signature, ...payload } = m;
  return (
    (await sha256Prefixed(jcsCanonicalize(payload))) === mandate_id &&
    (await verifySignature(m.principal, `NOTARY-v1/mandate\0${mandate_id}`, signature)) &&
    (!agent_signature || (await verifySignature(m.agent, `NOTARY-v1/mandate-accept\0${mandate_id}`, agent_signature)))
  );
}

function mandateScopeProblem(m, commitment, signedAt) {
  const at = parseTimestamp(signedAt);
  if (at < parseTimestamp(m.valid_from) || at > parseTimestamp(m.valid_until)) return `it was not valid at ${signedAt}`;
  if (!m.scope.kinds.includes(commitment.kind)) return `it does not cover the kind "${commitment.kind}"`;
  const schema = commitment.meta?.schema;
  if (m.scope.schemas && !m.scope.schemas.includes(schema)) return `it does not cover the schema "${schema}"`;
  const allowed = m.limits?.counterparties;
  if (Array.isArray(allowed)) {
    const other = commitment.parties.find(
      (p) => p.key_id !== m.agent && p.key_id !== m.principal && !allowed.includes(p.key_id),
    );
    if (other) return `it does not allow the counterparty ${other.key_id}`;
  }
  return null;
}

/**
 * Who stands behind one signature record: the key that must have signed, the mandates of which at
 * least one must be genuine, and what cannot be proven.
 */
function signatureAuthority(record, commitment, mandates) {
  const agent = record.party_key_id;
  if (!commitment.parties.some((p) => p.key_id === agent)) {
    throw new Error(`signature from a key that is not a party: ${agent}`);
  }
  if (record.signed_by === "human" && !record.principal) return { signer: agent, warnings: [] };
  if (record.signed_by === "human") {
    const linked = mandates.filter(
      (m) =>
        m.principal === record.principal &&
        m.agent === agent &&
        m.agent_signature &&
        (!record.mandate_id || record.mandate_id === m.mandate_id) &&
        !mandateScopeProblem(m, commitment, record.signed_at),
    );
    if (!linked.length) {
      throw new Error(
        `${record.principal} signed for the agent ${agent}: add the mandate that links them, accepted by the agent`,
      );
    }
    return { signer: record.principal, mandates: linked, warnings: [] };
  }
  if (record.signed_by !== "agent" || !record.mandate_id) throw new Error("agent signature without mandate_id");
  const m = mandates.find((x) => x.mandate_id === record.mandate_id);
  if (!m) throw new Error(`the agent ${agent} signed under mandate ${record.mandate_id}: add that mandate to check it`);
  if (m.agent !== agent) throw new Error("the mandate belongs to a different agent");
  if (record.principal && record.principal !== m.principal) {
    throw new Error("signature principal differs from mandate principal");
  }
  const problem = mandateScopeProblem(m, commitment, record.signed_at);
  if (problem) throw new Error(`mandate ${m.mandate_id}: ${problem}`);
  const warnings = [];
  if (!m.agent_signature) warnings.push(`mandate ${m.mandate_id} carries no acceptance by its agent`);
  const max = m.limits?.max_amount;
  const above = m.confirm?.above;
  const amount = commitment.meta?.amount;
  if ((max || above) && !amount) {
    warnings.push(
      `the commitment carries no meta.amount: the money limits of mandate ${m.mandate_id} cannot be checked`,
    );
  } else if (max || above) {
    if (typeof amount.value !== "string") throw new Error("meta.amount.value must be a string");
    const exceeds = (limit) => amount.currency !== limit.currency || decimalAbove(amount.value, limit.value);
    if (max && exceeds(max)) throw new Error(`the amount exceeds mandate ${m.mandate_id}`);
    if (above && exceeds(above)) {
      throw new Error(`the amount is above confirm.above of mandate ${m.mandate_id} and the principal did not sign`);
    }
  }
  return { signer: agent, mandates: [m], warnings };
}

// --- Receipts ---

/** Checks a checkpoint against the published keys of the notary and returns its signed text. */
export async function verifyCheckpoint(cp, publicKeys) {
  const key = publicKeys.find((k) => k.notary_key_id === cp.notary_key_id);
  if (!key) throw new Error(`notary key ${cp.notary_key_id} not found in the pinned public_keys of the notary`);
  if (key.rotated_at != null && parseTimestamp(cp.timestamp) > parseTimestamp(key.rotated_at)) {
    throw new Error(`the checkpoint was signed by a notary key retired at ${key.rotated_at}`);
  }
  const text = jcsCanonicalize({
    version: cp.version ?? 1,
    notary_id: cp.notary_id,
    notary_key_id: cp.notary_key_id,
    tree_size: cp.tree_size,
    root_hash: cp.root_hash,
    timestamp: cp.timestamp,
  });
  if (!(await verifySignature(key.pubkey, `NOTARY-v1/checkpoint\0${text}`, cp.signature))) {
    throw new Error("the signature of the checkpoint is invalid");
  }
  return text;
}

/**
 * The logged entry must be about this commitment and say what the receipt claims. Otherwise any
 * valid entry of the log could pass as proof of an unrelated commitment.
 */
async function checkLeaf(receipt, commitment, cid) {
  const e = receipt.leaf_payload || {};
  const events = {
    commitment_created: "created",
    signature_added: "signed",
    commitment_activated: "activated",
    commitment_amended: "amended",
    event_recorded: e.event_type,
  };
  if (!Object.hasOwn(events, e.entry_type)) throw new Error("the log entry is not about a commitment");
  if (e.commitment_id !== cid) throw new Error("the log entry is about a different commitment");
  if (receipt.event !== events[e.entry_type]) {
    throw new Error(`the receipt says "${receipt.event}" but the log entry says "${events[e.entry_type]}"`);
  }
  if (
    e.entry_type === "commitment_created" &&
    jcsCanonicalize(normalizeCommitment(e.commitment)) !== jcsCanonicalize(commitment)
  ) {
    throw new Error("the logged commitment differs from the given one");
  }
  if (
    e.entry_type === "signature_added" &&
    !(receipt.signatures || []).some((s) => s.party_key_id === e.party_key_id && s.signature === e.signature)
  ) {
    throw new Error("the logged signature is missing from the receipt");
  }
  if (e.entry_type === "event_recorded") {
    if (!commitment.parties.some((p) => p.key_id === e.actor_key_id)) {
      throw new Error("the logged event was not recorded by a party");
    }
    const message = `NOTARY-v1/event\0${cid}\0${e.event_type}\0${e.payload_hash || ""}`;
    if (!(await verifySignature(e.actor_key_id, message, e.signature))) {
      throw new Error("the signature of the logged event is invalid");
    }
  }
  const leafHash = "sha256:" + toHex(await hashLeaf(utf8(jcsCanonicalize(e))));
  if (receipt.leaf_hash !== leafHash) throw new Error("leaf_hash does not match the log entry");
}

async function verifyDisclosure(d, evidenceRoot) {
  if (!evidenceRoot) throw new Error("disclosure given but the commitment has no evidence_root");
  if (d.evidence_root !== evidenceRoot) throw new Error("disclosure is for a different evidence_root");
  const leafHash = "sha256:" + toHex(await hashLeaf(utf8(jcsCanonicalize(d.leaf))));
  if (leafHash !== d.leaf_hash) throw new Error("the disclosed item does not match its leaf_hash");
  await checkInclusion(d.leaf_hash, d.leaf_index, d.tree_size, d.inclusion_proof || [], evidenceRoot);
}

async function verifyTerms(proof, termsHash) {
  if (!proof.salt || proof.terms === undefined) throw new Error("terms_proof must contain 'terms' and 'salt'");
  const salt = fromHex(proof.salt);
  if (salt.length !== 16) throw new Error("terms_proof.salt must be 16 bytes (32 hex chars)");
  if ((await sha256Prefixed(concatBytes(salt, utf8(jcsCanonicalize(proof.terms))))) !== termsHash) {
    throw new Error("terms_proof does not match terms_hash of the commitment");
  }
}

async function verifyWitnesses(cp, cpText, trusted, required) {
  const verified = [];
  for (const cosig of cp.witness_cosignatures || []) {
    const witness = trusted.find((w) => (w.active ?? true) === true && w.witness_id === cosig.witness_id);
    if (!witness) continue;
    if (witness.pubkey !== cosig.witness_key_id) {
      throw new Error(
        `witness key mismatch for '${cosig.witness_id}': receipt has '${cosig.witness_key_id}', trusted '${witness.pubkey}'`,
      );
    }
    const at = parseTimestamp(cosig.timestamp);
    const micros = writeTimestamp(at - (((at % 1000n) + 1000n) % 1000n));
    const messages = [
      `NOTARY-v1/witness\0${cpText}\0${micros}`,
      `NOTARY-v1/federation\0${cpText}`,
      `NOTARY-v1/witness\0${cpText}`,
    ];
    const checks = await Promise.all(messages.map((m) => verifySignature(witness.pubkey, m, cosig.signature)));
    if (!checks.includes(true)) throw new Error(`invalid witness cosignature from '${cosig.witness_id}'`);
    if (!verified.includes(cosig.witness_id)) verified.push(cosig.witness_id);
  }
  if (verified.length < required) {
    throw new Error(`witness quorum not met: verified ${verified.length}, required ${required}`);
  }
  return verified;
}

/**
 * Verify a receipt offline. Throws when anything is missing or wrong.
 *
 * `publicKeys` are the `public_keys` of the notary's `/.well-known/notary`, kept from a time you
 * trust: the key named inside a receipt proves nothing. `mandates` are needed when an agent signed.
 * `warnings` of the report are what a receipt cannot prove; read them before relying on it.
 */
export async function verifyReceipt({
  receipt,
  commitment: given,
  publicKeys,
  mandates = [],
  allowIncomplete = false,
  disclosure,
  termsProof,
  witnesses = [],
  minWitnesses = witnesses.length > 0 ? 1 : 0,
}) {
  const commitment = normalizeCommitment(given);
  const cid = await sha256Prefixed(jcsCanonicalize(commitment));
  if (receipt.commitment_id !== cid) {
    throw new Error(`commitment_id mismatch: receipt=${receipt.commitment_id}, computed=${cid}`);
  }

  await checkLeaf(receipt, commitment, cid);
  const cp = receipt.checkpoint;
  await checkInclusion(receipt.leaf_hash, receipt.leaf_index, cp.tree_size, receipt.inclusion_proof || [], cp.root_hash);
  const cpText = await verifyCheckpoint(cp, publicKeys);

  const partiesHash = await sha256Prefixed(jcsCanonicalize(commitment.parties));
  const signed = `NOTARY-v1/commit\0${cid}${commitment.terms_hash}${partiesHash}`;
  const verifiedParties = [];
  const warnings = [];
  for (const s of receipt.signatures || []) {
    const authority = signatureAuthority(s, commitment, mandates);
    if (authority.mandates) {
      const genuine = await Promise.all(authority.mandates.map(mandateIsGenuine));
      if (!genuine.includes(true)) throw new Error(`the mandate behind the signature of ${s.party_key_id} is not genuine`);
    }
    if (!(await verifySignature(authority.signer, signed, s.signature))) {
      throw new Error(`the signature of ${s.party_key_id} is invalid`);
    }
    warnings.push(...authority.warnings);
    if (!verifiedParties.includes(s.party_key_id)) verifiedParties.push(s.party_key_id);
  }
  const missing = missingSignatures(commitment, verifiedParties);
  if (missing.length && !allowIncomplete) {
    throw new Error(`the commitment is not fully signed: no signature from ${missing.join(", ")}`);
  }

  if (disclosure) await verifyDisclosure(disclosure, commitment.evidence_root);
  if (termsProof) await verifyTerms(termsProof, commitment.terms_hash);
  const verifiedWitnesses =
    witnesses.length || minWitnesses ? await verifyWitnesses(cp, cpText, witnesses, minWitnesses) : [];

  return {
    commitment_id: cid,
    event: receipt.event,
    fully_signed: missing.length === 0,
    notary_id: cp.notary_id,
    notary_key_id: cp.notary_key_id,
    tree_size: cp.tree_size,
    leaf_index: receipt.leaf_index,
    verified_parties: verifiedParties,
    missing_signatures: missing,
    verified_witnesses: verifiedWitnesses,
    disclosure_verified: Boolean(disclosure),
    terms_verified: Boolean(termsProof),
    warnings,
  };
}
