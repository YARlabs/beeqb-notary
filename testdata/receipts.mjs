// Writes receipts.json: what every verifier (Rust, MCP and console, TypeScript, Python, Dart)
// must accept or refuse. Keys and times are fixed, so the output changes only with this file.
//
//     node testdata/receipts.mjs
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";

import {
  computeCommitmentId,
  computePartiesHash,
  computeTermsHash,
  ed25519KeyFromSeedHex,
  hashLeaf,
  hashNode,
  jcsCanonicalize,
  sha256Prefixed,
  signCommitment,
  signDomain,
  signEvent,
  signMandateAcceptance,
} from "../mcp/notary-mcp/src/crypto.mjs";

const key = (name) => ed25519KeyFromSeedHex(createHash("sha256").update(`test key of ${name}`).digest("hex"));
const [notary, other, principal, agent, alice, bob, carol, w1, w2] =
  ["notary", "other", "principal", "agent", "alice", "bob", "carol", "w1", "w2"].map(key);

const NOW = "2026-12-19T08:00:00.123456Z";
const HEX_SALT = "07".repeat(16);
const TERMS = { deal: "Договор 🚗", "\ufb33": 1, "\u{1f600}": 2, rate: 1.5e-7, total: 100 };

const hex = (h) => "sha256:" + h.toString("hex");
const jsonLeaf = (value) => hashLeaf(Buffer.from(jcsCanonicalize(value), "utf8"));

/** Root of `leaves` and the path of one of them, straight from the definition in RFC 9162. */
function tree(leaves, index) {
  if (leaves.length === 1) return { root: leaves[0], path: [] };
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  const [left, right] = [tree(leaves.slice(0, k), index), tree(leaves.slice(k), index - k)];
  const path = index < k ? [...left.path, right.root] : [...right.path, left.root];
  return { root: hashNode(left.root, right.root), path: index >= 0 && index < leaves.length ? path : [] };
}
function inTree(leaf, size, index) {
  const leaves = Array.from({ length: size }, (_, i) => (i === index ? leaf : jsonLeaf(`filler ${i}`)));
  const { root, path } = tree(leaves, index);
  return { root: hex(root), path: path.map(hex) };
}

function commitmentOf(parties, extra = {}) {
  return {
    version: 1,
    kind: "bilateral",
    terms_hash: computeTermsHash(Buffer.from(HEX_SALT, "hex"), TERMS),
    storage_mode: "sealed",
    parties: parties.map((k, i) => ({ key_id: k.keyId, role: `party_${i}`, must_sign: true })),
    prev: null,
    ...extra,
  };
}

function signatureOf(commitment, party, { by = party, ...extra } = {}) {
  const cid = computeCommitmentId(commitment);
  return {
    party_key_id: party.keyId,
    signed_by: "human",
    signature: signCommitment(by.privObj, cid, commitment.terms_hash, computePartiesHash(commitment.parties)),
    identity_level: "L0",
    signed_at: NOW,
    ...extra,
  };
}

function receiptOf(commitment, signatures, options = {}) {
  const { leaf = {}, event = "activated", size = 7, index = 4, signer = notary, cosign = () => [] } = options;
  const cid = computeCommitmentId(commitment);
  const leaf_payload = { entry_type: "commitment_activated", version: 1, commitment_id: cid, timestamp: NOW, ...leaf };
  const { root, path } = inTree(jsonLeaf(leaf_payload), size, index);
  const checkpoint = {
    version: 1,
    notary_id: "notary.test",
    notary_key_id: notary.keyId,
    tree_size: size,
    root_hash: root,
    timestamp: NOW,
  };
  const text = jcsCanonicalize(checkpoint);
  return {
    version: 1,
    notary_id: "notary.test",
    notary_key_id: notary.keyId,
    commitment_id: cid,
    event,
    leaf_index: index,
    leaf_hash: hex(jsonLeaf(leaf_payload)),
    leaf_payload,
    inclusion_proof: path,
    checkpoint: {
      ...checkpoint,
      signature: signDomain(signer.privObj, `NOTARY-v1/checkpoint\0${text}`),
      witness_cosignatures: cosign(text),
      timestamp_anchors: [],
    },
    signatures,
    witness_cosignatures: [],
    timestamp_anchors: [],
  };
}

function mandateOf(change = {}, { by = principal, acceptedBy = agent } = {}) {
  const payload = {
    version: 1,
    principal: principal.keyId,
    agent: agent.keyId,
    scope: { kinds: ["bilateral"] },
    limits: { max_amount: { currency: "EUR", value: "400.10" } },
    confirm: { above: { currency: "EUR", value: "150" } },
    valid_from: "2026-01-01T00:00:00Z",
    valid_until: "2027-01-01T00:00:00Z",
    ...change,
  };
  const mandate_id = sha256Prefixed(jcsCanonicalize(payload));
  return {
    ...payload,
    mandate_id,
    signature: signDomain(by.privObj, `NOTARY-v1/mandate\0${mandate_id}`),
    ...(acceptedBy ? { agent_signature: signMandateAcceptance(acceptedBy.privObj, mandate_id) } : {}),
  };
}

const public_keys = [
  { notary_key_id: notary.keyId, pubkey: notary.keyId, active: true, valid_from: "2026-01-01T00:00:00Z", rotated_at: null },
];
const cases = [];
/** `refused` is a part of the message of the JavaScript, Python and Dart verifiers. */
const refuse = (name, refused, input) => cases.push({ name, refused, input: { public_keys, ...input } });
const accept = (name, input, expected = {}) =>
  cases.push({
    name,
    accepted: {
      fully_signed: true,
      verified_parties: input.commitment.parties.map((p) => p.key_id),
      missing_signatures: [],
      verified_witnesses: [],
      warnings: 0,
      ...expected,
    },
    input: { public_keys, ...input },
  });
/** The same input with one thing changed after everything was signed. */
const altered = (input, change) => {
  const copy = structuredClone(input);
  change(copy);
  return copy;
};

// --- Two people ---
const commitment = commitmentOf([alice, bob]);
const both = [signatureOf(commitment, alice), signatureOf(commitment, bob)];
const plain = { commitment, receipt: receiptOf(commitment, both) };
accept("two people signed", plain);
for (const [size, index] of [[1, 0], [2, 1], [3, 2], [8, 0], [8, 7], [13, 12], [100, 63]]) {
  accept(`entry ${index} of ${size}`, { commitment, receipt: receiptOf(commitment, both, { size, index }) });
}
{
  const { version, prev, storage_mode, ...short } = commitment;
  accept("fields with a default may be left out of the commitment", { ...plain, commitment: short });
}
const until = commitmentOf([alice, bob], { valid_until: "2027-01-01T00:00:00Z", quorum: null });
const untilReceipt = receiptOf(until, [signatureOf(until, alice), signatureOf(until, bob)]);
accept("a time may be written in another way", {
  commitment: { ...until, valid_until: "2027-01-01T03:00:00.000+03:00" },
  receipt: untilReceipt,
});

refuse("must_sign that is only like true", "must_sign", altered(plain, (i) => (i.commitment.parties[0].must_sign = "yes")));
refuse("another commitment", "commitment_id mismatch", altered(plain, (i) => (i.commitment.parties[0].role = "owner")));
refuse("a leaf of another commitment", "different commitment", {
  commitment,
  receipt: receiptOf(commitment, both, { leaf: { commitment_id: "sha256:" + "0".repeat(64) } }),
});
refuse("a leaf that is not about a commitment", "not about a commitment", {
  commitment,
  receipt: receiptOf(commitment, both, {
    leaf: { entry_type: "key_registered", key_id: bob.keyId, pubkey: bob.keyId, enc_pubkey: null, identity_level: "L0", attested_by: null },
  }),
});
refuse("an event that the log does not hold", "but the log entry says", {
  commitment,
  receipt: receiptOf(commitment, both, { event: "fulfilled" }),
});
refuse("a changed leaf_hash", "leaf_hash does not match", altered(plain, (i) => (i.receipt.leaf_hash = "sha256:" + "1".repeat(64))));
refuse("a changed leaf", "leaf_hash does not match", altered(plain, (i) => (i.receipt.leaf_payload.timestamp = "2020-01-01T00:00:00Z")));
refuse("a changed inclusion proof", "inclusion proof", altered(plain, (i) => (i.receipt.inclusion_proof[0] = "sha256:" + "2".repeat(64))));
refuse("a proof that is too short", "inclusion proof", altered(plain, (i) => i.receipt.inclusion_proof.pop()));
refuse("a proof that is too long", "inclusion proof", altered(plain, (i) => i.receipt.inclusion_proof.push("sha256:" + "3".repeat(64))));
refuse("another leaf_index", "inclusion proof", altered(plain, (i) => (i.receipt.leaf_index = 5)));
refuse("a leaf_index outside of the tree", "invalid leaf_index", altered(plain, (i) => (i.receipt.leaf_index = 7)));
refuse("a checkpoint with another time", "signature of the checkpoint", altered(plain, (i) => (i.receipt.checkpoint.timestamp = "2026-12-19T08:00:00.123457Z")));
refuse("a checkpoint signed by somebody else", "signature of the checkpoint", {
  commitment,
  receipt: receiptOf(commitment, both, { signer: other }),
});
refuse("a notary that is not the pinned one", "not found in the pinned", {
  ...plain,
  public_keys: [{ ...public_keys[0], notary_key_id: other.keyId, pubkey: other.keyId }],
});
accept("a notary key retired later, by a microsecond", {
  ...plain,
  public_keys: [{ ...public_keys[0], active: false, rotated_at: "2026-12-19T08:00:00.123457Z" }],
});
refuse("a notary key retired before, by a microsecond", "retired", {
  ...plain,
  public_keys: [{ ...public_keys[0], active: false, rotated_at: "2026-12-19T08:00:00.123455Z" }],
});

// --- Who signed ---
const half = { commitment, receipt: receiptOf(commitment, both.slice(1)) };
refuse("one of two signed", "not fully signed", half);
refuse("nobody signed", "not fully signed", { commitment, receipt: receiptOf(commitment, []) });
refuse("one signed twice", "not fully signed", { commitment, receipt: receiptOf(commitment, [both[0], both[0]]) });
accept("one of two signed, and that is allowed", { ...half, allow_incomplete: true }, {
  fully_signed: false,
  verified_parties: [bob.keyId],
  missing_signatures: [alice.keyId],
});
refuse("a signature of somebody else", "signature of", {
  commitment,
  receipt: receiptOf(commitment, [both[0], signatureOf(commitment, bob, { by: other })]),
});
refuse("a signature with unused bits set", "signature of", altered(plain, (i) => {
  // The same bytes for a decoder that does not look at the last bits.
  const s = i.receipt.signatures[0];
  const last = { A: "B", Q: "R", g: "h", w: "x" }[s.signature.at(-1)];
  s.signature = s.signature.slice(0, -1) + last;
}));
refuse("a signature of a stranger", "not a party", {
  commitment,
  receipt: receiptOf(commitment, [...both, signatureOf(commitment, carol)]),
});
const three = commitmentOf([alice, bob, carol], { kind: "multilateral", quorum: 2 });
accept("two of three are a quorum", {
  commitment: three,
  receipt: receiptOf(three, [signatureOf(three, alice), signatureOf(three, carol)]),
}, { verified_parties: [alice.keyId, carol.keyId] });
refuse("one of three is not a quorum", "not fully signed", {
  commitment: three,
  receipt: receiptOf(three, [signatureOf(three, alice)]),
});
const optional = commitmentOf([alice, bob]);
optional.parties.forEach((p) => (p.must_sign = false));
accept("any one signs when nobody has to", {
  commitment: optional,
  receipt: receiptOf(optional, [signatureOf(optional, bob)]),
}, { verified_parties: [bob.keyId] });
refuse("somebody signs even when nobody has to", "not fully signed", {
  commitment: optional,
  receipt: receiptOf(optional, []),
});

// --- Other entries of the log ---
const cid = computeCommitmentId(commitment);
const created = { entry_type: "commitment_created", commitment, parties_hash: computePartiesHash(commitment.parties) };
accept("a receipt of the creation", { commitment, receipt: receiptOf(commitment, both, { event: "created", leaf: created }) });
refuse("the creation of something else under the same ID", "differs from the given one", {
  commitment,
  receipt: receiptOf(commitment, both, { event: "created", leaf: { ...created, commitment: three } }),
});
const signed = (s) => ({
  entry_type: "signature_added", party_key_id: s.party_key_id, signed_by: "human",
  mandate_id: null, principal: null, signature: s.signature,
});
accept("a receipt of a signature", { commitment, receipt: receiptOf(commitment, both, { event: "signed", leaf: signed(both[1]) }) });
refuse("a logged signature that is not in the receipt", "missing from the receipt", {
  commitment,
  allow_incomplete: true,
  receipt: receiptOf(commitment, [both[0]], { event: "signed", leaf: signed(both[1]) }),
});
const recorded = (actor, by, payload_hash = null) => ({
  entry_type: "event_recorded", event_type: "disputed", actor_key_id: actor.keyId, payload_hash,
  signature: signEvent(by.privObj, cid, "disputed", payload_hash ?? ""),
});
const disputed = (leaf) => ({ commitment, receipt: receiptOf(commitment, both, { event: "disputed", leaf }) });
accept("a recorded event", disputed(recorded(bob, bob)));
accept("a recorded event with a payload", disputed(recorded(bob, bob, "sha256:" + "4".repeat(64))));
refuse("an event signed by somebody else", "logged event is invalid", disputed(recorded(bob, alice)));
refuse("an event of a stranger", "not recorded by a party", disputed(recorded(carol, carol)));

// --- Mandates ---
const deal = (value, extra) => commitmentOf([agent, bob], { meta: { ...(value ? { amount: { currency: "EUR", value } } : {}), ...extra } });
function byAgent(value, mandate = mandateOf(), { meta, record, mandates = [mandate] } = {}) {
  const c = deal(value, meta);
  const mine = signatureOf(c, agent, { signed_by: "agent", mandate_id: mandate.mandate_id, principal: principal.keyId, ...record });
  return { commitment: c, receipt: receiptOf(c, [mine, signatureOf(c, bob)]), mandates };
}
accept("an agent within its mandate", byAgent("150.00"));
accept("an agent without an amount to check", byAgent(null), { warnings: 1 });
accept("a mandate without acceptance", byAgent("10", mandateOf({}, { acceptedBy: null })), { warnings: 1 });
accept("a mandate without money limits", byAgent(null, mandateOf({ limits: {}, confirm: {} })));
accept("the last moment of a mandate", byAgent("10", mandateOf({ valid_until: NOW })));
accept("a schema and a counterparty that the mandate names", byAgent("10", mandateOf({
  scope: { kinds: ["bilateral"], schemas: ["order/1"] },
  limits: { counterparties: [bob.keyId] },
}), { meta: { schema: "order/1" } }));
refuse("above the threshold of the principal", "confirm.above", byAgent("150.01"));
refuse("above the limit", "exceeds", byAgent("400.11"));
refuse("above the limit by the last digit of a long number", "exceeds", byAgent(
  "9007199254740993.01",
  mandateOf({ limits: { max_amount: { currency: "EUR", value: "9007199254740993" } }, confirm: {} }),
));
refuse("another currency", "exceeds", byAgent("10", mandateOf({ limits: { max_amount: { currency: "USD", value: "400" } } })));
refuse("a mandate that is not given", "add that mandate", byAgent("10", mandateOf(), { mandates: [] }));
refuse("a mandate that ended a microsecond before", "not valid", byAgent("10", mandateOf({ valid_until: "2026-12-19T08:00:00.123455Z" })));
refuse("a mandate that has not begun", "not valid", byAgent("10", mandateOf({ valid_from: "2026-12-20T00:00:00Z" })));
refuse("a mandate for another kind", "kind", byAgent("10", mandateOf({ scope: { kinds: ["purchase"] } })));
refuse("a mandate for another schema", "schema", byAgent("10", mandateOf({ scope: { kinds: ["bilateral"], schemas: ["order/1"] } })));
refuse("a counterparty that the mandate does not name", "counterparty", byAgent("10", mandateOf({ limits: { counterparties: [carol.keyId] } })));
refuse("a mandate signed by somebody else", "not genuine", byAgent("10", mandateOf({}, { by: other })));
refuse("a mandate accepted by somebody else", "not genuine", byAgent("10", mandateOf({}, { acceptedBy: other })));
refuse("a mandate with a raised limit", "not genuine", altered(byAgent("10"), (i) => (i.mandates[0].limits.max_amount.value = "9000")));
refuse("a mandate of another agent", "different agent", byAgent("10", mandateOf({ agent: carol.keyId }, { acceptedBy: carol })));
refuse("a signature that names another principal", "principal differs", byAgent("10", mandateOf(), { record: { principal: carol.keyId } }));
refuse("an agent without a mandate", "without mandate_id", byAgent("10", mandateOf(), { record: { mandate_id: null } }));

function byPrincipal(mandates, record = {}) {
  const c = deal("300");
  const mine = signatureOf(c, agent, { by: principal, principal: principal.keyId, ...record });
  return { commitment: c, receipt: receiptOf(c, [mine, signatureOf(c, bob)]), mandates };
}
accept("the principal signs for the agent above the threshold", byPrincipal([mandateOf()]));
refuse("the principal without a mandate", "add the mandate", byPrincipal([]));
refuse("a principal that the agent did not accept", "accepted by the agent", byPrincipal([mandateOf({}, { acceptedBy: null })]));
refuse("a principal with a forged acceptance", "not genuine", byPrincipal([mandateOf({}, { acceptedBy: other })]));
refuse("a principal with another mandate than the one named", "add the mandate", byPrincipal([mandateOf()], { mandate_id: "sha256:" + "5".repeat(64) }));

// --- Witnesses ---
const cosignature = (id, by, message, timestamp = NOW) => ({
  witness_id: id, witness_key_id: by.keyId, timestamp, signature: signDomain(by.privObj, message),
});
const at = (time) => (id, by) => (text) => cosignature(id, by, `NOTARY-v1/witness\0${text}\0${time}`, time);
const witnessed = (...makers) => ({
  commitment,
  receipt: receiptOf(commitment, both, { cosign: (text) => makers.map((make) => make(text)) }),
});
const trust = (...list) => ({ witnesses: list.map(([witness_id, k, active = true]) => ({ witness_id, pubkey: k.keyId, active })) });
const [one, two] = [at(NOW)("w1", w1), at(NOW)("w2", w2)];
accept("a trusted witness", { ...witnessed(one, two), ...trust(["w1", w1]) }, { verified_witnesses: ["w1"] });
accept("two trusted witnesses", { ...witnessed(one, two), ...trust(["w1", w1], ["w2", w2]), min_witnesses: 2 }, { verified_witnesses: ["w1", "w2"] });
accept("a witness whose clock shows whole milliseconds", {
  ...witnessed(at("2026-12-19T08:00:05.120Z")("w1", w1)),
  ...trust(["w1", w1]),
}, { verified_witnesses: ["w1"] });
accept("a peer notary as the witness", {
  ...witnessed((text) => cosignature("n2", w2, `NOTARY-v1/federation\0${text}`)),
  ...trust(["n2", w2]),
}, { verified_witnesses: ["n2"] });
accept("a signature of an old witness, without a time", {
  ...witnessed((text) => cosignature("w1", w1, `NOTARY-v1/witness\0${text}`)),
  ...trust(["w1", w1]),
}, { verified_witnesses: ["w1"] });
refuse("no witness that is trusted", "quorum", { ...witnessed(two), ...trust(["w1", w1]) });
refuse("a witness that is not active", "quorum", { ...witnessed(one), ...trust(["w1", w1, false]) });
refuse("one witness twice", "quorum", { ...witnessed(one, one), ...trust(["w1", w1], ["w2", w2]), min_witnesses: 2 });
refuse("a witness with another key", "key mismatch", { ...witnessed(at(NOW)("w1", other)), ...trust(["w1", w1]) });
refuse("a witness signature with another time", "invalid witness", {
  ...altered(witnessed(one), (i) => (i.receipt.checkpoint.witness_cosignatures[0].timestamp = "2026-12-19T09:00:00Z")),
  ...trust(["w1", w1]),
});

// --- Terms and evidence ---
accept("the terms", { ...plain, terms_proof: { terms: TERMS, salt: HEX_SALT } });
refuse("other terms", "terms_proof does not match", { ...plain, terms_proof: { terms: { ...TERMS, total: 101 }, salt: HEX_SALT } });
refuse("a short salt", "16 bytes", { ...plain, terms_proof: { terms: TERMS, salt: "07" } });
const item = { kind: "attachment", index: 0, value: { name: "photo.jpg", size: 12.5 } };
const evidence = inTree(jsonLeaf(item), 5, 3);
const withEvidence = commitmentOf([alice, bob], { evidence_root: evidence.root });
const disclosure = { evidence_root: evidence.root, tree_size: 5, leaf_index: 3, leaf_hash: hex(jsonLeaf(item)), leaf: item, inclusion_proof: evidence.path };
const disclosed = {
  commitment: withEvidence,
  receipt: receiptOf(withEvidence, [signatureOf(withEvidence, alice), signatureOf(withEvidence, bob)]),
  disclosure,
};
accept("a disclosed item", disclosed);
refuse("a changed item", "leaf_hash", altered(disclosed, (i) => (i.disclosure.leaf.value.name = "other.jpg")));
refuse("an item of another bundle", "different evidence_root", altered(disclosed, (i) => (i.disclosure.evidence_root = "sha256:" + "6".repeat(64))));
refuse("an item at another place", "inclusion proof", altered(disclosed, (i) => (i.disclosure.leaf_index = 2)));
refuse("an item without an evidence_root", "no evidence_root", { ...plain, disclosure });

const text = JSON.stringify({ comment: "Written by receipts.mjs", cases }, null, 1);
writeFileSync(new URL("receipts.json", import.meta.url), text + "\n");
console.log(`${cases.length} cases, ${text.length} bytes`);
