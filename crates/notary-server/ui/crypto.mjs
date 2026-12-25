// Encrypted keys and evidence in the browser: what WebCrypto lacks (ChaCha20-Poly1305, scrypt),
// HPKE, and the 2-of-3 shares of escrowed evidence. The formats are those of
// notary-core/src/{passphrase,envelope}.rs; the vectors in testdata/ check them.
import { concatBytes, jcsCanonicalize, toHex } from "./verify.mjs";

const utf8 = (text) => new TextEncoder().encode(text);
const view = (bytes) => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
const random = (length) => crypto.getRandomValues(new Uint8Array(length));

// --- Base64 ---

export function toBase64(bytes) {
  let text = "";
  for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(text);
}
/** Standard or URL-safe alphabet, with or without padding. */
export function fromBase64(text) {
  return Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
}
export const toBase64Url = (bytes) => toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

// --- ChaCha20-Poly1305 (RFC 8439) ---

const rotl = (x, n) => (x << n) | (x >>> (32 - n));

/** The key stream block of `state` into `out`. */
function chachaBlock(state, out) {
  const x = Uint32Array.from(state);
  const quarter = (a, b, c, d) => {
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16);
    x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12);
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8);
    x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
  };
  for (let i = 0; i < 10; i++) {
    quarter(0, 4, 8, 12); quarter(1, 5, 9, 13); quarter(2, 6, 10, 14); quarter(3, 7, 11, 15);
    quarter(0, 5, 10, 15); quarter(1, 6, 11, 12); quarter(2, 7, 8, 13); quarter(3, 4, 9, 14);
  }
  for (let i = 0; i < 16; i++) out.setUint32(i * 4, x[i] + state[i], true);
}

function chacha20(key, nonce, counter, data) {
  const [k, n] = [view(key), view(nonce)];
  const state = new Uint32Array([
    0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
    ...Array.from({ length: 8 }, (_, i) => k.getUint32(i * 4, true)),
    counter,
    ...Array.from({ length: 3 }, (_, i) => n.getUint32(i * 4, true)),
  ]);
  const out = new Uint8Array(data.length);
  const block = new Uint8Array(64);
  const blockView = view(block);
  for (let at = 0; at < data.length; at += 64, state[12]++) {
    chachaBlock(state, blockView);
    const end = Math.min(64, data.length - at);
    for (let i = 0; i < end; i++) out[at + i] = data[at + i] ^ block[i];
  }
  return out;
}

function poly1305(key, message) {
  const number = (bytes) => BigInt("0x" + (toHex(Uint8Array.from(bytes).reverse()) || "0"));
  const p = (1n << 130n) - 5n;
  const r = number(key.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  let sum = 0n;
  const words = view(message);
  for (let at = 0; at < message.length; at += 16) {
    const size = Math.min(16, message.length - at);
    const block = size === 16
      ? (words.getBigUint64(at + 8, true) << 64n) | words.getBigUint64(at, true)
      : number(message.subarray(at, at + size));
    sum = ((sum + block + (1n << BigInt(size * 8))) * r) % p;
  }
  const tag = new Uint8Array(16);
  const value = sum + number(key.subarray(16, 32));
  view(tag).setBigUint64(0, BigInt.asUintN(64, value), true);
  view(tag).setBigUint64(8, BigInt.asUintN(64, value >> 64n), true);
  return tag;
}

function authenticate(key, nonce, aad, ciphertext) {
  const pad = (bytes) => new Uint8Array((16 - (bytes.length % 16)) % 16);
  const lengths = new Uint8Array(16);
  view(lengths).setBigUint64(0, BigInt(aad.length), true);
  view(lengths).setBigUint64(8, BigInt(ciphertext.length), true);
  const oneTimeKey = chacha20(key, nonce, 0, new Uint8Array(32));
  return poly1305(oneTimeKey, concatBytes(aad, pad(aad), ciphertext, pad(ciphertext), lengths));
}

export function aeadSeal(key, nonce, plaintext, aad = new Uint8Array()) {
  const ciphertext = chacha20(key, nonce, 1, plaintext);
  return concatBytes(ciphertext, authenticate(key, nonce, aad, ciphertext));
}

/** The plaintext, or null if the key is wrong or anything was changed. */
export function aeadOpen(key, nonce, sealed, aad = new Uint8Array()) {
  if (key.length !== 32 || nonce.length !== 12 || sealed.length < 16) return null;
  const ciphertext = sealed.subarray(0, -16);
  const tag = authenticate(key, nonce, aad, ciphertext);
  let difference = 0;
  for (let i = 0; i < 16; i++) difference |= tag[i] ^ sealed[ciphertext.length + i];
  return difference === 0 ? chacha20(key, nonce, 1, ciphertext) : null;
}

// --- Secrets under a passphrase: scrypt (RFC 7914) ---

async function pbkdf2(password, salt, length) {
  const key = await crypto.subtle.importKey("raw", password, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 1 }, key, length * 8);
  return new Uint8Array(bits);
}

function salsa8(b) {
  const x = Uint32Array.from(b);
  const quarter = (a, b1, c, d) => {
    x[b1] ^= rotl(x[a] + x[d], 7);
    x[c] ^= rotl(x[b1] + x[a], 9);
    x[d] ^= rotl(x[c] + x[b1], 13);
    x[a] ^= rotl(x[d] + x[c], 18);
  };
  for (let i = 0; i < 4; i++) {
    quarter(0, 4, 8, 12); quarter(5, 9, 13, 1); quarter(10, 14, 2, 6); quarter(15, 3, 7, 11);
    quarter(0, 1, 2, 3); quarter(5, 6, 7, 4); quarter(10, 11, 8, 9); quarter(15, 12, 13, 14);
  }
  for (let i = 0; i < 16; i++) b[i] += x[i];
}

function mixBlock(b, r) {
  const x = b.slice(-16);
  const out = new Uint32Array(b.length);
  for (let i = 0; i < 2 * r; i++) {
    for (let j = 0; j < 16; j++) x[j] ^= b[i * 16 + j];
    salsa8(x);
    out.set(x, ((i >> 1) + (i & 1 ? r : 0)) * 16);
  }
  b.set(out);
}

async function scrypt(passphrase, salt, logN, r, p) {
  const password = utf8(passphrase);
  const blocks = await pbkdf2(password, salt, 128 * r * p);
  const words = view(blocks);
  const [n, size] = [2 ** logN, 32 * r];
  const table = new Uint32Array(n * size);
  for (let part = 0; part < p; part++) {
    const at = part * 128 * r;
    const b = Uint32Array.from({ length: size }, (_, i) => words.getUint32(at + i * 4, true));
    for (let i = 0; i < n; i++) {
      table.set(b, i * size);
      mixBlock(b, r);
    }
    for (let i = 0; i < n; i++) {
      const j = (b[size - 16] & (n - 1)) * size;
      for (let k = 0; k < size; k++) b[k] ^= table[j + k];
      mixBlock(b, r);
    }
    b.forEach((word, i) => words.setUint32(at + i * 4, word, true));
  }
  return pbkdf2(password, blocks, 32);
}

/** The `encrypted` part of a key file, as the CLI and notary-mcp write it. */
export async function encryptSecret(passphrase, secret) {
  const [salt, nonce, log_n, r, p] = [random(16), random(12), 15, 8, 3];
  const ciphertext = aeadSeal(await scrypt(passphrase, salt, log_n, r, p), nonce, secret);
  return {
    kdf: "scrypt", log_n, r, p,
    salt: toBase64Url(salt), nonce: toBase64Url(nonce), ciphertext: toBase64Url(ciphertext),
  };
}

export async function decryptSecret(passphrase, { kdf, log_n, r, p, salt, nonce, ciphertext }) {
  const within = (value, max) => Number.isInteger(value) && value > 0 && value <= max;
  // A file must not be able to ask for all the memory.
  if (kdf !== "scrypt" || !within(log_n, 18) || !within(r, 16) || !within(p, 16)) {
    throw new Error("the key is encrypted in an unknown way");
  }
  const key = await scrypt(passphrase, fromBase64(salt), log_n, r, p);
  const secret = aeadOpen(key, fromBase64(nonce), fromBase64(ciphertext));
  if (!secret) throw new Error("wrong passphrase");
  return secret;
}

// --- HPKE base mode (RFC 9180): DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 ---

const KEM = Uint8Array.of(0x4b, 0x45, 0x4d, 0x00, 0x20);
const SUITE = Uint8Array.of(0x48, 0x50, 0x4b, 0x45, 0x00, 0x20, 0x00, 0x01, 0x00, 0x03);
const NONE = new Uint8Array();

async function hmac(key, data) {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}
const extract = (suite, salt, label, ikm) =>
  hmac(salt.length ? salt : new Uint8Array(32), concatBytes(utf8("HPKE-v1"), suite, utf8(label), ikm));
/** Up to 32 bytes: one round of HKDF-Expand is enough. */
const expand = async (suite, prk, label, info, length) =>
  (await hmac(prk, concatBytes(Uint8Array.of(0, length), utf8("HPKE-v1"), suite, utf8(label), info, Uint8Array.of(1))))
    .slice(0, length);

const X25519_PKCS8 = Uint8Array.of(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20);
export const importX25519 = (secret) =>
  crypto.subtle.importKey("pkcs8", concatBytes(X25519_PKCS8, secret), { name: "X25519" }, false, ["deriveBits"]);

function encPubkeyBytes(text) {
  if (!/^x25519:[A-Za-z0-9_-]{43}$/.test(text || "")) throw new Error(`invalid encryption key: ${text}`);
  return fromBase64(text.slice(7));
}

/** Key and nonce that both sides derive from their X25519 secret and the other public key. */
async function hpkeKeys(secret, publicKey, encapped, recipient, info) {
  const pub = await crypto.subtle.importKey("raw", publicKey, { name: "X25519" }, false, []);
  const dh = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: pub }, secret, 256));
  const eae = await extract(KEM, NONE, "eae_prk", dh);
  const shared = await expand(KEM, eae, "shared_secret", concatBytes(encapped, recipient), 32);
  const context = concatBytes(
    Uint8Array.of(0), await extract(SUITE, NONE, "psk_id_hash", NONE), await extract(SUITE, NONE, "info_hash", utf8(info)),
  );
  const prk = await extract(SUITE, shared, "secret", NONE);
  return [await expand(SUITE, prk, "key", context, 32), await expand(SUITE, prk, "base_nonce", context, 12)];
}

const CEK_INFO = "NOTARY-v1/hpke-cek";
const SHARE_INFO = "NOTARY-v1/hpke-share";

async function wrap({ key_id, enc_pubkey }, info, secret, evidenceRoot) {
  const recipient = encPubkeyBytes(enc_pubkey);
  const ephemeral = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const encapped = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
  const [key, nonce] = await hpkeKeys(ephemeral.privateKey, recipient, encapped, recipient, info);
  return {
    recipient_key_id: key_id,
    recipient_enc_pubkey: enc_pubkey,
    encapped_key_b64: toBase64(encapped),
    wrapped_cek_b64: toBase64(aeadSeal(key, nonce, secret, utf8(evidenceRoot))),
  };
}

/** `me` is `{ key_id, enc_pubkey, enc_secret }`. */
async function unwrap(entry, info, me, evidenceRoot, length) {
  const encapped = fromBase64(entry.encapped_key_b64);
  const secret = await importX25519(me.enc_secret);
  const [key, nonce] = await hpkeKeys(secret, encapped, encapped, encPubkeyBytes(me.enc_pubkey), info);
  const opened = aeadOpen(key, nonce, fromBase64(entry.wrapped_cek_b64), utf8(evidenceRoot));
  if (opened?.length !== length) throw new Error("this was not encrypted for your key, or it is damaged");
  return opened;
}

// --- Evidence ---

export const isEscrowed = (envelope) =>
  envelope.version === 2 && envelope.cipher === "chacha20poly1305+shamir-2-of-3+hpke-x25519";

function entryFor(envelope, keyId) {
  const entry = envelope.wrapped_ceks.find((w) => w.recipient_key_id === keyId);
  if (!entry) throw new Error("this evidence was not encrypted for your key");
  return entry;
}

function multiply(a, b) {
  let product = 0;
  for (; b; b >>= 1) {
    if (b & 1) product ^= a;
    a = (a << 1) ^ (a & 0x80 ? 0x11b : 0);
  }
  return product;
}

/** The key from two shares: a line through both points over GF(256), read at zero. */
function combineShares(a, b) {
  if (!a[0] || !b[0] || a[0] === b[0]) throw new Error("the two shares are the same one");
  let inverse = 1;
  while (multiply(inverse, a[0] ^ b[0]) !== 1) inverse++;
  const [forA, forB] = [multiply(b[0], inverse), multiply(a[0], inverse)];
  return a.slice(1).map((byte, i) => multiply(byte, forA) ^ multiply(b[i + 1], forB));
}

/** The bundle in an envelope. Escrowed evidence takes the share that another holder `released`. */
export async function openEvidence(envelope, me, released) {
  const root = envelope.evidence_root;
  const entry = entryFor(envelope, me.key_id);
  let key;
  if (isEscrowed(envelope)) {
    if (!released) throw new Error("the evidence is escrowed: opening it takes the share of a second holder");
    if (released.evidence_root !== root) throw new Error("the released share is for other evidence");
    key = combineShares(await unwrap(entry, SHARE_INFO, me, root, 33), await unwrap(released.share, SHARE_INFO, me, root, 33));
  } else {
    key = await unwrap(entry, CEK_INFO, me, root, 32);
  }
  const plaintext = aeadOpen(key, fromBase64(envelope.nonce_b64), fromBase64(envelope.ciphertext_b64), utf8(root));
  if (!plaintext) throw new Error("the evidence is damaged");
  return JSON.parse(new TextDecoder().decode(plaintext));
}

/** One's own share of escrowed evidence, encrypted for `to` (`{ key_id, enc_pubkey }`). */
export async function releaseShare(envelope, me, to) {
  if (!isEscrowed(envelope)) throw new Error("the evidence is not escrowed: a recipient opens it alone");
  const share = await unwrap(entryFor(envelope, me.key_id), SHARE_INFO, me, envelope.evidence_root, 33);
  return {
    evidence_root: envelope.evidence_root,
    released_by: me.key_id,
    share: await wrap(to, SHARE_INFO, share, envelope.evidence_root),
  };
}

const sha256 = async (...parts) => new Uint8Array(await crypto.subtle.digest("SHA-256", concatBytes(...parts)));

async function merkleRoot(leaves) {
  if (leaves.length === 1) return leaves[0];
  let left = 1;
  while (left * 2 < leaves.length) left *= 2;
  return sha256(Uint8Array.of(1), await merkleRoot(leaves.slice(0, left)), await merkleRoot(leaves.slice(left)));
}

export async function evidenceRoot(bundle) {
  const numbered = (kind, items) => (items || []).map((value, index) => ({ kind, index, value }));
  const leaves = [
    { kind: "terms", value: bundle.terms },
    ...numbered("transcript_turn", bundle.transcript_turns),
    ...numbered("attachment", bundle.attachments),
    ...numbered("page_snapshot", bundle.page_snapshots),
    ...(bundle.salt ? [{ kind: "salt", value: bundle.salt }] : []),
  ];
  const hashes = await Promise.all(leaves.map((leaf) => sha256(Uint8Array.of(0), utf8(jcsCanonicalize(leaf)))));
  return "sha256:" + toHex(await merkleRoot(hashes));
}
