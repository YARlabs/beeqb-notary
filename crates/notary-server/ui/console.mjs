// The console: keys, commitments, evidence, mandates and approvals of one person, in their browser.
import {
  decryptSecret, encryptSecret, evidenceRoot, fromBase64, importX25519, isEscrowed, openEvidence, releaseShare,
  toBase64Url,
} from './crypto.mjs';
import { formatTime, preferences, t } from './page.mjs';
import {
  checkConsistency,
  concatBytes as concat,
  fromHex,
  jcsCanonicalize as jcs,
  mandateIsGenuine,
  normalizeCommitment,
  sha256Prefixed,
  toHex,
  verifyCheckpoint,
  verifyReceipt,
  verifySignature,
} from './verify.mjs';

const LS_KEY = 'notary_ui_keyfile_v1';
const LS_KEY_ENC = 'notary_ui_keyfile_enc_v1';
const LS_REGISTERED = 'notary_ui_registered_v1';
const LS_WK = 'notary_ui_pinned_wellknown_v1';
const LS_CP = 'notary_ui_last_checkpoint_v1';
const REFRESH_MS = 30_000;

let currentKey = null;
/** What the key is stored under, so that a key that replaces it is not stored in the open. */
let passphrase = '';
/** The commitment on the screen: { cid, data }. */
let opened = null;
/** Terms the person has loaded and that match `terms_hash`, by commitment_id. */
const knownTerms = new Map();

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const KEY_ID = /^ed25519:[A-Za-z0-9_-]{43}$/;

const readStored = (name) => { try { return JSON.parse(localStorage.getItem(name) || 'null'); } catch (_) { return null; } };
const commitmentId = (c) => sha256Prefixed(jcs(normalizeCommitment(c)));
/** Timestamps as the server writes them: whole seconds, "Z". */
const isoSeconds = (d) => d.toISOString().replace(/\.\d+Z$/, 'Z');

// ---------- signatures ----------
async function signBytes(seedHex, message) {
  const pkcs8 = concat(fromHex('302e020100300506032b657004220420'), fromHex(seedHex));
  const key = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign']);
  return 'ed25519sig:' + toBase64Url(new Uint8Array(await crypto.subtle.sign('Ed25519', key, enc.encode(message))));
}
const sign = (message) => signBytes(requireKey().signing_secret_hex, message);
async function signCommitment(c) {
  const partiesHash = await sha256Prefixed(jcs(normalizeCommitment(c).parties));
  return sign(`NOTARY-v1/commit\0${await commitmentId(c)}${c.terms_hash}${partiesHash}`);
}

// ---------- page ----------
/** An element. Text goes in as text: nothing from the server becomes HTML. */
function el(tag, attrs, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') n.className = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (v !== false && v !== undefined) n.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) if (c !== null && c !== undefined) n.append(c instanceof Node ? c : String(c));
  return n;
}
const table = (head, rows) => el('div', { class: 'scroll' }, el('table', {},
  el('tr', {}, head.map((h) => el('th', {}, h))), rows.map((cells) => el('tr', {}, cells.map((c) =>
    c instanceof Node && c.tagName === 'TD' ? c : el('td', {}, c))))));
const mono = (text) => el('td', { class: 'mono' }, text);
const time = (text) => (text ? el('time', { datetime: text, title: text }, formatTime(text)) : '');
const button = (label, onclick, kind = 'secondary') => el('button', { class: kind, type: 'button', onclick }, label);

function setOut(id, text, cls) { const o = $(id); o.textContent = text; o.className = cls || ''; }
/** Shows why a request was refused. Returns whether it was accepted. */
function accepted(id, { status, data }) {
  if (status >= 200 && status < 300) return true;
  const e = data && data.error;
  let text = e ? `${e.code}: ${e.message} (HTTP ${status})` : `HTTP ${status}`;
  if (e && e.code === 'unknown_key') text += '\n' + t('Register your key on this notary first (Keys tab).');
  setOut(id, text, 'err');
  return false;
}
function run(outId, fn) {
  return async (ev) => {
    const target = ev && ev.currentTarget;
    if (target) { target.disabled = true; setOut(outId, ''); }
    try { await fn(ev); } catch (e) { setOut(outId, t('Error: {0}', t(String(e && e.message ? e.message : e))), 'err'); }
    finally { if (target) target.disabled = false; }
  };
}
const on = (id, outId, fn, event = 'click') => $(id).addEventListener(event, run(outId, fn));

function downloadBytes(name, bytes, type) {
  const a = el('a', { href: URL.createObjectURL(new Blob([bytes], { type })), download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
const download = (name, obj) => downloadBytes(name, JSON.stringify(obj, null, 2), 'application/json');
async function readFile(input) {
  const file = input.files[0];
  if (!file) return null;
  try { return JSON.parse(await file.text()); } catch (_) { throw new Error(t('{0} is not a JSON file', file.name)); }
}
function parseJsonField(id, name, optional) {
  const raw = $(id).value.trim();
  if (!raw) { if (optional) return null; throw new Error(t('{0}: nothing entered', name)); }
  try { return JSON.parse(raw); } catch (e) { throw new Error(t('{0} is not valid JSON: {1}', name, e.message)); }
}
const commaList = (id) => $(id).value.split(',').map((s) => s.trim()).filter(Boolean);
function requireKey() { if (!currentKey) throw new Error(t('Load a key first (Keys tab).')); return currentKey; }
/** A list as the API returns it ({ [name]: [...] }), a plain array or one item. */
const listOf = (value, name) => !value ? [] : Array.isArray(value) ? value : value[name] || [value];
const shortId = (s) => { const text = String(s || ''); return text.length > 26 ? text.slice(0, 18) + '…' + text.slice(-6) : text; };
const fileId = (cid) => cid.slice(7, 19);

// ---------- HTTP ----------
async function answer(res) {
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (_) { /* a proxy may answer with HTML */ }
  return { status: res.status, data };
}
const isRegistered = () => Boolean(currentKey) && localStorage.getItem(LS_REGISTERED) === currentKey.key_id;
async function signedFetch(method, path, bodyObj) {
  const key = requireKey();
  const body = bodyObj ? JSON.stringify(bodyObj) : '';
  const ts = Math.floor(Date.now() / 1000).toString();
  const nonce = crypto.randomUUID();
  const bodyHash = (await sha256Prefixed(body)).slice(7);
  const result = await answer(await fetch(path, {
    method,
    headers: {
      'content-type': 'application/json',
      'x-notary-key': key.key_id,
      'x-notary-signature': await sign(`NOTARY-v1/http\0${method}\0${path}\0${ts}\0${nonce}\0${bodyHash}`),
      'x-notary-timestamp': ts,
      'x-notary-nonce': nonce,
    },
    body: bodyObj ? body : undefined,
  }));
  const code = result.data && result.data.error && result.data.error.code;
  if (result.status < 300 || code === 'key_already_registered') localStorage.setItem(LS_REGISTERED, key.key_id);
  else if (code === 'unknown_key' || code === 'key_revoked') localStorage.removeItem(LS_REGISTERED);
  return result;
}
async function readFetch(path) {
  if (currentKey) {
    const result = await signedFetch('GET', path);
    // A key this notary does not know still reads what is public.
    if (!(result.data && result.data.error && result.data.error.code === 'unknown_key')) return result;
  }
  return answer(await fetch(path));
}
async function publicJson(path) {
  const { status, data } = await answer(await fetch(path));
  if (status !== 200) throw new Error(`${path}: HTTP ${status}`);
  return data;
}
const cpath = (cid, suffix) => `/v1/commitments/${encodeURIComponent(cid)}${suffix || ''}`;

// ---------- tabs ----------
const visible = (name) => !$('tab-' + name).hidden;
function showTab(name, focus) {
  const target = $('tab-' + name);
  if (!target) return;
  document.querySelectorAll('main > section').forEach((s) => { s.hidden = s !== target; });
  document.querySelectorAll('nav [role="tab"]').forEach((b) => {
    const chosen = b.dataset.tab === name;
    b.setAttribute('aria-selected', chosen ? 'true' : 'false');
    b.tabIndex = chosen ? 0 : -1;
    if (chosen && focus) b.focus();
  });
  if (location.hash.slice(1) !== name) history.replaceState(null, '', '#' + name);
  // What a tab shows is loaded when it opens, once the notary knows the key.
  const load = {
    commitments: isRegistered() && ['cOut', () => listMine()],
    mandates: isRegistered() && ['mandatesOut', loadMandates],
    approvals: isRegistered() && ['approvalsOut', loadApprovals],
    log: ['logOut', () => Promise.all([showWitnesses('witnessList'), showWitnessed('witnessedList')])],
    admin: ['witnessOut', () => Promise.all([showWitnesses('adminWitnesses', true), showWitnessed('adminWitnessed', true)])],
  }[name];
  if (load) run(...load)();
}
document.querySelectorAll('nav [role="tab"]').forEach((b, i, all) => {
  b.addEventListener('click', () => showTab(b.dataset.tab));
  b.addEventListener('keydown', (e) => {
    const next = { ArrowRight: (i + 1) % all.length, ArrowLeft: (i - 1 + all.length) % all.length, Home: 0, End: all.length - 1 }[e.key];
    if (next !== undefined) { e.preventDefault(); showTab(all[next].dataset.tab, true); }
  });
});
window.addEventListener('hashchange', () => showTab(location.hash.slice(1)));

// ---------- key storage ----------
async function passKey(pass, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
/** Makes `key` the key of this browser. */
async function useKey(key, pass) {
  if (pass) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await passKey(pass, salt), enc.encode(JSON.stringify(key))));
    localStorage.setItem(LS_KEY_ENC, JSON.stringify({ key_id: key.key_id, salt: toBase64Url(salt), iv: toBase64Url(iv), ct: toBase64Url(ct) }));
    localStorage.removeItem(LS_KEY);
  } else {
    localStorage.setItem(LS_KEY, JSON.stringify(key));
    localStorage.removeItem(LS_KEY_ENC);
  }
  [currentKey, passphrase] = [key, pass];
  $('keyPass').value = '';
  forgetWhatWasShown();
  updateKeyUI();
}
const storedKeyId = () => (readStored(LS_KEY) || readStored(LS_KEY_ENC) || {}).key_id;
const storedNote = () => passphrase
  ? t('It is stored in this browser encrypted with your passphrase.')
  : t('It is stored in this browser WITHOUT a passphrase.');

async function checkKey(k) {
  if (!KEY_ID.test(k.key_id || '')) throw new Error(t('key_id must be ed25519:<base64url>'));
  if (!/^x25519:[A-Za-z0-9_-]{43}$/.test(k.enc_pubkey || '')) throw new Error(t('enc_pubkey must be x25519:<base64url>'));
  const hex = /^[0-9a-f]{64}$/i;
  if (!hex.test(k.signing_secret_hex || '') || !hex.test(k.enc_secret_hex || '')) throw new Error(t('there is no secret key in the file'));
  const test = 'NOTARY-v1/self-check';
  const base = await crypto.subtle.importKey('raw', Uint8Array.from({ length: 32 }, (_, i) => (i ? 0 : 9)), { name: 'X25519' }, false, []);
  const encPublic = await crypto.subtle.deriveBits({ name: 'X25519', public: base }, await importX25519(fromHex(k.enc_secret_hex)), 256);
  if (!(await verifySignature(k.key_id, test, await signBytes(k.signing_secret_hex, test))) ||
      'x25519:' + toBase64Url(new Uint8Array(encPublic)) !== k.enc_pubkey) {
    throw new Error(t('the public keys in the file do not belong to the secret ones'));
  }
  return { key_id: k.key_id, enc_pubkey: k.enc_pubkey, signing_secret_hex: k.signing_secret_hex, enc_secret_hex: k.enc_secret_hex };
}
/** A key file of the CLI or of this console, encrypted or not. */
async function openKeyFile(file, pass) {
  if (!file || typeof file !== 'object') throw new Error(t('this is not a key file'));
  if (!file.encrypted) return checkKey(file);
  if (!pass) throw new Error(t('This key file is encrypted: enter its passphrase and press Import.'));
  const secrets = await decryptSecret(pass, file.encrypted);
  return checkKey({ ...file, signing_secret_hex: toHex(secrets.slice(0, 32)), enc_secret_hex: toHex(secrets.slice(32)) });
}
/** The backup is as well protected as the key in this browser. */
async function downloadKey(k, pass) {
  const file = !pass ? k : {
    key_id: k.key_id, enc_pubkey: k.enc_pubkey,
    encrypted: await encryptSecret(pass, fromHex(k.signing_secret_hex + k.enc_secret_hex)),
  };
  download(`notary-key-${k.key_id.slice(8, 16)}.json`, file);
}
async function newKeyPair() {
  const make = async (name, uses) => {
    const pair = await crypto.subtle.generateKey({ name }, true, uses);
    const secret = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)).slice(-32);
    return [toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))), toHex(secret)];
  };
  const [signing, signingSecret] = await make('Ed25519', ['sign', 'verify']);
  const [encryption, encryptionSecret] = await make('X25519', ['deriveBits']);
  return {
    key_id: 'ed25519:' + signing, enc_pubkey: 'x25519:' + encryption,
    signing_secret_hex: signingSecret, enc_secret_hex: encryptionSecret,
  };
}
function updateKeyUI() {
  const badge = $('activeKeyBadge');
  const locked = currentKey ? null : readStored(LS_KEY_ENC);
  $('lockedBox').hidden = !locked;
  $('keyIdOut').value = currentKey ? currentKey.key_id : locked ? locked.key_id : '';
  $('encPubOut').value = currentKey ? currentKey.enc_pubkey : '';
  badge.textContent = currentKey ? currentKey.key_id : locked ? t('Key locked — unlock in Keys') : t('No key loaded');
  badge.title = currentKey ? currentKey.key_id : '';
  badge.className = 'badge' + (currentKey ? ' ok' : locked ? ' warn' : '');
  for (const id of ['btnRegister', 'btnExport', 'btnRotate', 'btnRevoke']) $(id).disabled = !currentKey;
  $('btnForget').disabled = !currentKey && !locked;
  if (!document.querySelector('#nParties .party')) setParties();
}

on('btnGenerate', 'keysStatus', async () => {
  const pass = $('keyPass').value;
  if (storedKeyId() && !confirm(t('Replace the key stored in this browser? Download a backup of the current key first if you still need it.'))) return;
  await useKey(await newKeyPair(), pass);
  setOut('keysStatus', [t('New key pair generated.'), storedNote(), t('Next: register it on this notary, then download a backup.')].join('\n'), pass ? 'ok' : 'warn');
});
on('btnUnlock', 'keysStatus', async () => {
  const stored = readStored(LS_KEY_ENC);
  if (!stored) return;
  const pass = $('unlockPass').value;
  let plain;
  try {
    plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(stored.iv) }, await passKey(pass, fromBase64(stored.salt)), fromBase64(stored.ct));
  } catch (_) { throw new Error(t('wrong passphrase')); }
  [currentKey, passphrase] = [await checkKey(JSON.parse(new TextDecoder().decode(plain))), pass];
  $('unlockPass').value = '';
  updateKeyUI();
  setOut('keysStatus', t('Key unlocked for this page.'), 'ok');
  refresh();
});
on('btnRegister', 'keysStatus', async () => {
  const k = requireKey();
  const result = await signedFetch('POST', '/v1/keys', { key_id: k.key_id, pubkey: k.key_id, enc_pubkey: k.enc_pubkey });
  if (accepted('keysStatus', result)) setOut('keysStatus', t('The key is registered on this notary.'), 'ok');
});
on('btnExport', 'keysStatus', async () => {
  const pass = $('keyPass').value || passphrase;
  await downloadKey(requireKey(), pass);
  setOut('keysStatus', pass
    ? t('Key file downloaded, encrypted with your passphrase. The CLI and notary-mcp open it with NOTARY_KEY_PASSPHRASE.')
    : t('Key file downloaded WITHOUT a passphrase. It contains your private keys: store it offline and never share it.'), pass ? 'ok' : 'warn');
});
on('btnRotate', 'keysStatus', async () => {
  const old = requireKey();
  // Never less protected than the key it replaces.
  const pass = $('keyPass').value || passphrase;
  if (!confirm(t('Rotate this key? The old key can sign nothing new; signatures made with it stay valid. A backup of the new key is downloaded first.'))) return;
  const next = await newKeyPair();
  // Before the request: if its answer gets lost, the new key must not be.
  await downloadKey(next, pass);
  const names = `${old.key_id}\0${next.key_id}`;
  const result = await signedFetch('POST', `/v1/keys/${encodeURIComponent(old.key_id)}/rotate`, {
    new_key_id: next.key_id, new_pubkey: next.key_id, new_enc_pubkey: next.enc_pubkey,
    signature: await sign(`NOTARY-v1/key-rotate\0${names}`),
    new_key_signature: await signBytes(next.signing_secret_hex, `NOTARY-v1/key-rotate-accept\0${names}`),
  });
  if (!accepted('keysStatus', result)) return;
  await useKey(next, pass);
  localStorage.setItem(LS_REGISTERED, next.key_id);
  setOut('keysStatus', [t('The key was rotated.'), storedNote()].join('\n'), pass ? 'ok' : 'warn');
});
on('btnRevoke', 'keysStatus', async () => {
  const k = requireKey();
  if (!confirm(t('Revoke {0}? This cannot be undone. Signatures made before the revocation stay valid; the key can no longer sign anything.', k.key_id))) return;
  const result = await signedFetch('POST', `/v1/keys/${encodeURIComponent(k.key_id)}/revoke`, { signature: await sign(`NOTARY-v1/key-revoke\0${k.key_id}`) });
  if (!accepted('keysStatus', result)) return;
  localStorage.removeItem(LS_REGISTERED);
  setOut('keysStatus', t('The key is revoked.'), 'ok');
});
on('btnForget', 'keysStatus', async () => {
  if (!confirm(t('Remove the key from this browser? Without a backup file it is gone for good.'))) return;
  for (const name of [LS_KEY, LS_KEY_ENC, LS_REGISTERED]) localStorage.removeItem(name);
  [currentKey, passphrase] = [null, ''];
  forgetWhatWasShown();
  updateKeyUI();
  setOut('keysStatus', t('Key removed from this browser.'), 'ok');
});
async function importKey() {
  const file = await readFile($('importKeyFile'));
  if (!file) throw new Error(t('Choose a key file first.'));
  const filePass = $('importPass').value;
  const key = await openKeyFile(file, filePass);
  const stored = storedKeyId();
  if (stored && stored !== key.key_id && !confirm(t('Replace the key stored in this browser? Download a backup of the current key first if you still need it.'))) return;
  await useKey(key, $('keyPass').value || (file.encrypted ? filePass : ''));
  $('importKeyFile').value = $('importPass').value = '';
  setOut('keysStatus', [t('Imported key {0}.', key.key_id), storedNote()].join('\n'), passphrase ? 'ok' : 'warn');
}
on('importKeyFile', 'keysStatus', () => $('importKeyFile').files.length && importKey(), 'change');
on('btnImport', 'keysStatus', importKey);

// ---------- opening and signing a commitment ----------
const amountOf = (c) => { const a = c.meta && c.meta.amount; return a ? `${a.value} ${a.currency}` : ''; };
const labelOf = (c) => (c.meta && typeof c.meta.label === 'string' ? c.meta.label : '');
const statusBadge = (status) => el('span', { class: 'badge ' + ({ active: 'ok', fulfilled: 'ok', settled: 'ok', pending: 'warn', disputed: 'err' }[status] || '') }, t(status));

/**
 * What the notary answered, if it is the commitment that was asked for. Its ID covers every field,
 * so a notary cannot put other terms, parties or amounts under the signature of this person.
 */
async function genuine(commitment, cid) {
  const c = normalizeCommitment(commitment);
  if ((await commitmentId(c)) !== cid) {
    throw new Error(t('The notary answered with a different commitment than {0}. Do not sign it, and report this notary.', cid));
  }
  return c;
}
async function fetchCommitment(cid) {
  const result = await readFetch(cpath(cid));
  if (!accepted('cOut', result)) return null;
  return { ...result.data, commitment: await genuine(result.data.commitment, cid) };
}
async function openCommitment(cid) {
  opened = null;
  $('cView').replaceChildren();
  setOut('cOut', '');
  $('cId').value = cid;
  if (!visible('commitments')) showTab('commitments');
  const data = await fetchCommitment(cid);
  if (!data) return;
  await showCommitment(cid, data);
  $('cView').scrollIntoView({ block: 'nearest' });
}
/** The person may sign as a party, or as the principal of an agent that has not signed. */
async function mayApprove(cid, data) {
  if (!currentKey || data.status !== 'pending') return false;
  const isParty = data.commitment.parties.some((p) => p.key_id === currentKey.key_id);
  const signed = data.signatures.some((s) => s.party_key_id === currentKey.key_id);
  if (isParty) return signed ? false : 'party';
  const waiting = isRegistered() ? await fetchWaiting() : [];
  return waiting.some((w) => w.commitment_id === cid) && 'principal';
}
/** Events the server accepts now from this party. */
function possibleEvents({ status, events }) {
  const did = (type) => events.some((e) => e.event_type === type && e.actor_key_id === currentKey.key_id);
  return {
    pending: ['withdraw'],
    active: ['fulfilled', 'disputed', 'revoke'],
    fulfilled: ['disputed'].filter(() => !did('fulfilled')),
    disputed: ['settled', 'revoke'],
  }[status]?.filter((type) => !(type === 'revoke' && did('revoke'))) || [];
}

async function showCommitment(cid, data) {
  const c = data.commitment;
  const approve = await mayApprove(cid, data);
  opened = { cid, data };
  const signedBy = new Map(data.signatures.map((s) => [s.party_key_id, s]));
  const isParty = currentKey && c.parties.some((p) => p.key_id === currentKey.key_id);
  const facts = [
    [t('Status'), statusBadge(data.status)],
    [t('Kind'), t(c.kind)],
    [t('Label'), labelOf(c)],
    [t('Amount'), amountOf(c) || t('not stated')],
    [t('Valid until'), c.valid_until && time(c.valid_until)],
    [t('Quorum'), c.quorum],
    ['commitment_id', el('code', {}, cid)],
    ['terms_hash', el('code', {}, c.terms_hash)],
    ['evidence_root', c.evidence_root && el('code', {}, c.evidence_root)],
    [t('Amends'), c.prev && button(shortId(c.prev), run('cOut', () => openCommitment(c.prev)), 'link')],
  ].filter(([, value]) => value);
  const view = [
    el('dl', {}, facts.flatMap(([name, value]) => [el('dt', {}, name), el('dd', {}, value)])),
    table([t('role'), t('key'), t('must sign'), t('signed')], c.parties.map((p) => {
      const s = signedBy.get(p.key_id);
      const how = s && (s.signed_by === 'agent' ? t('agent, under a mandate') : s.principal ? t('principal of the agent') : t('in person'));
      return [p.role, mono(currentKey && p.key_id === currentKey.key_id ? t('{0} (you)', p.key_id) : p.key_id), p.must_sign ? t('yes') : t('no'),
        el('td', { class: s ? 'ok' : 'warn' }, s ? [how, ' · ', time(s.signed_at)] : t('not yet'))];
    })),
  ];
  if (data.events.length) {
    view.push(el('h3', {}, t('Events')), table([t('event'), t('by'), t('reason hash'), t('time')],
      data.events.map((e) => [t(e.event_type), mono(shortId(e.actor_key_id)), mono(e.payload_hash ? shortId(e.payload_hash) : '—'), time(e.created_at)])));
  }
  view.push(termsCheck(cid, c, approve));
  if (approve) {
    view.push(el('div', { class: 'actions' }, button(approve === 'party' ? t('Sign as party') : t('Approve and sign'), run('cOut', async () => {
      const seen = knownTerms.has(cid);
      const question = seen
        ? t('Sign this commitment? You have compared its terms with terms_hash.')
        : t('You have NOT compared the terms with terms_hash. Your signature confirms terms that this page has not seen. Sign this commitment anyway?');
      if (!confirm(`${question}\n\n${[labelOf(c), amountOf(c), cid].filter(Boolean).join('\n')}`)) return;
      const result = await signedFetch('POST', cpath(cid, '/signatures'), { signature: await signCommitment(c), signed_by: 'human' });
      if (!accepted('cOut', result)) return;
      await openCommitment(cid);
      setOut('cOut', t('Signed.'), 'ok');
      await fetchWaiting();
    }), 'primary')));
  }
  const receipt = async () => {
    const result = await readFetch(cpath(cid, '/receipt'));
    return accepted('cOut', result) ? result.data : null;
  };
  view.push(el('div', { class: 'actions' },
    button(t('Verify this receipt'), run('cOut', async () => { const r = await receipt(); if (r) await verifyOwn(r, c); })),
    button(t('Download receipt'), run('cOut', async () => { const r = await receipt(); if (r) download(`receipt-${fileId(cid)}.json`, r); })),
    button(t('Download commitment'), () => download(`commitment-${fileId(cid)}.json`, c)),
    c.evidence_root && c.storage_mode !== 'self' ? button(t('Open evidence'), () => { $('eRoot').value = c.evidence_root; showTab('evidence'); $('btnEvidence').click(); }) : null,
    button(t('Show versions'), () => { $('chainCid').value = cid; showTab('chain'); $('btnChain').click(); }),
    isParty && data.status === 'active' ? button(t('Prepare an amendment'), () => prepareAmendment(cid, c)) : null));

  const events = isParty ? possibleEvents(data) : [];
  if (events.length) {
    const type = el('select', { id: 'evType' }, events.map((e) => el('option', { value: e }, t(e))));
    const reason = el('input', { id: 'evReason', placeholder: t('Only its hash is sent') });
    view.push(el('h3', {}, t('Record an event')),
      events.includes('revoke') ? el('p', { class: 'hint' }, t('"Revoke" takes effect only when every party has recorded it.')) : null,
      el('div', { class: 'row' },
        el('div', { class: 'field' }, el('label', { for: 'evType' }, t('event')), type),
        el('div', { class: 'field' }, el('label', { for: 'evReason' }, t('Reason (optional)')), reason),
        button(t('Sign and record'), run('cOut', () => recordEvent(cid, type.value, reason.value.trim())), 'primary')));
  }
  $('cView').replaceChildren(...view.filter(Boolean));
}

/** Compares the terms the person was sent with the hash everybody signs. */
function termsCheck(cid, c, isSigning) {
  const out = el('div', {});
  const show = (terms) => out.replaceChildren(
    el('p', { class: 'ok' }, t('✓ These terms match terms_hash:')), el('pre', {}, JSON.stringify(terms, null, 2)));
  const input = el('input', { type: 'file', id: 'cTerms', accept: '.json,application/json', onchange: async () => {
    knownTerms.delete(cid);
    try {
      const proof = await readFile(input);
      if (!proof) return;
      if (proof.terms === undefined || !/^([0-9a-f]{2})+$/i.test(proof.salt || '')) throw new Error(t('This is not a terms proof: it needs terms and salt.'));
      if ((await sha256Prefixed(concat(fromHex(proof.salt), enc.encode(jcs(proof.terms))))) !== c.terms_hash) {
        throw new Error(t('These terms do NOT match terms_hash: this commitment is about something else. Do not sign it.'));
      }
      knownTerms.set(cid, proof.terms);
      show(proof.terms);
    } catch (e) { out.replaceChildren(el('div', { class: 'notice err' }, e.message)); }
  } });
  if (knownTerms.has(cid)) show(knownTerms.get(cid));
  return el('div', { class: isSigning && !knownTerms.has(cid) ? 'notice' : '' },
    el('h3', {}, t('Terms')),
    el('p', { class: 'hint' }, isSigning
      ? t('The notary knows only the hash of the terms. Before you sign, load the terms proof (notary-terms-….json) that the other party sent you, and read what it says.')
      : t('Load the terms proof (notary-terms-….json) to see the terms and to check them against terms_hash.')),
    el('div', { class: 'field' }, el('label', { for: 'cTerms' }, t('Terms proof')), input), out);
}

async function recordEvent(cid, type, reason) {
  if (!confirm(t('Record "{0}" on this commitment? Events are permanent entries in the public log.', t(type)))) return;
  const payloadHash = reason ? await sha256Prefixed(reason) : null;
  const signature = await sign(`NOTARY-v1/event\0${cid}\0${type}\0${payloadHash || ''}`);
  const result = await signedFetch('POST', cpath(cid, '/events'), { event_type: type, payload_hash: payloadHash, signature });
  if (!accepted('cOut', result)) return;
  if (reason) download(`event-reason-${fileId(cid)}.json`, { commitment_id: cid, event_type: type, reason, payload_hash: payloadHash });
  await openCommitment(cid);
  setOut('cOut', t('Recorded "{0}".', t(type)) + (reason ? ' ' + t('The reason was saved to a file: keep it to prove what the hash stands for.') : ''), 'ok');
}

async function listMine(before) {
  requireKey();
  const query = new URLSearchParams();
  if (before) query.set('before', before);
  if ($('cStatus').value) query.set('status', $('cStatus').value);
  const result = await signedFetch('GET', `/v1/commitments${query.size ? '?' + query : ''}`);
  if (!accepted('cOut', result)) return;
  const { commitments, next } = result.data;
  $('cList').replaceChildren(
    commitments.length
      ? table([t('commitment'), t('kind'), t('amount'), t('status'), t('created'), ''], commitments.map((item) => [
        mono(labelOf(item.commitment) || shortId(item.commitment_id)), t(item.commitment.kind), amountOf(item.commitment) || '—', statusBadge(item.status), time(item.created_at),
        button(t('View'), run('cOut', () => openCommitment(item.commitment_id)))]))
      : el('p', { class: 'hint' }, t('No commitments here.')),
    ...(before ? [button(t('Newest'), run('cOut', () => listMine()))] : []),
    ...(next ? [button(t('Older'), run('cOut', () => listMine(next)))] : []));
}
on('btnMyCommitments', 'cOut', () => listMine());
on('cStatus', 'cOut', () => listMine(), 'change');
on('btnLoadCommitment', 'cOut', async () => {
  const cid = $('cId').value.trim();
  if (!/^sha256:[0-9a-f]{64}$/.test(cid)) throw new Error(t('Enter a commitment_id: sha256: and 64 characters.'));
  await openCommitment(cid);
});

// ---------- a new commitment ----------
function addRow(box, kind, fields) {
  const row = el('div', { class: `row ${kind}` }, ...fields);
  row.append(button(t('Remove'), () => row.remove()));
  $(box).append(row);
}
const input = (name, label, value = '', attrs = {}) =>
  el('div', { class: 'field' }, el('label', {}, label, el('input', { 'data-name': name, value, ...attrs })));
const valueIn = (row, name) => row.querySelector(`[data-name="${name}"]`);
const addParty = (p = {}) => addRow('nParties', 'party', [
  input('key_id', t('Key of the party (key_id)'), p.key_id, { placeholder: 'ed25519:...' }),
  input('role', t('Role'), p.role, { placeholder: t('e.g. buyer') }),
  el('label', { class: 'check' }, el('input', { type: 'checkbox', 'data-name': 'must_sign', checked: p.must_sign !== false }), t('must sign')),
]);
function setParties(parties = [{ key_id: currentKey ? currentKey.key_id : '' }, {}]) {
  $('nParties').replaceChildren();
  parties.forEach(addParty);
}
const addTerm = (name, value) => addRow('nFields', 'term', [
  input('name', t('What'), name, { placeholder: t('e.g. Price') }),
  input('value', t('Agreed'), value, { placeholder: t('e.g. 1200 EUR') }),
]);
$('btnAddParty').addEventListener('click', () => addParty());
$('btnAddTerm').addEventListener('click', () => addTerm());
$('nTermsMode').addEventListener('change', () => {
  for (const mode of ['fields', 'text', 'json']) $(`nTerms-${mode}`).hidden = $('nTermsMode').value !== mode;
});
$('nKind').addEventListener('change', () => { $('nQuorumField').hidden = $('nKind').value !== 'multilateral'; });

function readTerms() {
  if ($('nTermsMode').value === 'json') return parseJsonField('nTerms', t('Terms'));
  if ($('nTermsMode').value === 'text') {
    const text = $('nText').value.trim();
    if (!text) throw new Error(t('Enter the terms.'));
    return { text };
  }
  const terms = {};
  for (const row of document.querySelectorAll('#nFields .term')) {
    const [name, value] = ['name', 'value'].map((n) => valueIn(row, n).value.trim());
    if (!name && !value) continue;
    if (!name || !value) throw new Error(t('Every line of the terms needs a name and a value.'));
    if (Object.hasOwn(terms, name)) throw new Error(t('"{0}" is in the terms twice.', name));
    terms[name] = value;
  }
  if (!Object.keys(terms).length) throw new Error(t('Enter the terms.'));
  return terms;
}
function readParties() {
  const parties = [...document.querySelectorAll('#nParties .party')].map((row) => ({
    key_id: valueIn(row, 'key_id').value.trim(), role: valueIn(row, 'role').value.trim(), must_sign: valueIn(row, 'must_sign').checked,
  })).filter((p) => p.key_id || p.role);
  for (const p of parties) {
    if (!KEY_ID.test(p.key_id)) throw new Error(t('"{0}" is not a key: it must look like ed25519:… Ask the other party for the key_id from their Keys tab.', p.key_id));
    if (!p.role) throw new Error(t('Every party needs a role.'));
  }
  if (!parties.some((p) => p.key_id === requireKey().key_id)) throw new Error(t('Your key must be one of the parties.'));
  return parties;
}
function prepareAmendment(cid, c) {
  $('nPrev').value = cid;
  $('nKind').value = c.kind;
  $('nKind').dispatchEvent(new Event('change'));
  $('nQuorum').value = c.quorum || '';
  $('nLabel').value = labelOf(c);
  setParties(c.parties);
  $('newCommitment').scrollIntoView();
}
on('btnCreate', 'nOut', async () => {
  requireKey();
  const terms = readTerms();
  const c = { version: 1, kind: $('nKind').value, terms_hash: '', storage_mode: 'self', parties: readParties(), prev: $('nPrev').value.trim() || null };
  if (c.kind === 'multilateral' && $('nQuorum').value.trim()) {
    c.quorum = Number($('nQuorum').value);
    if (!(Number.isInteger(c.quorum) && c.quorum > 0 && c.quorum <= c.parties.length)) throw new Error(t('The quorum must be between 1 and the number of parties.'));
  }
  if ($('nValid').value) c.valid_until = isoSeconds(new Date($('nValid').value));
  const meta = { label: $('nLabel').value.trim() || undefined, amount: readAmount('nAmount', t('Amount'), 'nCurrency') };
  if (meta.label || meta.amount) c.meta = JSON.parse(JSON.stringify(meta));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  c.terms_hash = await sha256Prefixed(concat(salt, enc.encode(jcs(terms))));
  const cid = await commitmentId(c);
  if (!confirm(t('Sign and notarize?') + `\n\n${JSON.stringify(terms, null, 2).slice(0, 600)}\n\n` + t('The terms proof (terms and salt) is downloaded first. Keep it private and safe.'))) return;
  // The salt is the only way to prove the terms later: save it before anything is sent.
  download(`notary-terms-${cid.slice(7, 23)}.json`, { version: 1, commitment_id: cid, terms_hash: c.terms_hash, salt: toHex(salt), terms });
  const result = await signedFetch('POST', '/v1/commitments', { commitment: normalizeCommitment(c), signature: await signCommitment(c), signed_by: 'human' });
  if (!accepted('nOut', result)) return;
  knownTerms.set(cid, terms);
  await openCommitment(cid);
  await listMine();
  setOut('nOut', t('Notarized: {0}', cid) + '\n' + t('Send the downloaded terms proof to the other parties, privately. They find the commitment in their Approvals and compare the terms before they sign.'), 'ok');
});

// ---------- evidence ----------
async function showBundle(bundle, root) {
  let note = null;
  if ((await evidenceRoot(bundle)) !== root) {
    // notary-mcp before 0.3.0 left the salt out of the root.
    if ((await evidenceRoot({ ...bundle, salt: null })) !== root) throw new Error(t('The evidence does not match its evidence_root.'));
    note = el('p', { class: 'warn' }, t('evidence_root does not cover the salt of this bundle.'));
  }
  const files = [...(bundle.attachments || []), ...(bundle.page_snapshots || [])];
  $('eView').replaceChildren(...[
    el('p', { class: 'ok' }, t('✓ The evidence matches evidence_root.')), note,
    el('h3', {}, t('Terms')), el('pre', {}, JSON.stringify(bundle.terms, null, 2)),
    (bundle.transcript_turns || []).length ? el('h3', {}, t('Transcript')) : null,
    ...(bundle.transcript_turns || []).map((turn) => el('pre', {}, typeof turn === 'string' ? turn : turn.role && turn.text ? `${turn.role}: ${turn.text}` : JSON.stringify(turn, null, 2))),
    files.length ? el('h3', {}, t('Files')) : null,
    files.length ? table([t('name'), t('type'), ''], files.map((f) => [mono(f.name), f.content_type,
      // As plain bytes: a page from the evidence must not run in the origin that holds the keys.
      button(t('Download'), () => downloadBytes(f.name, fromBase64(f.data_b64), 'application/octet-stream'))])) : null,
    el('div', { class: 'actions' }, button(t('Download the bundle'), () => download(`evidence-${fileId(root)}.json`, bundle))),
  ].filter(Boolean));
}
function showEscrow(envelope, me) {
  const others = envelope.wrapped_ceks.filter((w) => w.recipient_key_id !== me.key_id);
  const to = el('select', { id: 'eTo' }, others.map((w) => el('option', { value: w.recipient_key_id }, w.recipient_key_id)));
  $('eView').replaceChildren(
    el('div', { class: 'notice' }, t('This evidence is escrowed: any two of its three holders open it together, nobody can alone.')),
    el('p', {}, t('To open it, ask another holder to release their share to you, choose the file you get under "Released share", and press Open evidence again.')),
    el('h3', {}, t('Agree that another holder opens it')),
    el('p', { class: 'hint' }, t('Your share is encrypted for that person and saved to a file. Send the file to them; it is of no use to anybody else.')),
    el('div', { class: 'row' }, el('div', { class: 'field' }, el('label', { for: 'eTo' }, t('Holder')), to),
      button(t('Release my share'), run('eOut', async () => {
        if (!confirm(t('Release your share to {0}? With it they can read the evidence, and you cannot take it back.', to.value))) return;
        const holder = others.find((w) => w.recipient_key_id === to.value);
        download(`share-${fileId(envelope.evidence_root)}.json`, await releaseShare(envelope, me, { key_id: to.value, enc_pubkey: holder.recipient_enc_pubkey }));
        setOut('eOut', t('Your share was saved to a file. Send it to {0}.', to.value), 'ok');
      }), 'primary')));
}
on('btnEvidence', 'eOut', async () => {
  const root = $('eRoot').value.trim();
  $('eView').replaceChildren();
  setOut('eOut', '');
  if (!/^sha256:[0-9a-f]{64}$/.test(root)) throw new Error(t('Enter an evidence_root: sha256: and 64 characters.'));
  const result = await readFetch(`/v1/evidence/${encodeURIComponent(root)}`);
  if (!accepted('eOut', result)) return;
  if (!result.data.ciphertext_b64) { await showBundle(result.data, root); return; }
  const k = requireKey();
  const me = { key_id: k.key_id, enc_pubkey: k.enc_pubkey, enc_secret: fromHex(k.enc_secret_hex) };
  const released = await readFile($('eShare'));
  if (isEscrowed(result.data) && !released) { showEscrow(result.data, me); return; }
  await showBundle(await openEvidence(result.data, me, released), root);
});

// ---------- mandates ----------
function readAmount(id, name, currencyId) {
  const value = $(id).value.trim();
  if (!value) return undefined;
  if (!/^\d+(\.\d+)?$/.test(value)) throw new Error(t('{0} must be a positive number', name));
  const currency = $(currencyId).value.trim().toUpperCase();
  if (!/^[A-Z0-9]{2,8}$/.test(currency)) throw new Error(t('The currency must be a code such as EUR or USD'));
  return { currency, value };
}
on('btnMandate', 'mandatesOut', async () => {
  const k = requireKey();
  const agent = $('mAgent').value.trim();
  if (!KEY_ID.test(agent)) throw new Error(t('The key of the agent must look like ed25519:…'));
  const days = Number($('mDays').value);
  if (!(Number.isInteger(days) && days > 0 && days <= 3650)) throw new Error(t('Valid days must be 1–3650'));
  const kinds = [...document.querySelectorAll('#mKinds input:checked')].map((b) => b.value);
  if (!kinds.length) throw new Error(t('Choose at least one kind of commitment.'));
  const [schemas, counterparties] = [commaList('mSchemas'), commaList('mCounter')];
  const [max, above] = [readAmount('mMax', t('Max amount'), 'mCurrency'), readAmount('mAbove', t('Ask me above'), 'mCurrency')];
  const now = new Date();
  const payload = {
    version: 1, principal: k.key_id, agent,
    scope: { kinds, ...(schemas.length && { schemas }) },
    limits: { ...(max && { max_amount: max }), ...(counterparties.length && { counterparties: counterparties[0] === 'any' ? 'any' : counterparties }) },
    confirm: { ...(above && { above }) },
    valid_from: isoSeconds(now), valid_until: isoSeconds(new Date(now.getTime() + days * 86400000)),
  };
  const mandateId = await sha256Prefixed(jcs(payload));
  const limit = max ? t('up to {0} each', `${max.value} ${max.currency}`) : t('WITHOUT a limit on the amount');
  if (!confirm(t('Sign a mandate for agent {0}? For {1} days it can sign commitments for you, {2}.', shortId(agent), days, limit))) return;
  const mandate = { mandate_id: mandateId, ...payload, signature: await sign(`NOTARY-v1/mandate\0${mandateId}`) };
  if (!accepted('mandatesOut', await signedFetch('POST', '/v1/mandates', mandate))) return;
  await loadMandates();
  setOut('mandatesOut', t('Mandate registered. It takes effect once the agent accepts it.'), 'ok');
});
async function answerMandate(m, action) {
  const id = encodeURIComponent(m.mandate_id);
  const path = action === 'accept' ? `/v1/mandates/${id}/accept` : `/v1/mandates/${id}/revoke`;
  const result = await signedFetch('POST', path, { signature: await sign(`NOTARY-v1/mandate-${action}\0${m.mandate_id}`) });
  if (accepted('mandatesOut', result)) await loadMandates();
}
function mandateCard({ mandate: m, revoked_at, accepted_at }) {
  const money = (a) => (a ? `${a.value} ${a.currency}` : null);
  const facts = [
    [t('Principal'), m.principal], [t('Agent'), m.agent],
    [t('Kinds'), m.scope.kinds.map((k) => t(k)).join(', ')], [t('Schemas'), (m.scope.schemas || []).join(', ')],
    [t('Max amount'), money(m.limits.max_amount) || t('no limit')], [t('Ask me above'), money(m.confirm.above)],
    [t('Counterparties'), Array.isArray(m.limits.counterparties) ? m.limits.counterparties.join(', ') : t('any')],
    [t('Valid until'), time(m.valid_until)],
  ].filter(([, value]) => value);
  const expired = new Date(m.valid_until) < new Date();
  const [state, kind] = revoked_at ? [t('revoked'), 'err'] : expired ? [t('expired'), 'err'] : accepted_at ? [t('active'), 'ok'] : [t('waiting for the agent to accept'), 'warn'];
  const actions = [button(t('Download'), () => download(`mandate-${fileId(m.mandate_id)}.json`, m))];
  if (!revoked_at && !expired && !accepted_at && m.agent === currentKey.key_id) {
    actions.unshift(button(t('Accept mandate'), run('mandatesOut', async () => {
      if (!(await mandateIsGenuine(m))) throw new Error(t('This mandate is not signed by its principal: not accepting it.'));
      if (confirm(t('Accept this mandate? From then on your key acts for {0}: it signs as an agent within these limits, never again in its own name, and the principal can see and sign what waits for you.', m.principal))) await answerMandate(m, 'accept');
    }), 'primary'));
  }
  if (!revoked_at && !expired && m.principal === currentKey.key_id) {
    actions.push(button(t('Revoke mandate'), run('mandatesOut', async () => {
      if (confirm(t('Revoke this mandate? The agent loses its authority immediately. This cannot be undone.'))) await answerMandate(m, 'revoke');
    }), 'danger'));
  }
  return el('div', { class: 'card' }, el('p', {}, el('span', { class: `badge ${kind}` }, state), ' ', el('code', {}, m.mandate_id)),
    el('dl', {}, facts.flatMap(([name, value]) => [el('dt', {}, name), el('dd', { class: value instanceof Node ? '' : 'mono' }, value)])),
    el('div', { class: 'actions' }, actions));
}
async function loadMandates() {
  const result = await signedFetch('GET', '/v1/mandates');
  if (!accepted('mandatesOut', result)) return;
  setOut('mandatesOut', '');
  const { mandates } = result.data;
  $('mandatesList').replaceChildren(...(mandates.length ? mandates.map(mandateCard) : [el('p', { class: 'hint' }, t('No mandates yet.'))]));
}
on('btnMandates', 'mandatesOut', loadMandates);

// ---------- approvals ----------
/** What waits for this person, and its number on the tab. */
async function fetchWaiting() {
  const { status, data } = await signedFetch('GET', '/v1/approvals/pending');
  const pending = status === 200 ? data.pending : [];
  $('approvalsCount').textContent = pending.length || '';
  $('approvalsCount').hidden = !pending.length;
  return pending;
}
async function loadApprovals() {
  requireKey();
  const pending = await fetchWaiting();
  $('approvalsList').replaceChildren(...(pending.length ? pending.map(({ commitment_id: cid, commitment: c, created_at }) =>
    el('div', { class: 'card' },
      el('p', {}, el('strong', {}, labelOf(c) || t(c.kind)), ' ', el('span', { class: 'mono' }, cid)),
      el('p', {}, t('Amount: {0}', amountOf(c) || t('not stated'))),
      el('p', { class: 'hint' }, c.parties.map((p) => p.role).join(' · '), ' · ', time(created_at)),
      button(t('Review and sign'), run('approvalsOut', () => openCommitment(cid)), 'primary')))
    : [el('p', { class: 'hint' }, t('Nothing waiting for you.'))]));
}
on('btnApprovals', 'approvalsOut', async () => { setOut('approvalsOut', ''); await loadApprovals(); });

/** Keeps the page up to date while somebody looks at it. */
async function refresh() {
  if (document.hidden || !isRegistered()) return;
  if (visible('approvals')) await loadApprovals(); else await fetchWaiting();
  // Not under the hands of somebody who fills in a field.
  if (!opened || !visible('commitments') || $('cView').contains(document.activeElement)) return;
  const { cid, data } = opened;
  const now = await fetchCommitment(cid);
  if (now && opened && opened.cid === cid && JSON.stringify(now) !== JSON.stringify(data)) await showCommitment(cid, now);
}
setInterval(() => refresh().catch(() => { /* the next one may succeed */ }), REFRESH_MS);
document.addEventListener('visibilitychange', () => refresh().catch(() => {}));

function forgetWhatWasShown() {
  opened = null;
  knownTerms.clear();
  for (const id of ['cView', 'cList', 'eView', 'mandatesList', 'approvalsList', 'nParties']) $(id).replaceChildren();
  $('approvalsCount').hidden = true;
}

// ---------- versions ----------
on('btnChain', 'chainOut', async () => {
  const cid = $('chainCid').value.trim();
  if (!cid) throw new Error(t('Enter a commitment_id: sha256: and 64 characters.'));
  $('chainView').replaceChildren();
  setOut('chainOut', '');
  const result = await readFetch(cpath(cid, '/chain'));
  if (!accepted('chainOut', result)) return;
  const { chain, head, root, pending_amendments: pending } = result.data;
  const link = (id) => el('td', { class: 'mono' }, button(id, run('chainOut', () => openCommitment(id)), 'link'));
  $('chainView').replaceChildren(
    table(['#', t('commitment'), t('status'), ''], chain.map((r, i) => [i + 1, link(r.commitment_id), statusBadge(r.status),
      r.commitment_id === head ? el('span', { class: 'badge ok' }, t('in force')) : r.commitment_id === root ? el('span', { class: 'badge' }, t('original')) : ''])),
    ...((pending || []).length ? [el('h3', {}, t('Amendments collecting signatures')), table([t('commitment'), t('created')], pending.map((p) => [link(p.commitment_id), time(p.created_at)]))] : []));
});

// ---------- verification ----------
const FIELDS = { receipt: 'vReceipt', commitment: 'vCommitment', keys: 'vWellKnown', mandates: 'vMandates', terms: 'vTerms', disclosure: 'vDisclosure', witnesses: 'vWitnesses' };
const NAMES = { receipt: 'Receipt', commitment: 'Commitment', keys: 'Keys of the notary', mandates: 'Mandates', terms: 'Terms proof', disclosure: 'Disclosure proof', witnesses: 'Trusted witnesses' };
const setField = (kind, value) => { $(FIELDS[kind]).value = value ? JSON.stringify(value, null, 2) : ''; };
/** Which part of the check a file is for. */
function kindOf(value) {
  const has = (...names) => names.every((n) => value && value[n] !== undefined);
  const first = Array.isArray(value) ? value[0] : value;
  if (has('checkpoint', 'leaf_hash')) return 'receipt';
  if (has('public_keys')) return 'keys';
  if (has('salt', 'terms')) return 'terms';
  if (has('leaf', 'inclusion_proof', 'evidence_root')) return 'disclosure';
  if (has('witnesses') || (first && first.witness_id)) return 'witnesses';
  if (has('mandates') || (first && (first.mandate_id || first.mandate))) return 'mandates';
  if (has('terms_hash', 'parties') || has('commitment')) return 'commitment';
  return null;
}
on('vFiles', 'verifyOut', async () => {
  const lines = [];
  for (const file of $('vFiles').files) {
    let value = null;
    try { value = JSON.parse(await file.text()); } catch (_) { /* reported below */ }
    const kind = kindOf(value);
    if (kind) setField(kind, kind === 'commitment' && value.commitment ? value.commitment : value);
    lines.push(kind ? `✓ ${file.name}: ${t(NAMES[kind])}` : `✗ ${file.name}: ${t('not a file that is needed here')}`);
  }
  $('vFiles').value = '';
  setOut('verifyOut', lines.join('\n'), lines.some((l) => l.startsWith('✗')) ? 'warn' : 'ok');
}, 'change');

async function pinKeys() {
  const wk = await publicJson('/.well-known/notary');
  const pinned = readStored(LS_WK);
  let note = '';
  if (pinned && pinned.wk.notary_id === wk.notary_id) {
    const known = new Set((pinned.wk.public_keys || []).map((k) => k.pubkey));
    const added = (wk.public_keys || []).filter((k) => !known.has(k.pubkey)).length;
    if (added) note = ' ' + t('{0} key(s) were added since you saved them on {1}: normal after a key rotation.', added, pinned.at);
  }
  localStorage.setItem(LS_WK, JSON.stringify({ at: new Date().toISOString().slice(0, 10), wk }));
  setField('keys', wk);
  $('wkPinInfo').textContent = t('Keys of {0} saved in this browser.', wk.notary_id) + note;
}
/** Verifies a receipt of the open commitment, with everything this person has for it. */
async function verifyOwn(receipt, commitment) {
  for (const kind of ['mandates', 'terms', 'disclosure', 'witnesses']) setField(kind, null);
  $('vMinWitnesses').value = '0';
  setField('receipt', receipt);
  setField('commitment', commitment);
  const agents = receipt.signatures.filter((s) => s.mandate_id || s.principal).map((s) => s.party_key_id);
  if (agents.length && currentKey) {
    const { status, data } = await signedFetch('GET', '/v1/mandates');
    const mandates = status === 200 ? data.mandates.map((m) => m.mandate).filter((m) => agents.includes(m.agent)) : [];
    if (mandates.length) setField('mandates', mandates);
  }
  if (!$('vWellKnown').value.trim()) await pinKeys();
  showTab('verify');
  $('btnVerify').click();
}
on('btnFetchWk', 'verifyOut', pinKeys);
on('btnFetchWitnesses', 'verifyOut', async () => {
  const data = await publicJson('/v1/log/witnesses');
  setField('witnesses', data);
  if ($('vMinWitnesses').value === '0' && data.witnesses.some((w) => w.active)) $('vMinWitnesses').value = '1';
});
async function checkSignedCheckpoint(cp, wk) {
  if (wk.notary_id && cp.notary_id !== wk.notary_id) throw new Error(t('the checkpoint is from the notary "{0}", expected "{1}"', cp.notary_id, wk.notary_id));
  await verifyCheckpoint(cp, wk.public_keys || []);
}
on('btnVerify', 'verifyOut', async () => {
  const receipt = parseJsonField('vReceipt', t(NAMES.receipt));
  const commitment = parseJsonField('vCommitment', t(NAMES.commitment));
  const wk = parseJsonField('vWellKnown', t(NAMES.keys), true);
  if (!wk) throw new Error(t('The keys of the notary are needed: add its /.well-known/notary document or press "Fetch keys from this notary". Without them a receipt only proves that it agrees with itself.'));
  const mandates = listOf(parseJsonField('vMandates', t(NAMES.mandates), true), 'mandates').map((m) => m.mandate || m);
  const termsProof = parseJsonField('vTerms', t(NAMES.terms), true);
  const disclosure = parseJsonField('vDisclosure', t(NAMES.disclosure), true);
  const witnesses = listOf(parseJsonField('vWitnesses', t(NAMES.witnesses), true), 'witnesses');
  const minWitnesses = Math.max(0, parseInt($('vMinWitnesses').value || '0', 10) || 0);

  const cp = receipt.checkpoint;
  await checkSignedCheckpoint(cp, wk);
  const report = await verifyReceipt({
    receipt, commitment, publicKeys: wk.public_keys || [], mandates, termsProof, disclosure, witnesses, minWitnesses, allowIncomplete: true,
  });
  const lines = [
    t('✓ the commitment matches its commitment_id'),
    t('✓ log entry #{0} is about this commitment: {1}', report.leaf_index, report.event),
    t('✓ the entry is in the log of {0} (tree size {1}, checkpoint {2})', report.notary_id, report.tree_size, cp.timestamp),
    t('✓ the checkpoint is signed by a published key of the notary'),
  ];
  for (const s of receipt.signatures || []) {
    const how = s.signed_by === 'agent' ? t('agent, under a mandate') : s.principal ? t('principal of the agent') : t('in person');
    lines.push(t('✓ signature of {0} ({1})', shortId(s.party_key_id), how));
  }
  lines.push(...report.warnings.map((w) => `! ${w}`));
  const missing = report.missing_signatures;
  if (missing.length) lines.push(t('! still without a signature from {0}', missing.map(shortId).join(', ')));
  if (report.terms_verified) lines.push(t('✓ the terms match terms_hash'));
  if (report.disclosure_verified) lines.push(t('✓ the disclosed evidence belongs to evidence_root'));
  if ((receipt.timestamp_anchors || []).length || (cp.timestamp_anchors || []).length) {
    lines.push(t('i timestamps of an external authority are attached (check them with its tools)'));
  }
  if (witnesses.length || minWitnesses) {
    lines.push(t('✓ cosigned by {0} trusted witness(es): {1}', report.verified_witnesses.length, report.verified_witnesses.join(', ') || '—'));
  }
  if (missing.length) setOut('verifyOut', t('GENUINE, BUT NOT IN FORCE: not everyone has signed') + '\n' + lines.join('\n'), 'warn');
  else setOut('verifyOut', t('VALID') + '\n' + lines.join('\n'), 'ok');
});

// ---------- public log ----------
$('btnForgetCp').addEventListener('click', () => {
  localStorage.removeItem(LS_CP);
  $('logStatus').replaceChildren(el('p', { class: 'hint' }, t('Remembered checkpoint cleared.')));
});
async function checkHistory(old, cp) {
  if (cp.tree_size < old.tree_size) throw new Error(t('the log shrank from {0} to {1} entries', old.tree_size, cp.tree_size));
  const proof = cp.tree_size === old.tree_size ? [] : (await publicJson(`/v1/log/proof/consistency?from=${old.tree_size}&to=${cp.tree_size}`)).consistency_proof;
  await checkConsistency(old.tree_size, cp.tree_size, old.root_hash, cp.root_hash, proof || []);
}
on('btnLog', 'logOut', async () => {
  $('logStatus').replaceChildren();
  setOut('logOut', '');
  const [wk, cp] = await Promise.all([publicJson('/.well-known/notary'), publicJson('/v1/log/checkpoint')]);
  const pinned = readStored(LS_WK);
  await checkSignedCheckpoint(cp, pinned && pinned.wk.notary_id === wk.notary_id ? pinned.wk : wk);
  const lines = [
    el('p', {}, el('span', { class: 'badge ok' }, t('signed')), ' ', t('{0} · {1} entries', cp.notary_id, cp.tree_size), ' · ', time(cp.timestamp)),
    el('p', { class: 'mono' }, cp.root_hash),
  ];
  const old = readStored(LS_CP);
  let consistent = true;
  if (old && old.notary_id === cp.notary_id && old.tree_size > 0) {
    try {
      await checkHistory(old, cp);
      lines.push(el('p', { class: 'ok' }, t('✓ consistent with the checkpoint you saw on {0} ({1} entries)', old.seen_at, old.tree_size)));
    } catch (e) {
      consistent = false;
      lines.push(el('div', { class: 'notice err' }, t('History check FAILED: {0}. The notary may be showing a rewritten log. Keep your receipts and report this checkpoint to independent witnesses.', e.message)));
    }
  } else {
    lines.push(el('p', { class: 'hint' }, t('First checkpoint seen in this browser — remembered for the next check.')));
  }
  if (consistent) localStorage.setItem(LS_CP, JSON.stringify({ notary_id: cp.notary_id, tree_size: cp.tree_size, root_hash: cp.root_hash, seen_at: new Date().toISOString().slice(0, 16).replace('T', ' ') + ' UTC' }));
  if ((cp.witness_cosignatures || []).length) lines.push(el('p', { class: 'hint' }, t('Witnesses that cosigned it: {0}', cp.witness_cosignatures.length)));
  $('logStatus').replaceChildren(...lines);

  const { entries } = await publicJson(`/v1/log/entries?from=${Math.max(0, cp.tree_size - 20)}&to=${cp.tree_size}`);
  $('logEntries').replaceChildren(table(['#', t('entry'), t('subject'), t('time')], entries.reverse().map(({ leaf_index, entry: e }) =>
    [leaf_index, e.entry_type, mono(shortId(e.commitment_id || e.mandate_id || e.key_id)), time(e.timestamp)])));
});

// ---------- witnesses and their administration ----------
async function showWitnesses(box, admin) {
  const { witnesses } = await publicJson('/v1/log/witnesses');
  if (!witnesses.length) { $(box).replaceChildren(el('p', { class: 'hint' }, t('No witnesses registered yet.'))); return; }
  $(box).replaceChildren(table(['witness_id', t('key'), t('address'), t('status'), ...(admin ? [''] : [])], witnesses.map((w) => [
    mono(w.witness_id), mono(shortId(w.pubkey)), w.endpoint_url || '—',
    el('span', { class: `badge ${w.active ? 'ok' : 'err'}` }, w.active ? t('active') : t('revoked')),
    ...(admin ? [el('div', { class: 'actions' },
      button(t('Edit'), () => { [$('wId').value, $('wPubkey').value, $('wEndpoint').value] = [w.witness_id, w.pubkey, w.endpoint_url || '']; $('wId').focus(); }),
      w.active ? button(t('Revoke'), run('witnessOut', async () => {
        if (!confirm(t('Revoke the witness "{0}"? Its cosignatures are no longer accepted.', w.witness_id))) return;
        if (await adminFetch('DELETE', `/v1/log/witnesses/${encodeURIComponent(w.witness_id)}`)) setOut('witnessOut', t('Witness "{0}" revoked.', w.witness_id), 'ok');
      }), 'danger') : null)] : []),
  ])));
}
async function showWitnessed(box, admin) {
  const { policy, logs } = await publicJson('/v1/witness/logs');
  const rule = el('p', { class: 'hint' }, { open: t('New requests are accepted at once.'), approval: t('The administrator approves new requests.'), off: t('New requests are refused.') }[policy]);
  if (!logs.length) { $(box).replaceChildren(rule, el('p', { class: 'hint' }, t('Nobody has asked yet.'))); return; }
  const set = (log, active) => run('witnessedOut', async () => {
    if (!active && !confirm(t('Stop being the witness of "{0}"? It can ask again only after you allow it here.', log.notary_id))) return;
    if (await adminFetch('POST', `/v1/witness/logs/${encodeURIComponent(log.notary_id)}`, { active }, 'witnessedOut')) setOut('witnessedOut', active ? t('This notary is now a witness of "{0}".', log.notary_id) : t('This notary is no longer a witness of "{0}".', log.notary_id), 'ok');
  });
  const states = { active: ['ok', t('active')], pending: ['warn', t('waiting for approval')], blocked: ['err', t('refused')] };
  $(box).replaceChildren(rule, table([t('notary'), t('entries seen'), t('last cosigned'), t('status'), ...(admin ? [''] : [])], logs.map((log) => [
    mono(log.notary_id), log.tree_size, log.seen_at ? time(log.seen_at) : '—',
    el('span', { class: `badge ${states[log.status][0]}` }, states[log.status][1]),
    ...(admin ? [el('div', { class: 'actions' },
      log.status === 'active' ? null : button(t('Agree'), set(log, true)),
      log.status === 'blocked' ? null : button(t('Refuse'), set(log, false), 'danger'))] : []),
  ])));
}
async function adminFetch(method, path, body, out = 'witnessOut') {
  const token = $('wAdminToken').value.trim();
  if (!token) throw new Error(t('Enter the admin token first.'));
  const result = await answer(await fetch(path, {
    method, headers: { 'content-type': 'application/json', 'x-notary-admin-token': token }, body: body && JSON.stringify(body),
  }));
  if (!accepted(out, result)) return false;
  await Promise.all([showWitnesses('adminWitnesses', true), showWitnessed('adminWitnessed', true)]);
  return true;
}
on('btnSaveWitness', 'witnessOut', async () => {
  const [witness_id, pubkey, endpoint] = ['wId', 'wPubkey', 'wEndpoint'].map((id) => $(id).value.trim());
  if (!witness_id || !KEY_ID.test(pubkey)) throw new Error(t('A witness needs an ID and a key that looks like ed25519:…'));
  if (await adminFetch('POST', '/v1/log/witnesses', { witness_id, pubkey, endpoint_url: endpoint || null })) setOut('witnessOut', t('Witness "{0}" saved.', witness_id), 'ok');
});

// ---------- start ----------
preferences(() => {
  // Texts written by scripts: drop messages, draw the rest again.
  document.querySelectorAll('pre[aria-live]').forEach((p) => { if (p.id) setOut(p.id, ''); });
  const parties = [...document.querySelectorAll('#nParties .party')].map((row) => ({ key_id: valueIn(row, 'key_id').value, role: valueIn(row, 'role').value, must_sign: valueIn(row, 'must_sign').checked }));
  setParties(parties);
  const terms = [...document.querySelectorAll('#nFields .term')].map((row) => [valueIn(row, 'name').value, valueIn(row, 'value').value]);
  $('nFields').replaceChildren();
  terms.forEach((term) => addTerm(...term));
  $('wkPinInfo').textContent = '';
  for (const id of ['chainView', 'eView', 'logStatus', 'logEntries']) $(id).replaceChildren();
  updateKeyUI();
  showTab(location.hash.slice(1));
  if (opened) showCommitment(opened.cid, opened.data);
});
(async () => {
  try {
    await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign']);
    await crypto.subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
  } catch (_) { $('cryptoNotice').hidden = false; }
  const saved = readStored(LS_KEY);
  if (saved) currentKey = await checkKey(saved).catch(() => null);
  const pinned = readStored(LS_WK);
  if (pinned) {
    setField('keys', pinned.wk);
    $('wkPinInfo').textContent = t('Using keys of {0} saved on {1}.', pinned.wk.notary_id, pinned.at);
  }
  addTerm();
  updateKeyUI();
  const tab = location.hash.slice(1);
  showTab($('tab-' + tab) ? tab : 'keys');
  refresh().catch(() => {});
})();
