use crate::timestamp::Timestamp;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::error::CoreError;

/// Ed25519 key pair strictly for signing (never used for encryption).
#[derive(Clone)]
pub struct SigningKeyPair {
    pub signing_key: SigningKey,
}

impl SigningKeyPair {
    /// Generate a fresh random Ed25519 signing key pair.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::from_bytes(&seed)
    }

    /// Construct from a 32-byte seed.
    pub fn from_bytes(secret: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(secret),
        }
    }

    /// Export 32-byte secret seed.
    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Export 32-byte public key.
    pub fn public_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Content-addressed `key_id` (`"ed25519:<base64url-nopad>"`).
    pub fn key_id(&self) -> String {
        key_id_from_ed25519_pubkey(&self.public_bytes())
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }
}

/// X25519 key pair strictly for HPKE envelope encryption (never used for signing).
#[derive(Clone)]
pub struct EncryptionKeyPair {
    pub secret: X25519StaticSecret,
    pub public: X25519PublicKey,
}

impl EncryptionKeyPair {
    /// Generate a fresh random X25519 encryption key pair.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self::from_bytes(&bytes)
    }

    /// Construct from 32-byte secret scalar.
    pub fn from_bytes(secret_bytes: &[u8; 32]) -> Self {
        let secret = X25519StaticSecret::from(*secret_bytes);
        let public = X25519PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    pub fn enc_pubkey_string(&self) -> String {
        enc_pubkey_to_string(&self.public_bytes())
    }
}

/// Format Ed25519 public key bytes as `"ed25519:<base64url-nopad>"`.
pub fn key_id_from_ed25519_pubkey(pubkey: &[u8; 32]) -> String {
    format!("ed25519:{}", URL_SAFE_NO_PAD.encode(pubkey))
}

/// Parse `"ed25519:<base64url-nopad>"` into 32 raw bytes.
pub fn ed25519_pubkey_from_key_id(key_id: &str) -> Result<[u8; 32], CoreError> {
    let encoded = key_id
        .strip_prefix("ed25519:")
        .ok_or_else(|| CoreError::InvalidKey(format!("missing 'ed25519:' prefix in '{key_id}'")))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| CoreError::InvalidKey(format!("invalid base64url in '{key_id}': {e}")))?;
    bytes
        .try_into()
        .map_err(|_| CoreError::InvalidKey(format!("expected 32 bytes in '{key_id}'")))
}

/// Format X25519 public key bytes as `"x25519:<base64url-nopad>"`.
pub fn enc_pubkey_to_string(pubkey: &[u8; 32]) -> String {
    format!("x25519:{}", URL_SAFE_NO_PAD.encode(pubkey))
}

/// Parse `"x25519:<base64url-nopad>"` into 32 raw bytes.
pub fn enc_pubkey_from_string(s: &str) -> Result<[u8; 32], CoreError> {
    let encoded = s
        .strip_prefix("x25519:")
        .ok_or_else(|| CoreError::InvalidKey(format!("missing 'x25519:' prefix in '{s}'")))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| CoreError::InvalidKey(format!("invalid base64url in '{s}': {e}")))?;
    bytes
        .try_into()
        .map_err(|_| CoreError::InvalidKey(format!("expected 32 bytes in '{s}'")))
}

fn encode_sig(sig: Signature) -> String {
    format!("ed25519sig:{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

fn decode_sig(sig_str: &str) -> Result<Signature, CoreError> {
    let encoded = sig_str.strip_prefix("ed25519sig:").unwrap_or(sig_str);
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| CoreError::InvalidSignature(format!("invalid signature base64url: {e}")))?;
    let arr: [u8; 64] = bytes
        .try_into()
        .map_err(|_| CoreError::InvalidSignature("expected 64-byte Ed25519 signature".into()))?;
    Ok(Signature::from_bytes(&arr))
}

pub fn sign_raw_bytes(key: &SigningKeyPair, msg: &[u8]) -> [u8; 64] {
    key.signing_key.sign(msg).to_bytes()
}

pub fn verify_raw_bytes(key_id: &str, msg: &[u8], sig: &[u8; 64]) -> Result<(), CoreError> {
    let pub_bytes = ed25519_pubkey_from_key_id(key_id)?;
    let vk = VerifyingKey::from_bytes(&pub_bytes)
        .map_err(|e| CoreError::InvalidKey(format!("invalid Ed25519 pubkey: {e}")))?;
    let sig = Signature::from_bytes(sig);
    vk.verify(msg, &sig)
        .map_err(|e| CoreError::InvalidSignature(format!("Ed25519 verification failed: {e}")))
}

fn sign_raw(key: &SigningKeyPair, msg: &[u8]) -> String {
    encode_sig(key.signing_key.sign(msg))
}

fn verify_raw(key_id: &str, msg: &[u8], sig_str: &str) -> Result<(), CoreError> {
    let pub_bytes = ed25519_pubkey_from_key_id(key_id)?;
    let vk = VerifyingKey::from_bytes(&pub_bytes)
        .map_err(|e| CoreError::InvalidKey(format!("invalid Ed25519 pubkey: {e}")))?;
    let sig = decode_sig(sig_str)?;
    vk.verify(msg, &sig)
        .map_err(|e| CoreError::InvalidSignature(format!("Ed25519 verification failed: {e}")))
}

/// Domain-separated commitment signature:
/// `msg = "NOTARY-v1/commit\0" || commitment_id || terms_hash || parties_hash`
pub fn commitment_signing_message(
    commitment_id: &str,
    terms_hash: &str,
    parties_hash: &str,
) -> Vec<u8> {
    let mut msg =
        Vec::with_capacity(17 + commitment_id.len() + terms_hash.len() + parties_hash.len());
    msg.extend_from_slice(b"NOTARY-v1/commit\0");
    msg.extend_from_slice(commitment_id.as_bytes());
    msg.extend_from_slice(terms_hash.as_bytes());
    msg.extend_from_slice(parties_hash.as_bytes());
    msg
}

pub fn sign_commitment(
    key: &SigningKeyPair,
    commitment_id: &str,
    terms_hash: &str,
    parties_hash: &str,
) -> String {
    let msg = commitment_signing_message(commitment_id, terms_hash, parties_hash);
    sign_raw(key, &msg)
}

pub fn verify_commitment_signature(
    key_id: &str,
    commitment_id: &str,
    terms_hash: &str,
    parties_hash: &str,
    signature: &str,
) -> Result<(), CoreError> {
    let msg = commitment_signing_message(commitment_id, terms_hash, parties_hash);
    verify_raw(key_id, &msg, signature)
}

/// Domain-separated event signature:
/// `msg = "NOTARY-v1/event\0" || commitment_id || "\0" || event_type || "\0" || payload_hash`
pub fn event_signing_message(commitment_id: &str, event_type: &str, payload_hash: &str) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"NOTARY-v1/event\0");
    msg.extend_from_slice(commitment_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(event_type.as_bytes());
    msg.push(0);
    msg.extend_from_slice(payload_hash.as_bytes());
    msg
}

pub fn sign_event(
    key: &SigningKeyPair,
    commitment_id: &str,
    event_type: &str,
    payload_hash: &str,
) -> String {
    let msg = event_signing_message(commitment_id, event_type, payload_hash);
    sign_raw(key, &msg)
}

pub fn verify_event_signature(
    key_id: &str,
    commitment_id: &str,
    event_type: &str,
    payload_hash: &str,
    signature: &str,
) -> Result<(), CoreError> {
    let msg = event_signing_message(commitment_id, event_type, payload_hash);
    verify_raw(key_id, &msg, signature)
}

/// Domain-separated mandate signature:
/// `msg = "NOTARY-v1/mandate\0" || mandate_id`
pub fn sign_mandate(key: &SigningKeyPair, mandate_id: &str) -> String {
    let mut msg = Vec::with_capacity(18 + mandate_id.len());
    msg.extend_from_slice(b"NOTARY-v1/mandate\0");
    msg.extend_from_slice(mandate_id.as_bytes());
    sign_raw(key, &msg)
}

pub fn verify_mandate_signature(
    principal_key_id: &str,
    mandate_id: &str,
    signature: &str,
) -> Result<(), CoreError> {
    let mut msg = Vec::with_capacity(18 + mandate_id.len());
    msg.extend_from_slice(b"NOTARY-v1/mandate\0");
    msg.extend_from_slice(mandate_id.as_bytes());
    verify_raw(principal_key_id, &msg, signature)
}

/// Domain-separated acceptance of a mandate by its agent:
/// `msg = "NOTARY-v1/mandate-accept\0" || mandate_id`
///
/// Without it a mandate has no effect: a principal cannot appoint itself over someone's key.
pub fn sign_mandate_acceptance(agent_key: &SigningKeyPair, mandate_id: &str) -> String {
    sign_raw(agent_key, &mandate_acceptance_message(mandate_id))
}

pub fn verify_mandate_acceptance(
    agent_key_id: &str,
    mandate_id: &str,
    signature: &str,
) -> Result<(), CoreError> {
    verify_raw(
        agent_key_id,
        &mandate_acceptance_message(mandate_id),
        signature,
    )
}

fn mandate_acceptance_message(mandate_id: &str) -> Vec<u8> {
    [
        b"NOTARY-v1/mandate-accept\0".as_slice(),
        mandate_id.as_bytes(),
    ]
    .concat()
}

/// Proof that the holder of the new key takes part in a rotation, signed with the **new** key:
/// `msg = "NOTARY-v1/key-rotate-accept\0" || old_key_id || "\0" || new_key_id`
pub fn sign_key_rotation_acceptance(
    new_key: &SigningKeyPair,
    old_key_id: &str,
    new_key_id: &str,
) -> String {
    sign_raw(
        new_key,
        &rotation_acceptance_message(old_key_id, new_key_id),
    )
}

pub fn verify_key_rotation_acceptance(
    old_key_id: &str,
    new_key_id: &str,
    signature: &str,
) -> Result<(), CoreError> {
    verify_raw(
        new_key_id,
        &rotation_acceptance_message(old_key_id, new_key_id),
        signature,
    )
}

fn rotation_acceptance_message(old_key_id: &str, new_key_id: &str) -> Vec<u8> {
    [
        b"NOTARY-v1/key-rotate-accept\0".as_slice(),
        old_key_id.as_bytes(),
        b"\0",
        new_key_id.as_bytes(),
    ]
    .concat()
}

/// Domain-separated checkpoint signature:
/// `msg = "NOTARY-v1/checkpoint\0" || checkpoint_payload_jcs`
pub fn sign_checkpoint(key: &SigningKeyPair, checkpoint_payload_jcs: &str) -> String {
    let mut msg = Vec::with_capacity(21 + checkpoint_payload_jcs.len());
    msg.extend_from_slice(b"NOTARY-v1/checkpoint\0");
    msg.extend_from_slice(checkpoint_payload_jcs.as_bytes());
    sign_raw(key, &msg)
}

pub fn verify_checkpoint_signature(
    notary_key_id: &str,
    checkpoint_payload_jcs: &str,
    signature: &str,
) -> Result<(), CoreError> {
    let mut msg = Vec::with_capacity(21 + checkpoint_payload_jcs.len());
    msg.extend_from_slice(b"NOTARY-v1/checkpoint\0");
    msg.extend_from_slice(checkpoint_payload_jcs.as_bytes());
    verify_raw(notary_key_id, &msg, signature)
}

/// Domain-separated HTTP request signature:
/// `msg = "NOTARY-v1/http\0" || method || "\0" || path_and_query || "\0" || timestamp || "\0" || nonce || "\0" || body_sha256_hex`
pub fn http_signing_message(
    method: &str,
    path_and_query: &str,
    timestamp: &str,
    nonce: &str,
    body_sha256_hex: &str,
) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"NOTARY-v1/http\0");
    msg.extend_from_slice(method.as_bytes());
    msg.push(0);
    msg.extend_from_slice(path_and_query.as_bytes());
    msg.push(0);
    msg.extend_from_slice(timestamp.as_bytes());
    msg.push(0);
    msg.extend_from_slice(nonce.as_bytes());
    msg.push(0);
    msg.extend_from_slice(body_sha256_hex.as_bytes());
    msg
}

pub fn sign_http_request(
    key: &SigningKeyPair,
    method: &str,
    path_and_query: &str,
    timestamp: &str,
    nonce: &str,
    body_sha256_hex: &str,
) -> String {
    let msg = http_signing_message(method, path_and_query, timestamp, nonce, body_sha256_hex);
    sign_raw(key, &msg)
}

pub fn verify_http_request_signature(
    key_id: &str,
    method: &str,
    path_and_query: &str,
    timestamp: &str,
    nonce: &str,
    body_sha256_hex: &str,
    signature: &str,
) -> Result<(), CoreError> {
    let msg = http_signing_message(method, path_and_query, timestamp, nonce, body_sha256_hex);
    verify_raw(key_id, &msg, signature)
}

/// Domain-separated key rotation signature:
/// `msg = "NOTARY-v1/key-rotate\0" || old_key_id || "\0" || new_key_id`
pub fn sign_key_rotation(key: &SigningKeyPair, old_key_id: &str, new_key_id: &str) -> String {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"NOTARY-v1/key-rotate\0");
    msg.extend_from_slice(old_key_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(new_key_id.as_bytes());
    sign_raw(key, &msg)
}

pub fn verify_key_rotation(
    old_key_id: &str,
    new_key_id: &str,
    signature: &str,
) -> Result<(), CoreError> {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"NOTARY-v1/key-rotate\0");
    msg.extend_from_slice(old_key_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(new_key_id.as_bytes());
    verify_raw(old_key_id, &msg, signature)
}

/// Domain-separated key revocation signature:
/// `msg = "NOTARY-v1/key-revoke\0" || key_id`
pub fn sign_key_revocation(key: &SigningKeyPair, key_id: &str) -> String {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"NOTARY-v1/key-revoke\0");
    msg.extend_from_slice(key_id.as_bytes());
    sign_raw(key, &msg)
}

pub fn verify_key_revocation(key_id: &str, signature: &str) -> Result<(), CoreError> {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"NOTARY-v1/key-revoke\0");
    msg.extend_from_slice(key_id.as_bytes());
    verify_raw(key_id, &msg, signature)
}

/// Domain-separated mandate revocation signature:
/// `msg = "NOTARY-v1/mandate-revoke\0" || mandate_id`
pub fn sign_mandate_revocation(key: &SigningKeyPair, mandate_id: &str) -> String {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"NOTARY-v1/mandate-revoke\0");
    msg.extend_from_slice(mandate_id.as_bytes());
    sign_raw(key, &msg)
}

pub fn verify_mandate_revocation(
    principal_key_id: &str,
    mandate_id: &str,
    signature: &str,
) -> Result<(), CoreError> {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"NOTARY-v1/mandate-revoke\0");
    msg.extend_from_slice(mandate_id.as_bytes());
    verify_raw(principal_key_id, &msg, signature)
}

/// Format a witness timestamp consistently (truncated to microseconds, RFC 3339 UTC).
pub fn witness_timestamp_rfc3339(ts: Timestamp) -> String {
    ts.trunc_micros().to_string()
}

/// Domain-separated witness checkpoint cosignature (legacy, without witness timestamp):
/// `msg = "NOTARY-v1/witness\0" || checkpoint_payload_jcs`
pub fn sign_witness_checkpoint(key: &SigningKeyPair, checkpoint_payload_jcs: &str) -> String {
    let mut msg = Vec::with_capacity(18 + checkpoint_payload_jcs.len());
    msg.extend_from_slice(b"NOTARY-v1/witness\0");
    msg.extend_from_slice(checkpoint_payload_jcs.as_bytes());
    sign_raw(key, &msg)
}

pub fn verify_witness_checkpoint(
    witness_key_id: &str,
    checkpoint_payload_jcs: &str,
    signature: &str,
) -> Result<(), CoreError> {
    let mut msg = Vec::with_capacity(18 + checkpoint_payload_jcs.len());
    msg.extend_from_slice(b"NOTARY-v1/witness\0");
    msg.extend_from_slice(checkpoint_payload_jcs.as_bytes());
    verify_raw(witness_key_id, &msg, signature)
}

/// Domain-separated timestamp-bound witness checkpoint cosignature:
/// `msg = "NOTARY-v1/witness\0" || checkpoint_payload_jcs || "\0" || witness_timestamp_rfc3339`
pub fn sign_witness_checkpoint_at(
    key: &SigningKeyPair,
    checkpoint_payload_jcs: &str,
    witness_timestamp: Timestamp,
) -> String {
    let ts_str = witness_timestamp_rfc3339(witness_timestamp);
    let mut msg = Vec::with_capacity(19 + checkpoint_payload_jcs.len() + ts_str.len());
    msg.extend_from_slice(b"NOTARY-v1/witness\0");
    msg.extend_from_slice(checkpoint_payload_jcs.as_bytes());
    msg.push(0);
    msg.extend_from_slice(ts_str.as_bytes());
    sign_raw(key, &msg)
}

pub fn verify_witness_checkpoint_at(
    witness_key_id: &str,
    checkpoint_payload_jcs: &str,
    witness_timestamp: Timestamp,
    signature: &str,
) -> Result<(), CoreError> {
    let ts_str = witness_timestamp_rfc3339(witness_timestamp);
    let mut msg = Vec::with_capacity(19 + checkpoint_payload_jcs.len() + ts_str.len());
    msg.extend_from_slice(b"NOTARY-v1/witness\0");
    msg.extend_from_slice(checkpoint_payload_jcs.as_bytes());
    msg.push(0);
    msg.extend_from_slice(ts_str.as_bytes());
    verify_raw(witness_key_id, &msg, signature)
}

/// Domain-separated identity attestation signature (L1/L2/L3 QES):
/// `msg = "NOTARY-v1/attest\0" || subject_key_id || "\0" || level || "\0" || provider_id || "\0" || cert_fingerprint`
pub fn sign_identity_attestation(
    provider_key: &SigningKeyPair,
    subject_key_id: &str,
    level: &str,
    provider_id: &str,
    cert_fingerprint: &str,
) -> String {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"NOTARY-v1/attest\0");
    msg.extend_from_slice(subject_key_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(level.as_bytes());
    msg.push(0);
    msg.extend_from_slice(provider_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(cert_fingerprint.as_bytes());
    sign_raw(provider_key, &msg)
}

pub fn verify_identity_attestation(
    provider_key_id: &str,
    subject_key_id: &str,
    level: &str,
    provider_id: &str,
    cert_fingerprint: &str,
    signature: &str,
) -> Result<(), CoreError> {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"NOTARY-v1/attest\0");
    msg.extend_from_slice(subject_key_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(level.as_bytes());
    msg.push(0);
    msg.extend_from_slice(provider_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(cert_fingerprint.as_bytes());
    verify_raw(provider_key_id, &msg, signature)
}

/// Domain-separated cross-notary federation cosignature:
/// `msg = "NOTARY-v1/federation\0" || peer_checkpoint_payload_jcs`
pub fn sign_federation_cosignature(
    notary_key: &SigningKeyPair,
    peer_checkpoint_payload_jcs: &str,
) -> String {
    let mut msg = Vec::with_capacity(21 + peer_checkpoint_payload_jcs.len());
    msg.extend_from_slice(b"NOTARY-v1/federation\0");
    msg.extend_from_slice(peer_checkpoint_payload_jcs.as_bytes());
    sign_raw(notary_key, &msg)
}

pub fn verify_federation_cosignature(
    cosigner_key_id: &str,
    peer_checkpoint_payload_jcs: &str,
    signature: &str,
) -> Result<(), CoreError> {
    let mut msg = Vec::with_capacity(21 + peer_checkpoint_payload_jcs.len());
    msg.extend_from_slice(b"NOTARY-v1/federation\0");
    msg.extend_from_slice(peer_checkpoint_payload_jcs.as_bytes());
    verify_raw(cosigner_key_id, &msg, signature)
}
