use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::jcs::parse_sha256_prefixed;
use crate::keys::{SigningKeyPair, ed25519_pubkey_from_key_id, sign_raw_bytes, verify_raw_bytes};

/// C2SP signed-note Ed25519 log key type byte.
pub const C2SP_KEY_TYPE_ED25519: u8 = 0x01;
/// C2SP `cosignature/v1` witness key type byte.
pub const C2SP_KEY_TYPE_COSIGNATURE_V1: u8 = 0x04;

/// Format a C2SP `tlog-checkpoint` body:
/// `<origin>\n<tree_size>\n<base64(root_hash)>\n`
pub fn format_c2sp_checkpoint_body(
    notary_id: &str,
    tree_size: u64,
    root_hash: &str,
) -> Result<String, CoreError> {
    let root_bytes = parse_sha256_prefixed(root_hash)?;
    let root_b64 = B64.encode(root_bytes);
    Ok(format!("{notary_id}\n{tree_size}\n{root_b64}\n"))
}

/// Compute the 4-byte C2SP signed-note key hash:
/// `SHA-256(name || "\n" || [key_type] || pubkey_raw)[0..4]`
pub fn c2sp_key_hash(name: &str, key_type: u8, pubkey_raw: &[u8; 32]) -> [u8; 4] {
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    hasher.update(b"\n");
    hasher.update([key_type]);
    hasher.update(pubkey_raw);
    let digest = hasher.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Format a C2SP verifier key string: `<name>+<key_hash_hex>+<base64([key_type] || pubkey)>`.
pub fn c2sp_verifier_key(name: &str, key_id: &str, key_type: u8) -> Result<String, CoreError> {
    let pub_raw = ed25519_pubkey_from_key_id(key_id)?;
    let kh = c2sp_key_hash(name, key_type, &pub_raw);
    let mut payload = Vec::with_capacity(33);
    payload.push(key_type);
    payload.extend_from_slice(&pub_raw);
    Ok(format!(
        "{name}+{}+{}",
        hex::encode(kh),
        B64.encode(payload)
    ))
}

/// Format a C2SP Ed25519 note signature line from a raw 64-byte signature over `body`.
pub fn format_c2sp_note_line(
    name: &str,
    key_id: &str,
    sig: &[u8; 64],
) -> Result<String, CoreError> {
    let pub_raw = ed25519_pubkey_from_key_id(key_id)?;
    let kh = c2sp_key_hash(name, C2SP_KEY_TYPE_ED25519, &pub_raw);
    let mut buf = Vec::with_capacity(68);
    buf.extend_from_slice(&kh);
    buf.extend_from_slice(sig);
    Ok(format!("\u{2014} {name} {}", B64.encode(buf)))
}

/// Sign a C2SP `tlog-checkpoint` body with an Ed25519 key (`key_type = 0x01`).
pub fn sign_c2sp_note_line(key: &SigningKeyPair, name: &str, body: &str) -> String {
    let pub_raw = key.public_bytes();
    let kh = c2sp_key_hash(name, C2SP_KEY_TYPE_ED25519, &pub_raw);
    let sig = sign_raw_bytes(key, body.as_bytes());
    let mut buf = Vec::with_capacity(68);
    buf.extend_from_slice(&kh);
    buf.extend_from_slice(&sig);
    format!("\u{2014} {name} {}", B64.encode(buf))
}

fn parse_sig_line(sig_line: &str, expected_name: &str) -> Result<Vec<u8>, CoreError> {
    let rest = sig_line.strip_prefix("\u{2014} ").ok_or_else(|| {
        CoreError::InvalidSignature("C2SP signature line missing '— ' prefix".into())
    })?;
    let (name, b64) = rest
        .split_once(' ')
        .ok_or_else(|| CoreError::InvalidSignature("C2SP signature line missing space".into()))?;
    if name != expected_name {
        return Err(CoreError::InvalidSignature(format!(
            "C2SP signature name mismatch: got '{name}', expected '{expected_name}'"
        )));
    }
    B64.decode(b64.trim())
        .map_err(|e| CoreError::InvalidSignature(format!("invalid C2SP base64: {e}")))
}

/// Verify a C2SP Ed25519 note signature line over `body`.
pub fn verify_c2sp_note_line(
    name: &str,
    key_id: &str,
    body: &str,
    sig_line: &str,
) -> Result<(), CoreError> {
    let raw = parse_sig_line(sig_line, name)?;
    if raw.len() != 68 {
        return Err(CoreError::InvalidSignature(
            "C2SP note signature must be 68 bytes (4-byte hash + 64-byte Ed25519 sig)".into(),
        ));
    }
    let pub_raw = ed25519_pubkey_from_key_id(key_id)?;
    let expected_kh = c2sp_key_hash(name, C2SP_KEY_TYPE_ED25519, &pub_raw);
    if raw[0..4] != expected_kh {
        return Err(CoreError::InvalidSignature(
            "C2SP note signature key hash mismatch".into(),
        ));
    }
    let sig: [u8; 64] = raw[4..68]
        .try_into()
        .map_err(|_| CoreError::InvalidSignature("invalid C2SP Ed25519 signature bytes".into()))?;
    verify_raw_bytes(key_id, body.as_bytes(), &sig)
}

/// Sign a C2SP `cosignature/v1` witness signature line for `body` at `unix_secs`.
pub fn sign_c2sp_cosignature_v1(
    key: &SigningKeyPair,
    witness_name: &str,
    body: &str,
    unix_secs: u64,
) -> String {
    let pub_raw = key.public_bytes();
    let kh = c2sp_key_hash(witness_name, C2SP_KEY_TYPE_COSIGNATURE_V1, &pub_raw);
    let msg = format!("cosignature/v1\ntime {unix_secs}\n{body}");
    let sig = sign_raw_bytes(key, msg.as_bytes());
    let mut buf = Vec::with_capacity(76);
    buf.extend_from_slice(&kh);
    buf.extend_from_slice(&unix_secs.to_be_bytes());
    buf.extend_from_slice(&sig);
    format!("\u{2014} {witness_name} {}", B64.encode(buf))
}

/// Verify a C2SP `cosignature/v1` witness signature line over `body`, returning its `unix_secs`.
pub fn verify_c2sp_cosignature_v1(
    witness_name: &str,
    key_id: &str,
    body: &str,
    sig_line: &str,
) -> Result<u64, CoreError> {
    let raw = parse_sig_line(sig_line, witness_name)?;
    if raw.len() != 76 {
        return Err(CoreError::InvalidSignature(
            "C2SP cosignature/v1 must be 76 bytes (4-byte hash + 8-byte time + 64-byte Ed25519 sig)"
                .into(),
        ));
    }
    let pub_raw = ed25519_pubkey_from_key_id(key_id)?;
    let expected_kh = c2sp_key_hash(witness_name, C2SP_KEY_TYPE_COSIGNATURE_V1, &pub_raw);
    if raw[0..4] != expected_kh {
        return Err(CoreError::InvalidSignature(
            "C2SP cosignature/v1 key hash mismatch".into(),
        ));
    }
    let time_bytes: [u8; 8] = raw[4..12]
        .try_into()
        .map_err(|_| CoreError::InvalidSignature("invalid C2SP timestamp bytes".into()))?;
    let unix_secs = u64::from_be_bytes(time_bytes);
    let sig: [u8; 64] = raw[12..76]
        .try_into()
        .map_err(|_| CoreError::InvalidSignature("invalid C2SP Ed25519 signature bytes".into()))?;
    let msg = format!("cosignature/v1\ntime {unix_secs}\n{body}");
    verify_raw_bytes(key_id, msg.as_bytes(), &sig)?;
    Ok(unix_secs)
}

/// Assemble a complete C2SP `signed-note` from `body` (ending with `\n`) and signature lines.
pub fn format_c2sp_signed_note(body: &str, sig_lines: &[String]) -> String {
    format!("{body}\n{}\n", sig_lines.join("\n"))
}
