use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable,
    aead::ChaCha20Poly1305 as HpkeChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256,
};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use x25519_dalek::StaticSecret as X25519StaticSecret;

use crate::error::CoreError;
use crate::keys::enc_pubkey_from_string;

const HPKE_INFO: &[u8] = b"NOTARY-v1/hpke-cek";

/// Recipient of an HPKE-wrapped Content Encryption Key (CEK).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Recipient {
    pub key_id: String,
    pub enc_pubkey: String,
}

/// CEK wrapped for a single recipient via HPKE (X25519-HKDF-SHA256 / ChaCha20Poly1305).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedCek {
    pub recipient_key_id: String,
    pub recipient_enc_pubkey: String,
    pub encapped_key_b64: String,
    pub wrapped_cek_b64: String,
}

/// Envelope-encrypted evidence bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedEnvelope {
    pub version: u32,
    pub cipher: String,
    pub evidence_root: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub wrapped_ceks: Vec<WrappedCek>,
}

/// Seal `plaintext` with a fresh random 256-bit CEK and wrap the CEK for every recipient via HPKE.
/// If `required_principal_key_id` is `Some(principal)`, enforces that `principal` is present in `recipients`.
pub fn seal_evidence(
    plaintext: &[u8],
    evidence_root: &str,
    recipients: &[Recipient],
    required_principal_key_id: Option<&str>,
) -> Result<SealedEnvelope, CoreError> {
    if let Some(principal) = required_principal_key_id
        && !recipients.iter().any(|r| r.key_id == principal)
    {
        return Err(CoreError::MissingPrincipalRecipient(principal.to_string()));
    }
    if recipients.is_empty() {
        return Err(CoreError::CryptoError(
            "at least one recipient is required for sealed evidence".into(),
        ));
    }

    let mut cek = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut cek);
    OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&cek));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: evidence_root.as_bytes(),
            },
        )
        .map_err(|e| CoreError::CryptoError(format!("AEAD encryption failed: {e}")))?;

    let mut wrapped_ceks = Vec::with_capacity(recipients.len());
    for r in recipients {
        let pub_bytes = enc_pubkey_from_string(&r.enc_pubkey)?;
        let pk = <X25519HkdfSha256 as KemTrait>::PublicKey::from_bytes(&pub_bytes)
            .map_err(|e| CoreError::InvalidKey(format!("invalid X25519 pubkey: {e}")))?;

        let (encapped_key, mut sender_ctx) = hpke::setup_sender::<
            HpkeChaCha20Poly1305,
            HkdfSha256,
            X25519HkdfSha256,
            _,
        >(&OpModeS::Base, &pk, HPKE_INFO, &mut OsRng)
        .map_err(|e| CoreError::CryptoError(format!("HPKE setup_sender failed: {e}")))?;

        let wrapped = sender_ctx
            .seal(&cek, evidence_root.as_bytes())
            .map_err(|e| CoreError::CryptoError(format!("HPKE seal failed: {e}")))?;

        wrapped_ceks.push(WrappedCek {
            recipient_key_id: r.key_id.clone(),
            recipient_enc_pubkey: r.enc_pubkey.clone(),
            encapped_key_b64: B64.encode(encapped_key.to_bytes()),
            wrapped_cek_b64: B64.encode(wrapped),
        });
    }

    Ok(SealedEnvelope {
        version: 1,
        cipher: "chacha20poly1305+hpke-x25519".to_string(),
        evidence_root: evidence_root.to_string(),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ciphertext),
        wrapped_ceks,
    })
}

/// Unwrap the CEK for `recipient_key_id` using their X25519 secret key and decrypt the evidence plaintext.
pub fn open_evidence(
    envelope: &SealedEnvelope,
    recipient_key_id: &str,
    enc_secret: &X25519StaticSecret,
) -> Result<Vec<u8>, CoreError> {
    let entry = envelope
        .wrapped_ceks
        .iter()
        .find(|w| w.recipient_key_id == recipient_key_id)
        .ok_or_else(|| {
            CoreError::CryptoError(format!(
                "recipient '{recipient_key_id}' not found in envelope"
            ))
        })?;

    let encapped_bytes = B64
        .decode(&entry.encapped_key_b64)
        .map_err(|e| CoreError::CryptoError(format!("invalid encapped_key_b64: {e}")))?;
    let wrapped_bytes = B64
        .decode(&entry.wrapped_cek_b64)
        .map_err(|e| CoreError::CryptoError(format!("invalid wrapped_cek_b64: {e}")))?;

    let sk = <X25519HkdfSha256 as KemTrait>::PrivateKey::from_bytes(&enc_secret.to_bytes())
        .map_err(|e| CoreError::InvalidKey(format!("invalid X25519 secret: {e}")))?;
    let encapped = <X25519HkdfSha256 as KemTrait>::EncappedKey::from_bytes(&encapped_bytes)
        .map_err(|e| CoreError::CryptoError(format!("invalid encapped key: {e}")))?;

    let mut receiver_ctx =
        hpke::setup_receiver::<HpkeChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &sk,
            &encapped,
            HPKE_INFO,
        )
        .map_err(|e| CoreError::CryptoError(format!("HPKE setup_receiver failed: {e}")))?;

    let cek_vec = receiver_ctx
        .open(&wrapped_bytes, envelope.evidence_root.as_bytes())
        .map_err(|e| CoreError::CryptoError(format!("HPKE open failed: {e}")))?;
    let cek: [u8; 32] = cek_vec
        .try_into()
        .map_err(|_| CoreError::CryptoError("unwrapped CEK is not 32 bytes".into()))?;

    let nonce_bytes = B64
        .decode(&envelope.nonce_b64)
        .map_err(|e| CoreError::CryptoError(format!("invalid nonce_b64: {e}")))?;
    let nonce_arr: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| CoreError::CryptoError("nonce must be 12 bytes".into()))?;
    let ciphertext = B64
        .decode(&envelope.ciphertext_b64)
        .map_err(|e| CoreError::CryptoError(format!("invalid ciphertext_b64: {e}")))?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&cek));
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_arr),
            Payload {
                msg: &ciphertext,
                aad: envelope.evidence_root.as_bytes(),
            },
        )
        .map_err(|e| CoreError::CryptoError(format!("AEAD decryption failed: {e}")))
}

// --- Shamir Secret Sharing (2-of-3 over GF(256) with AES polynomial 0x11b) ---

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut res = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

fn gf_inv(a: u8) -> u8 {
    debug_assert_ne!(a, 0);
    gf_pow(a, 254)
}

/// Split a 32-byte secret (e.g., CEK) into 3 shares for 2-of-3 threshold recovery (`escrowed` mode).
/// Each share is 33 bytes: `[x_coord (1..=3), y_0, ..., y_31]`.
pub fn shamir_split_2_of_3(secret: &[u8; 32]) -> [[u8; 33]; 3] {
    let mut coeffs = [0u8; 32];
    OsRng.fill_bytes(&mut coeffs);

    let mut shares = [[0u8; 33]; 3];
    for (idx, share) in shares.iter_mut().enumerate() {
        let x = (idx + 1) as u8;
        share[0] = x;
        for byte_i in 0..32 {
            // f(x) = secret[byte_i] + coeffs[byte_i] * x
            share[1 + byte_i] = secret[byte_i] ^ gf_mul(coeffs[byte_i], x);
        }
    }
    shares
}

/// Reconstruct a 32-byte secret from any 2 distinct shares of a 2-of-3 Shamir split.
pub fn shamir_combine_2_of_3(
    share_a: &[u8; 33],
    share_b: &[u8; 33],
) -> Result<[u8; 32], CoreError> {
    let x0 = share_a[0];
    let x1 = share_b[0];
    if x0 == 0 || x1 == 0 || x0 == x1 {
        return Err(CoreError::CryptoError(
            "invalid or duplicate Shamir share x-coordinates".into(),
        ));
    }

    // Lagrange basis at x = 0:
    // l0 = x1 / (x1 ^ x0), l1 = x0 / (x1 ^ x0)
    let denom_inv = gf_inv(x1 ^ x0);
    let l0 = gf_mul(x1, denom_inv);
    let l1 = gf_mul(x0, denom_inv);

    let mut secret = [0u8; 32];
    for i in 0..32 {
        secret[i] = gf_mul(share_a[1 + i], l0) ^ gf_mul(share_b[1 + i], l1);
    }
    Ok(secret)
}
