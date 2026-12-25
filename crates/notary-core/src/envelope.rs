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
const HPKE_SHARE_INFO: &[u8] = b"NOTARY-v1/hpke-share";

const SEALED_CIPHER: &str = "chacha20poly1305+hpke-x25519";
/// Version 2 of the envelope: each recipient has one of three shares of the key, and any two of
/// them open the evidence together (`escrowed` mode).
const ESCROWED_CIPHER: &str = "chacha20poly1305+shamir-2-of-3+hpke-x25519";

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

    let (cek, nonce_b64, ciphertext_b64) = encrypt(plaintext, evidence_root)?;
    let wrapped_ceks = recipients
        .iter()
        .map(|r| wrap(r, HPKE_INFO, &cek, evidence_root))
        .collect::<Result<_, _>>()?;
    Ok(SealedEnvelope {
        version: 1,
        cipher: SEALED_CIPHER.to_string(),
        evidence_root: evidence_root.to_string(),
        nonce_b64,
        ciphertext_b64,
        wrapped_ceks,
    })
}

/// Encrypt evidence so that no single holder can read it: any two of the three have to agree,
/// for example both parties, or one party and an arbiter.
pub fn escrow_evidence(
    plaintext: &[u8],
    evidence_root: &str,
    holders: &[Recipient],
) -> Result<SealedEnvelope, CoreError> {
    let distinct = |f: fn(&Recipient) -> &str| {
        let mut ids: Vec<&str> = holders.iter().map(f).collect();
        ids.sort_unstable();
        ids.dedup();
        ids.len() == 3
    };
    if holders.len() != 3 || !distinct(|h| &h.key_id) || !distinct(|h| &h.enc_pubkey) {
        return Err(CoreError::CryptoError(
            "escrowed evidence needs exactly three different recipients, any two of whom can open it"
                .into(),
        ));
    }
    let (cek, nonce_b64, ciphertext_b64) = encrypt(plaintext, evidence_root)?;
    let wrapped_ceks = holders
        .iter()
        .zip(shamir_split_2_of_3(&cek))
        .map(|(h, share)| wrap(h, HPKE_SHARE_INFO, &share, evidence_root))
        .collect::<Result<_, _>>()?;
    Ok(SealedEnvelope {
        version: 2,
        cipher: ESCROWED_CIPHER.to_string(),
        evidence_root: evidence_root.to_string(),
        nonce_b64,
        ciphertext_b64,
        wrapped_ceks,
    })
}

impl SealedEnvelope {
    pub fn is_escrowed(&self) -> bool {
        self.version == 2 && self.cipher == ESCROWED_CIPHER
    }

    /// Whether the envelope has the form its mode promises. What the ciphertext holds, only its
    /// recipients can tell.
    pub fn validate(&self, escrowed: bool) -> Result<(), CoreError> {
        let bad = |m: &str| Err(CoreError::CryptoError(m.into()));
        if escrowed {
            let mut ids: Vec<&str> = self
                .wrapped_ceks
                .iter()
                .map(|w| w.recipient_key_id.as_str())
                .collect();
            ids.sort_unstable();
            ids.dedup();
            if !self.is_escrowed() || self.wrapped_ceks.len() != 3 || ids.len() != 3 {
                return bad(
                    "escrowed evidence needs an envelope of version 2 with key shares for three recipients",
                );
            }
        } else if self.version != 1 || self.cipher != SEALED_CIPHER {
            return bad("sealed evidence needs an envelope of version 1");
        }
        Ok(())
    }
}

/// The share of one holder, passed on to another one. Only that one can read it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleasedShare {
    pub evidence_root: String,
    pub released_by: String,
    pub share: WrappedCek,
}

/// Let `to` open escrowed evidence together with their own share.
pub fn release_share(
    envelope: &SealedEnvelope,
    holder_key_id: &str,
    enc_secret: &X25519StaticSecret,
    to: &Recipient,
) -> Result<ReleasedShare, CoreError> {
    let share = own_share(envelope, holder_key_id, enc_secret)?;
    Ok(ReleasedShare {
        evidence_root: envelope.evidence_root.clone(),
        released_by: holder_key_id.to_string(),
        share: wrap(to, HPKE_SHARE_INFO, &share, &envelope.evidence_root)?,
    })
}

/// Open escrowed evidence with one's own share and one that another holder released.
pub fn open_escrowed(
    envelope: &SealedEnvelope,
    holder_key_id: &str,
    enc_secret: &X25519StaticSecret,
    released: &ReleasedShare,
) -> Result<Vec<u8>, CoreError> {
    if released.evidence_root != envelope.evidence_root {
        return Err(CoreError::CryptoError(
            "the released share is for other evidence".into(),
        ));
    }
    let own = own_share(envelope, holder_key_id, enc_secret)?;
    let other = unwrap(
        &released.share,
        HPKE_SHARE_INFO,
        enc_secret,
        &envelope.evidence_root,
    )?;
    decrypt(envelope, &shamir_combine_2_of_3(&own, &other)?)
}

fn own_share(
    envelope: &SealedEnvelope,
    key_id: &str,
    enc_secret: &X25519StaticSecret,
) -> Result<[u8; 33], CoreError> {
    if !envelope.is_escrowed() {
        return Err(CoreError::CryptoError(
            "the evidence is not escrowed: a recipient opens it alone".into(),
        ));
    }
    let entry = entry_for(envelope, key_id)?;
    unwrap(entry, HPKE_SHARE_INFO, enc_secret, &envelope.evidence_root)
}

/// A fresh content key, the nonce and the ciphertext.
fn encrypt(plaintext: &[u8], evidence_root: &str) -> Result<([u8; 32], String, String), CoreError> {
    let mut cek = [0u8; 32];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut cek);
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = ChaCha20Poly1305::new(Key::from_slice(&cek))
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: evidence_root.as_bytes(),
            },
        )
        .map_err(|e| CoreError::CryptoError(format!("AEAD encryption failed: {e}")))?;
    Ok((cek, B64.encode(nonce), B64.encode(ciphertext)))
}

fn wrap(
    to: &Recipient,
    info: &[u8],
    secret: &[u8],
    evidence_root: &str,
) -> Result<WrappedCek, CoreError> {
    let pub_bytes = enc_pubkey_from_string(&to.enc_pubkey)?;
    let pk = <X25519HkdfSha256 as KemTrait>::PublicKey::from_bytes(&pub_bytes)
        .map_err(|e| CoreError::InvalidKey(format!("invalid X25519 pubkey: {e}")))?;
    let (encapped_key, mut sender_ctx) = hpke::setup_sender::<
        HpkeChaCha20Poly1305,
        HkdfSha256,
        X25519HkdfSha256,
    >(&OpModeS::Base, &pk, info)
    .map_err(|e| CoreError::CryptoError(format!("HPKE setup_sender failed: {e}")))?;
    let wrapped = sender_ctx
        .seal(secret, evidence_root.as_bytes())
        .map_err(|e| CoreError::CryptoError(format!("HPKE seal failed: {e}")))?;
    Ok(WrappedCek {
        recipient_key_id: to.key_id.clone(),
        recipient_enc_pubkey: to.enc_pubkey.clone(),
        encapped_key_b64: B64.encode(encapped_key.to_bytes()),
        wrapped_cek_b64: B64.encode(wrapped),
    })
}

/// Unwrap the CEK for `recipient_key_id` using their X25519 secret key and decrypt the evidence plaintext.
pub fn open_evidence(
    envelope: &SealedEnvelope,
    recipient_key_id: &str,
    enc_secret: &X25519StaticSecret,
) -> Result<Vec<u8>, CoreError> {
    if envelope.is_escrowed() {
        return Err(CoreError::CryptoError(
            "the evidence is escrowed: opening it takes the share of a second holder".into(),
        ));
    }
    let entry = entry_for(envelope, recipient_key_id)?;
    let cek = unwrap(entry, HPKE_INFO, enc_secret, &envelope.evidence_root)?;
    decrypt(envelope, &cek)
}

fn entry_for<'a>(envelope: &'a SealedEnvelope, key_id: &str) -> Result<&'a WrappedCek, CoreError> {
    envelope
        .wrapped_ceks
        .iter()
        .find(|w| w.recipient_key_id == key_id)
        .ok_or_else(|| {
            CoreError::CryptoError(format!("recipient '{key_id}' not found in envelope"))
        })
}

fn unwrap<const N: usize>(
    entry: &WrappedCek,
    info: &[u8],
    enc_secret: &X25519StaticSecret,
    evidence_root: &str,
) -> Result<[u8; N], CoreError> {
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
            info,
        )
        .map_err(|e| CoreError::CryptoError(format!("HPKE setup_receiver failed: {e}")))?;

    receiver_ctx
        .open(&wrapped_bytes, evidence_root.as_bytes())
        .map_err(|e| CoreError::CryptoError(format!("HPKE open failed: {e}")))?
        .try_into()
        .map_err(|_| CoreError::CryptoError(format!("the unwrapped key is not {N} bytes")))
}

fn decrypt(envelope: &SealedEnvelope, cek: &[u8; 32]) -> Result<Vec<u8>, CoreError> {
    let nonce_bytes = B64
        .decode(&envelope.nonce_b64)
        .map_err(|e| CoreError::CryptoError(format!("invalid nonce_b64: {e}")))?;
    let nonce_arr: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| CoreError::CryptoError("nonce must be 12 bytes".into()))?;
    let ciphertext = B64
        .decode(&envelope.ciphertext_b64)
        .map_err(|e| CoreError::CryptoError(format!("invalid ciphertext_b64: {e}")))?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(cek));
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
