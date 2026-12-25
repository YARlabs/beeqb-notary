use thiserror::Error;

/// Errors produced by `notary-core` cryptographic, Merkle, envelope, and verification primitives.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("canonical JSON serialization failed: {0}")]
    Canonicalization(String),

    #[error("invalid hash format: {0}")]
    InvalidHash(String),

    #[error("invalid key format: {0}")]
    InvalidKey(String),

    #[error("invalid signature: {0}")]
    InvalidSignature(String),

    #[error("merkle proof error: {0}")]
    MerkleError(String),

    #[error("encryption/decryption error: {0}")]
    CryptoError(String),

    #[error("principal key_id {0} must be included in sealed envelope recipients")]
    MissingPrincipalRecipient(String),

    #[error("verification failed: {0}")]
    VerificationFailed(String),

    #[error("invalid commitment: {0}")]
    InvalidCommitment(String),

    #[error("invalid timestamp '{0}': RFC 3339 with a time zone is expected")]
    InvalidTimestamp(String),

    #[error("key file {0}")]
    KeyFile(String),

    #[error("invalid mandate: {0}")]
    InvalidMandate(String),
}
