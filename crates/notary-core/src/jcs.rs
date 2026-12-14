use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::merkle::MerkleTree;

/// Canonicalize a `serde_json::Value` according to RFC 8785 (JCS).
pub fn canonicalize_json(value: &serde_json::Value) -> Result<String, CoreError> {
    serde_json_canonicalizer::to_string(value)
        .map_err(|e| CoreError::Canonicalization(e.to_string()))
}

/// Canonicalize any serializable struct according to RFC 8785 (JCS).
pub fn canonicalize_struct<T: Serialize>(value: &T) -> Result<String, CoreError> {
    let val =
        serde_json::to_value(value).map_err(|e| CoreError::Canonicalization(e.to_string()))?;
    canonicalize_json(&val)
}

/// Compute SHA-256 and format as `"sha256:<lowercase-hex>"`.
pub fn sha256_prefixed(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    format!("sha256:{}", hex::encode(digest))
}

/// Parse `"sha256:<64-hex-chars>"` into raw 32 bytes.
pub fn parse_sha256_prefixed(s: &str) -> Result<[u8; 32], CoreError> {
    let hex_part = s
        .strip_prefix("sha256:")
        .ok_or_else(|| CoreError::InvalidHash(format!("missing 'sha256:' prefix in '{s}'")))?;
    let bytes = hex::decode(hex_part)
        .map_err(|e| CoreError::InvalidHash(format!("invalid hex in '{s}': {e}")))?;
    bytes
        .try_into()
        .map_err(|_| CoreError::InvalidHash(format!("expected 32 bytes in '{s}'")))
}

/// Compute `terms_hash = SHA-256(salt || JCS(terms))` formatted as `"sha256:..."`.
pub fn compute_terms_hash(salt: &[u8; 16], terms: &serde_json::Value) -> Result<String, CoreError> {
    let canonical = canonicalize_json(terms)?;
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(canonical.as_bytes());
    let digest = hasher.finalize();
    Ok(format!("sha256:{}", hex::encode(digest)))
}

/// Build a Merkle tree over individual salted clauses for selective disclosure.
/// Each leaf is `salt || JCS(clause)` hashed with RFC 9162 `0x00` leaf prefix.
pub fn compute_clauses_terms_hash(
    salt: &[u8; 16],
    clauses: &[serde_json::Value],
) -> Result<(String, MerkleTree), CoreError> {
    let mut tree = MerkleTree::new();
    for clause in clauses {
        let canonical = canonicalize_json(clause)?;
        let mut leaf = Vec::with_capacity(16 + canonical.len());
        leaf.extend_from_slice(salt);
        leaf.extend_from_slice(canonical.as_bytes());
        tree.push_leaf(&leaf);
    }
    let root = format!("sha256:{}", hex::encode(tree.root()));
    Ok((root, tree))
}
