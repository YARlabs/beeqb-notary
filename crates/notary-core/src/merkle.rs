use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::jcs::{canonicalize_json, parse_sha256_prefixed, sha256_prefixed};

/// RFC 9162 empty tree root: `SHA-256("")`.
pub fn empty_tree_root() -> [u8; 32] {
    Sha256::digest(b"").into()
}

/// RFC 9162 leaf hash: `SHA-256(0x00 || data)`.
pub fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(data);
    hasher.finalize().into()
}

/// RFC 9162 interior node hash: `SHA-256(0x01 || left || right)`.
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Largest power of 2 strictly less than `n` (for `n >= 2`).
fn largest_pow2_less_than(n: usize) -> usize {
    debug_assert!(n >= 2);
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// Append-only RFC 9162 Merkle tree.
#[derive(Debug, Clone, Default)]
pub struct MerkleTree {
    leaves: Vec<[u8; 32]>,
}

impl MerkleTree {
    pub fn new() -> Self {
        Self { leaves: Vec::new() }
    }

    pub fn from_leaf_hashes(leaves: Vec<[u8; 32]>) -> Self {
        Self { leaves }
    }

    pub fn len(&self) -> u64 {
        self.leaves.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Hash `data` with `0x00` prefix and append as a leaf; returns its 0-based `leaf_index`.
    pub fn push_leaf(&mut self, data: &[u8]) -> u64 {
        let h = hash_leaf(data);
        self.push_leaf_hash(h)
    }

    /// Append a pre-hashed leaf (`0x00 || data` already hashed); returns its 0-based `leaf_index`.
    pub fn push_leaf_hash(&mut self, leaf_hash: [u8; 32]) -> u64 {
        let idx = self.leaves.len() as u64;
        self.leaves.push(leaf_hash);
        idx
    }

    pub fn leaf_hash(&self, index: u64) -> Result<[u8; 32], CoreError> {
        self.leaves
            .get(index as usize)
            .copied()
            .ok_or_else(|| CoreError::MerkleError(format!("leaf index {index} out of bounds")))
    }

    /// Compute current root hash.
    pub fn root(&self) -> [u8; 32] {
        mth(&self.leaves)
    }

    /// Compute root hash at a historical `tree_size`.
    pub fn root_at(&self, tree_size: u64) -> Result<[u8; 32], CoreError> {
        let n = tree_size as usize;
        if n > self.leaves.len() {
            return Err(CoreError::MerkleError(format!(
                "tree_size {tree_size} exceeds current len {}",
                self.leaves.len()
            )));
        }
        Ok(mth(&self.leaves[..n]))
    }

    /// Generate RFC 9162 inclusion proof for `leaf_index` in tree of size `tree_size`.
    pub fn inclusion_proof(
        &self,
        leaf_index: u64,
        tree_size: u64,
    ) -> Result<Vec<[u8; 32]>, CoreError> {
        let n = tree_size as usize;
        let m = leaf_index as usize;
        if n == 0 || n > self.leaves.len() {
            return Err(CoreError::MerkleError(format!(
                "invalid tree_size {tree_size} for len {}",
                self.leaves.len()
            )));
        }
        if m >= n {
            return Err(CoreError::MerkleError(format!(
                "leaf_index {leaf_index} >= tree_size {tree_size}"
            )));
        }
        Ok(audit_path(m, &self.leaves[..n]))
    }

    /// Generate RFC 9162 consistency proof between `first_size` and `second_size` (`1 <= first_size <= second_size`).
    pub fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<Vec<[u8; 32]>, CoreError> {
        let m = first_size as usize;
        let n = second_size as usize;
        if m == 0 || m > n || n > self.leaves.len() {
            return Err(CoreError::MerkleError(format!(
                "invalid consistency range [{first_size}, {second_size}] for len {}",
                self.leaves.len()
            )));
        }
        Ok(subproof(m, &self.leaves[..n], true))
    }
}

fn mth(slice: &[[u8; 32]]) -> [u8; 32] {
    match slice.len() {
        0 => empty_tree_root(),
        1 => slice[0],
        n => {
            let k = largest_pow2_less_than(n);
            let left = mth(&slice[..k]);
            let right = mth(&slice[k..]);
            hash_node(&left, &right)
        }
    }
}

fn audit_path(m: usize, slice: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let n = slice.len();
    if n <= 1 {
        return Vec::new();
    }
    let k = largest_pow2_less_than(n);
    if m < k {
        let mut path = audit_path(m, &slice[..k]);
        path.push(mth(&slice[k..]));
        path
    } else {
        let mut path = audit_path(m - k, &slice[k..]);
        path.push(mth(&slice[..k]));
        path
    }
}

fn subproof(m: usize, slice: &[[u8; 32]], b: bool) -> Vec<[u8; 32]> {
    let n = slice.len();
    if m == n {
        if b {
            return Vec::new();
        } else {
            return vec![mth(slice)];
        }
    }
    let k = largest_pow2_less_than(n);
    if m <= k {
        let mut p = subproof(m, &slice[..k], b);
        p.push(mth(&slice[k..]));
        p
    } else {
        let mut p = subproof(m - k, &slice[k..], false);
        p.push(mth(&slice[..k]));
        p
    }
}

/// Verify an RFC 9162 inclusion proof.
pub fn verify_inclusion_proof(
    leaf_index: u64,
    tree_size: u64,
    leaf_hash: &[u8; 32],
    proof: &[[u8; 32]],
    root: &[u8; 32],
) -> Result<(), CoreError> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(CoreError::MerkleError(format!(
            "invalid leaf_index {leaf_index} for tree_size {tree_size}"
        )));
    }
    if tree_size == 1 {
        if proof.is_empty() && leaf_hash == root {
            return Ok(());
        }
        return Err(CoreError::MerkleError(
            "single-leaf inclusion proof mismatch".into(),
        ));
    }
    if proof.is_empty() {
        return Err(CoreError::MerkleError(
            "empty inclusion proof for tree_size > 1".into(),
        ));
    }

    let mut fn_idx = leaf_index;
    let mut sn = tree_size - 1;
    let mut r = *leaf_hash;

    for p in proof {
        if sn == 0 {
            return Err(CoreError::MerkleError("inclusion proof too long".into()));
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = hash_node(p, &r);
            if (fn_idx & 1) == 0 {
                while fn_idx != 0 && (fn_idx & 1) == 0 {
                    fn_idx >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = hash_node(&r, p);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    if sn != 0 || &r != root {
        return Err(CoreError::MerkleError(
            "inclusion proof root mismatch".into(),
        ));
    }
    Ok(())
}

/// Verify an RFC 9162 consistency proof (`1 <= first_size <= second_size`).
pub fn verify_consistency_proof(
    first_size: u64,
    second_size: u64,
    first_root: &[u8; 32],
    second_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> Result<(), CoreError> {
    if first_size == 0 || first_size > second_size {
        return Err(CoreError::MerkleError(format!(
            "invalid consistency sizes: first={first_size}, second={second_size}"
        )));
    }
    if first_size == second_size {
        if proof.is_empty() && first_root == second_root {
            return Ok(());
        }
        return Err(CoreError::MerkleError(
            "identical tree sizes require empty proof and equal roots".into(),
        ));
    }
    if proof.is_empty() {
        return Err(CoreError::MerkleError(
            "empty consistency proof for first_size < second_size".into(),
        ));
    }

    let mut fn_idx = first_size - 1;
    let mut sn = second_size - 1;
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn >>= 1;
    }

    let (mut fr, mut sr, start_idx) = if fn_idx == 0 {
        (*first_root, *first_root, 0usize)
    } else {
        (proof[0], proof[0], 1usize)
    };

    for p in &proof[start_idx..] {
        if sn == 0 {
            return Err(CoreError::MerkleError("consistency proof too long".into()));
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            fr = hash_node(p, &fr);
            sr = hash_node(p, &sr);
            if (fn_idx & 1) == 0 {
                while fn_idx != 0 && (fn_idx & 1) == 0 {
                    fn_idx >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            sr = hash_node(&sr, p);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    if sn != 0 || &fr != first_root || &sr != second_root {
        return Err(CoreError::MerkleError(
            "consistency proof root mismatch".into(),
        ));
    }
    Ok(())
}

/// Attachment or page snapshot included in an evidence bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceAttachment {
    pub name: String,
    pub content_type: String,
    pub data_b64: String,
}

/// Evidence bundle whose Merkle root is signed in a commitment (`evidence_root`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceBundle {
    pub terms: serde_json::Value,
    #[serde(default)]
    pub transcript_turns: Vec<serde_json::Value>,
    #[serde(default)]
    pub attachments: Vec<EvidenceAttachment>,
    #[serde(default)]
    pub page_snapshots: Vec<EvidenceAttachment>,
    /// Random salt (hex) added as the last leaf. `evidence_root` is public in the log, so
    /// without a salt short terms could be guessed from it; clients should always set one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
}

impl EvidenceBundle {
    /// Build an RFC 9162 Merkle tree over `(terms, transcript_turns[], attachments[], page_snapshots[])`.
    /// Returns `(evidence_root_prefixed, tree, raw_leaves)`.
    pub fn build_evidence_tree(&self) -> Result<(String, MerkleTree, Vec<Vec<u8>>), CoreError> {
        let mut tree = MerkleTree::new();
        let mut raw_leaves = Vec::new();

        let terms_leaf = canonicalize_json(&serde_json::json!({
            "kind": "terms",
            "value": self.terms,
        }))?
        .into_bytes();
        tree.push_leaf(&terms_leaf);
        raw_leaves.push(terms_leaf);

        for (i, turn) in self.transcript_turns.iter().enumerate() {
            let leaf = canonicalize_json(&serde_json::json!({
                "kind": "transcript_turn",
                "index": i,
                "value": turn,
            }))?
            .into_bytes();
            tree.push_leaf(&leaf);
            raw_leaves.push(leaf);
        }

        for (i, att) in self.attachments.iter().enumerate() {
            let leaf = canonicalize_json(&serde_json::json!({
                "kind": "attachment",
                "index": i,
                "value": att,
            }))?
            .into_bytes();
            tree.push_leaf(&leaf);
            raw_leaves.push(leaf);
        }

        for (i, snap) in self.page_snapshots.iter().enumerate() {
            let leaf = canonicalize_json(&serde_json::json!({
                "kind": "page_snapshot",
                "index": i,
                "value": snap,
            }))?
            .into_bytes();
            tree.push_leaf(&leaf);
            raw_leaves.push(leaf);
        }

        if let Some(salt) = &self.salt {
            let leaf = canonicalize_json(&serde_json::json!({
                "kind": "salt",
                "value": salt,
            }))?
            .into_bytes();
            tree.push_leaf(&leaf);
            raw_leaves.push(leaf);
        }

        let root_prefixed = format!("sha256:{}", hex::encode(tree.root()));
        Ok((root_prefixed, tree, raw_leaves))
    }

    /// Generate a selective disclosure proof for leaf `leaf_index`.
    pub fn disclosure_proof(&self, leaf_index: u64) -> Result<DisclosureProof, CoreError> {
        let (evidence_root, tree, raw_leaves) = self.build_evidence_tree()?;
        let tree_size = tree.len();
        let leaf_bytes = raw_leaves.get(leaf_index as usize).ok_or_else(|| {
            CoreError::MerkleError(format!("disclosure leaf_index {leaf_index} out of bounds"))
        })?;
        let leaf_json: serde_json::Value = serde_json::from_slice(leaf_bytes)
            .map_err(|e| CoreError::Canonicalization(e.to_string()))?;
        let proof = tree.inclusion_proof(leaf_index, tree_size)?;
        let inclusion_proof = proof
            .into_iter()
            .map(|h| format!("sha256:{}", hex::encode(h)))
            .collect();
        let leaf_hash = sha256_prefixed(&{
            let mut v = Vec::with_capacity(1 + leaf_bytes.len());
            v.push(0x00);
            v.extend_from_slice(leaf_bytes);
            v
        });
        Ok(DisclosureProof {
            evidence_root,
            tree_size,
            leaf_index,
            leaf_hash,
            leaf: leaf_json,
            inclusion_proof,
        })
    }
}

/// Selective disclosure proof for a single leaf of an `EvidenceBundle` (or clause tree).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisclosureProof {
    pub evidence_root: String,
    pub tree_size: u64,
    pub leaf_index: u64,
    pub leaf_hash: String,
    pub leaf: serde_json::Value,
    pub inclusion_proof: Vec<String>,
}

/// Verify a selective disclosure proof against `expected_evidence_root`.
pub fn verify_disclosure_proof(
    proof: &DisclosureProof,
    expected_evidence_root: &str,
) -> Result<(), CoreError> {
    if proof.evidence_root != expected_evidence_root {
        return Err(CoreError::VerificationFailed(format!(
            "disclosure evidence_root {} != expected {}",
            proof.evidence_root, expected_evidence_root
        )));
    }
    let canonical = canonicalize_json(&proof.leaf)?;
    let computed_leaf_hash = hash_leaf(canonical.as_bytes());
    let claimed_leaf_hash = parse_sha256_prefixed(&proof.leaf_hash)?;
    if computed_leaf_hash != claimed_leaf_hash {
        return Err(CoreError::VerificationFailed(
            "disclosure leaf_hash does not match canonicalized leaf".into(),
        ));
    }
    let root_bytes = parse_sha256_prefixed(&proof.evidence_root)?;
    let proof_nodes: Vec<[u8; 32]> = proof
        .inclusion_proof
        .iter()
        .map(|s| parse_sha256_prefixed(s))
        .collect::<Result<_, _>>()?;
    verify_inclusion_proof(
        proof.leaf_index,
        proof.tree_size,
        &computed_leaf_hash,
        &proof_nodes,
        &root_bytes,
    )
}
