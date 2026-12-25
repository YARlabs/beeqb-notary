use crate::timestamp::Timestamp;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::CoreError;
use crate::jcs::{canonicalize_struct, sha256_prefixed};

pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CommitmentKind {
    Unilateral,
    Bilateral,
    Multilateral,
    Purchase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum StorageMode {
    #[serde(rename = "self")]
    SelfOnly,
    #[default]
    Sealed,
    Escrowed,
    Public,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CommitmentStatus {
    Pending,
    Active,
    Fulfilled,
    Disputed,
    Amended,
    Revoked,
    Withdrawn,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventType {
    Fulfilled,
    Disputed,
    Settled,
    Revoke,
    Withdraw,
    Amended,
}

impl EventType {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventType::Fulfilled => "fulfilled",
            EventType::Disputed => "disputed",
            EventType::Settled => "settled",
            EventType::Revoke => "revoke",
            EventType::Withdraw => "withdraw",
            EventType::Amended => "amended",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum IdentityLevel {
    #[default]
    L0,
    L1,
    L2,
    L3,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Party {
    pub key_id: String,
    pub role: String,
    pub must_sign: bool,
}

fn default_version() -> u32 {
    PROTOCOL_VERSION
}

/// Core commitment payload (without signatures). Its JCS SHA-256 is `commitment_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitmentPayload {
    #[serde(default = "default_version")]
    pub version: u32,
    pub kind: CommitmentKind,
    pub terms_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_root: Option<String>,
    #[serde(default)]
    pub storage_mode: StorageMode,
    pub parties: Vec<Party>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quorum: Option<u32>,
    #[serde(default)]
    pub prev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
}

impl CommitmentPayload {
    /// Content-addressed `commitment_id = "sha256:" + hex(SHA-256(JCS(self)))`.
    pub fn commitment_id(&self) -> Result<String, CoreError> {
        let jcs = canonicalize_struct(self)?;
        Ok(sha256_prefixed(jcs.as_bytes()))
    }

    /// Canonical `parties_hash = "sha256:" + hex(SHA-256(JCS(self.parties)))`.
    pub fn parties_hash(&self) -> Result<String, CoreError> {
        let jcs = canonicalize_struct(&self.parties)?;
        Ok(sha256_prefixed(jcs.as_bytes()))
    }

    /// `meta.schema`, matched against `scope.schemas` of a mandate.
    pub fn schema(&self) -> Option<&str> {
        self.meta.as_ref()?.get("schema")?.as_str()
    }

    /// The amount the parties commit to: `meta.amount = {"currency": "EUR", "value": "120.00"}`.
    ///
    /// It is part of `commitment_id`, so every signature covers it. An amount declared anywhere
    /// else (next to the signature in a request) binds nobody.
    pub fn declared_amount(&self) -> Result<Option<MoneyAmount>, CoreError> {
        let Some(raw) = self.meta.as_ref().and_then(|m| m.get("amount")) else {
            return Ok(None);
        };
        let field = |name: &str| {
            raw.get(name).and_then(Value::as_str).ok_or_else(|| {
                CoreError::InvalidCommitment(format!(
                    "meta.amount.{name} must be a string, e.g. {{\"currency\":\"EUR\",\"value\":\"120.00\"}}"
                ))
            })
        };
        let currency = field("currency")?.to_string();
        let value: Decimal = field("value")?.parse().map_err(|e| {
            CoreError::InvalidCommitment(format!("meta.amount.value is not a decimal number: {e}"))
        })?;
        if currency.is_empty() || value.is_sign_negative() {
            return Err(CoreError::InvalidCommitment(
                "meta.amount needs a currency and a value that is not negative".into(),
            ));
        }
        Ok(Some(MoneyAmount { currency, value }))
    }

    /// Parties whose signature is still needed before the commitment is in force. Empty means
    /// it is fully signed. With a quorum (or no required party) any unsigned party can fill it.
    pub fn missing_signatures<S: AsRef<str>>(&self, signed: &[S]) -> Vec<String> {
        let has = |p: &&Party| signed.iter().any(|s| s.as_ref() == p.key_id);
        let count = self.parties.iter().filter(has).count();
        let enough_of_any = match (self.kind, self.quorum) {
            (CommitmentKind::Multilateral, Some(q)) => Some(q.max(1) as usize),
            _ if !self.parties.iter().any(|p| p.must_sign) => Some(1),
            _ => None,
        };
        let candidates = self.parties.iter().filter(|p| !has(p));
        match enough_of_any {
            Some(needed) if count >= needed => Vec::new(),
            Some(_) => candidates.map(|p| p.key_id.clone()).collect(),
            None => candidates
                .filter(|p| p.must_sign)
                .map(|p| p.key_id.clone())
                .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoneyAmount {
    pub currency: String,
    pub value: Decimal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CounterpartyPolicy {
    Keyword(String),
    List(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MandateScope {
    pub kinds: Vec<CommitmentKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schemas: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MandateLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_amount: Option<MoneyAmount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterparties: Option<CounterpartyPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MandateConfirm {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub above: Option<MoneyAmount>,
}

/// Mandate payload without `mandate_id` or `signature`. Its JCS SHA-256 is `mandate_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MandatePayload {
    #[serde(default = "default_version")]
    pub version: u32,
    pub principal: String,
    pub agent: String,
    pub scope: MandateScope,
    #[serde(default)]
    pub limits: MandateLimits,
    #[serde(default)]
    pub confirm: MandateConfirm,
    pub valid_from: Timestamp,
    pub valid_until: Timestamp,
}

impl MandatePayload {
    /// Content-addressed `mandate_id = "sha256:" + hex(SHA-256(JCS(self)))`.
    pub fn mandate_id(&self) -> Result<String, CoreError> {
        let jcs = canonicalize_struct(self)?;
        Ok(sha256_prefixed(jcs.as_bytes()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMandate {
    pub mandate_id: String,
    #[serde(flatten)]
    pub payload: MandatePayload,
    pub signature: String,
    /// The agent's acceptance (`NOTARY-v1/mandate-accept`). A mandate has no effect without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_signature: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignedBy {
    Human,
    Agent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartySignatureRecord {
    pub party_key_id: String,
    pub signed_by: SignedBy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mandate_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attested_by: Option<String>,
    #[serde(default)]
    pub identity_level: IdentityLevel,
    pub signed_at: Timestamp,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessCosignature {
    pub witness_id: String,
    pub witness_key_id: String,
    pub timestamp: Timestamp,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c2sp_signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedWitness {
    pub witness_id: String,
    pub pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    #[serde(default = "default_true")]
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampAnchor {
    pub kind: String,
    pub authority: String,
    pub anchored_at: Timestamp,
    pub token_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointPayload {
    #[serde(default = "default_version")]
    pub version: u32,
    pub notary_id: String,
    pub notary_key_id: String,
    pub tree_size: u64,
    pub root_hash: String,
    pub timestamp: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    #[serde(flatten)]
    pub payload: CheckpointPayload,
    pub signature: String,
    #[serde(default)]
    pub witness_cosignatures: Vec<WitnessCosignature>,
    #[serde(default)]
    pub timestamp_anchors: Vec<TimestampAnchor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotaryPublicKeyInfo {
    pub notary_key_id: String,
    pub pubkey: String,
    pub active: bool,
    pub valid_from: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_at: Option<Timestamp>,
}

/// Every entry appended to the RFC 9162 Merkle log. JCS-serialized as the Merkle leaf data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "entry_type", rename_all = "snake_case")]
pub enum LogEntryPayload {
    KeyRegistered {
        version: u32,
        key_id: String,
        pubkey: String,
        enc_pubkey: Option<String>,
        identity_level: IdentityLevel,
        attested_by: Option<String>,
        timestamp: Timestamp,
    },
    KeyRotated {
        version: u32,
        old_key_id: String,
        new_key_id: String,
        new_pubkey: String,
        new_enc_pubkey: Option<String>,
        signature: String,
        /// Signature of the new key: whoever rotates must hold both keys.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_key_signature: Option<String>,
        timestamp: Timestamp,
    },
    KeyRevoked {
        version: u32,
        key_id: String,
        signature: String,
        timestamp: Timestamp,
    },
    MandateRegistered {
        version: u32,
        mandate: SignedMandate,
        timestamp: Timestamp,
    },
    /// The agent named by the mandate agreed to it.
    MandateAccepted {
        version: u32,
        mandate_id: String,
        agent: String,
        agent_signature: String,
        timestamp: Timestamp,
    },
    MandateRevoked {
        version: u32,
        mandate_id: String,
        principal: String,
        signature: String,
        timestamp: Timestamp,
    },
    CommitmentCreated {
        version: u32,
        commitment_id: String,
        commitment: CommitmentPayload,
        parties_hash: String,
        timestamp: Timestamp,
    },
    SignatureAdded {
        version: u32,
        commitment_id: String,
        party_key_id: String,
        signed_by: SignedBy,
        mandate_id: Option<String>,
        principal: Option<String>,
        signature: String,
        timestamp: Timestamp,
    },
    CommitmentActivated {
        version: u32,
        commitment_id: String,
        timestamp: Timestamp,
    },
    EventRecorded {
        version: u32,
        commitment_id: String,
        event_type: EventType,
        actor_key_id: String,
        payload_hash: Option<String>,
        signature: String,
        timestamp: Timestamp,
    },
    /// A commitment whose `prev` is `commitment_id` became active, so `commitment_id` is
    /// amended by it (SPEC §5: "active → amended: a new commitment with prev = this one was
    /// signed"). It carries no party signature of its own: every party bound by the amended
    /// commitment signed the amendment, and those signatures are in the log before this entry.
    CommitmentAmended {
        version: u32,
        commitment_id: String,
        amended_by: String,
        timestamp: Timestamp,
    },
    KeyAttested {
        version: u32,
        key_id: String,
        identity_level: IdentityLevel,
        attested_by: String,
        cert_fingerprint: String,
        provider_signature: String,
        timestamp: Timestamp,
    },
    PeerCheckpointAnchored {
        version: u32,
        peer_notary_id: String,
        peer_tree_size: u64,
        peer_root_hash: String,
        cosignature: String,
        timestamp: Timestamp,
    },
}

/// Self-contained cryptographic receipt verifiable offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    #[serde(default = "default_version")]
    pub version: u32,
    pub notary_id: String,
    pub notary_key_id: String,
    pub commitment_id: String,
    pub event: String,
    pub leaf_index: u64,
    pub leaf_hash: String,
    pub leaf_payload: LogEntryPayload,
    pub inclusion_proof: Vec<String>,
    pub checkpoint: Checkpoint,
    pub signatures: Vec<PartySignatureRecord>,
    #[serde(default)]
    pub witness_cosignatures: Vec<WitnessCosignature>,
    #[serde(default)]
    pub timestamp_anchors: Vec<TimestampAnchor>,
}

/// Discovery document at `GET /.well-known/notary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WellKnownNotary {
    #[serde(default = "default_version")]
    pub version: u32,
    pub notary_id: String,
    pub notary_key_id: String,
    pub public_keys: Vec<NotaryPublicKeyInfo>,
    pub supported_versions: Vec<u32>,
    pub default_storage_mode: StorageMode,
    pub max_clock_skew_sec: u64,
    pub rate_limits: Value,
    #[serde(default)]
    pub witness_cosignatures: Vec<WitnessCosignature>,
    #[serde(default)]
    pub timestamp_anchors: Vec<TimestampAnchor>,
}
