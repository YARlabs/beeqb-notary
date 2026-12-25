//! The single writer. Every change of the notary goes through one task, which checks it against
//! the current state, writes it to the log and to PostgreSQL, and signs the new checkpoint.
//!
//! What a request may change is decided in [`commitments`] and [`keys`]; this file only writes.
//! Requests that arrive together are written together, with one database transaction, one
//! signature and one disk sync, so that the number of writes per second is not limited by the
//! time a single one takes.

mod commitments;
mod keys;

use std::sync::{Arc, RwLock};
use std::time::Instant;

use notary_core::Timestamp;
use notary_core::jcs::canonicalize_struct;
use notary_core::merkle::{MerkleTree, hash_leaf};
use notary_core::types::{
    Checkpoint, CommitmentPayload, EventType, IdentityLevel, LogEntryPayload, MoneyAmount,
    PROTOCOL_VERSION, PartySignatureRecord, SignedBy, SignedMandate,
};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use tokio::sync::{Notify, broadcast, mpsc, oneshot};

use crate::error::ApiError;
use crate::log_store::{LogReader, LogStore};
use crate::projection::{self, CommitmentEvent};
use crate::receipts::{
    build_receipt, fetch_receipt_for_commitment, load_commitment, load_signatures,
};
use crate::signer::NotarySigner;
use crate::telemetry::Histogram;

/// Requests waiting for the writer, and how many of them it takes at a time.
const QUEUE: usize = 256;
const MAX_GROUP: usize = 64;

/// A change somebody asks for. The caller is authenticated; everything else is checked here.
#[derive(Clone)]
pub enum Command {
    RegisterKey {
        key_id: String,
        pubkey: String,
        enc_pubkey: Option<String>,
    },
    RotateKey {
        old_key_id: String,
        new_key_id: String,
        new_pubkey: String,
        new_enc_pubkey: Option<String>,
        signature: String,
        new_key_signature: String,
    },
    RevokeKey {
        key_id: String,
        signature: String,
    },
    AttestKey {
        key_id: String,
        identity_level: IdentityLevel,
        attested_by: String,
        cert_fingerprint: String,
        provider_signature: String,
    },
    RegisterMandate(SignedMandate),
    AcceptMandate {
        mandate_id: String,
        actor_key_id: String,
        signature: String,
    },
    RevokeMandate {
        mandate_id: String,
        actor_key_id: String,
        signature: String,
    },
    CreateCommitment {
        commitment: CommitmentPayload,
        signature: SignatureRequest,
        idempotency_key: Option<String>,
        request_hash: String,
    },
    AddSignature {
        commitment_id: String,
        signature: SignatureRequest,
    },
    RecordEvent {
        commitment_id: String,
        actor_key_id: String,
        event_type: EventType,
        payload_hash: Option<String>,
        signature: String,
    },
    AnchorPeerCheckpoint {
        peer_notary_id: String,
        /// The peer's size this checkpoint was proven consistent with.
        proven_from: u64,
        peer_tree_size: u64,
        peer_root_hash: String,
        cosignature: String,
    },
}

/// One party signature as it arrives in a request.
#[derive(Clone)]
pub struct SignatureRequest {
    pub actor_key_id: String,
    pub signature: String,
    pub signed_by: SignedBy,
    pub mandate_id: Option<String>,
    pub amount: Option<MoneyAmount>,
}

/// What a command comes to: entries for the log, and what the caller is told once they are in it.
struct Decision {
    entries: Vec<LogEntryPayload>,
    answer: Answer,
}

enum Answer {
    /// This JSON, with the `leaf_index` of the entry if there is one.
    Json(Value),
    /// The receipt of the last entry about this commitment.
    Receipt(String),
    /// The latest receipt of a commitment that did not change.
    LatestReceipt(String),
    Refusal(ApiError),
}

impl Decision {
    fn write(entry: LogEntryPayload, answer: Value) -> Self {
        Self {
            entries: vec![entry],
            answer: Answer::Json(answer),
        }
    }

    fn unchanged(answer: Value) -> Self {
        Self {
            entries: Vec::new(),
            answer: Answer::Json(answer),
        }
    }

    fn receipt(commitment_id: String, entries: Vec<LogEntryPayload>) -> Self {
        Self {
            entries,
            answer: Answer::Receipt(commitment_id),
        }
    }

    fn latest_receipt(commitment_id: String) -> Self {
        Self {
            entries: Vec::new(),
            answer: Answer::LatestReceipt(commitment_id),
        }
    }
}

type Reply = oneshot::Sender<Result<Value, ApiError>>;

enum Message {
    Write(Box<Command>, Reply),
    /// Finish what is queued before this message, release the log and stop.
    Stop(oneshot::Sender<()>),
}

pub struct SequencerHandle {
    tx: mpsc::Sender<Message>,
    pub tree: Arc<RwLock<MerkleTree>>,
    pub sse_tx: broadcast::Sender<CommitmentEvent>,
    /// Signalled when webhook deliveries were queued.
    pub outbox: Arc<Notify>,
    /// How long writing a group took.
    pub write_seconds: Arc<Histogram>,
}

impl SequencerHandle {
    pub fn spawn(
        pool: PgPool,
        log: LogStore,
        tree: Arc<RwLock<MerkleTree>>,
        signer: Arc<dyn NotarySigner>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(QUEUE);
        let (sse_tx, _) = broadcast::channel(1024);
        let outbox = Arc::new(Notify::new());
        let write_seconds = Arc::new(Histogram::default());
        let writer = Writer {
            pool,
            reader: log.reader(),
            log,
            tree: Arc::clone(&tree),
            signer,
            sse_tx: sse_tx.clone(),
            outbox: Arc::clone(&outbox),
            write_seconds: Arc::clone(&write_seconds),
            behind: false,
        };
        tokio::spawn(writer.run(rx));
        Self {
            tx,
            tree,
            sse_tx,
            outbox,
            write_seconds,
        }
    }

    /// Carry out a command. The answer is JSON: a receipt, or what the change came to.
    pub async fn write(&self, command: Command) -> Result<Value, ApiError> {
        let (reply, answer) = oneshot::channel();
        self.tx
            .send(Message::Write(Box::new(command), reply))
            .await
            .map_err(|_| ApiError::unavailable("the notary cannot write right now"))?;
        answer
            .await
            .map_err(|_| ApiError::unavailable("the notary stopped while writing"))?
    }

    pub async fn stop(&self) {
        let (reply, stopped) = oneshot::channel();
        if self.tx.send(Message::Stop(reply)).await.is_ok() {
            let _ = stopped.await;
        }
    }

    /// The writer stopped (it panicked, or the log could not be written). Nothing but a restart
    /// brings it back.
    pub fn is_stopped(&self) -> bool {
        self.tx.is_closed()
    }

    /// Resolves when the writer stops.
    pub async fn stopped(&self) {
        self.tx.closed().await;
    }

    /// Commands waiting for the writer.
    pub fn queue_len(&self) -> usize {
        self.tx.max_capacity() - self.tx.capacity()
    }
}

struct Writer {
    pool: PgPool,
    log: LogStore,
    reader: LogReader,
    tree: Arc<RwLock<MerkleTree>>,
    signer: Arc<dyn NotarySigner>,
    sse_tx: broadcast::Sender<CommitmentEvent>,
    outbox: Arc<Notify>,
    write_seconds: Arc<Histogram>,
    /// The database missed a commit that is already in the log.
    behind: bool,
}

/// Entries decided on and projected in the open transaction, but not in the log yet.
struct Group {
    first: u64,
    raw: Vec<Vec<u8>>,
    leaf_hashes: Vec<[u8; 32]>,
    changes: Vec<CommitmentEvent>,
}

/// An answer that waits for the group to be written.
enum Pending {
    Json(Value),
    Receipt {
        commitment_id: String,
        leaf_index: u64,
        leaf_hash: [u8; 32],
        entry: Box<LogEntryPayload>,
        signatures: Vec<PartySignatureRecord>,
    },
    LatestReceipt(String),
    Refusal(ApiError),
}

impl Group {
    /// Project the entries of one decision, so that the next one is made on top of them.
    async fn add(
        &mut self,
        db: &mut PgConnection,
        decision: Decision,
    ) -> Result<Pending, ApiError> {
        let Decision {
            mut entries,
            answer,
        } = decision;
        let first = self.first + self.raw.len() as u64;
        let hashes_before = self.leaf_hashes.len();
        for entry in &entries {
            let raw = canonicalize_struct(entry)?.into_bytes();
            self.leaf_hashes.push(hash_leaf(&raw));
            self.raw.push(raw);
        }
        if !entries.is_empty() {
            let mut changes = projection::project(db, first, &entries).await?;
            projection::merge_changes(&mut changes);
            self.changes.extend(changes);
        }
        Ok(match answer {
            Answer::Json(mut value) => {
                if !entries.is_empty() {
                    value["leaf_index"] = json!(first);
                }
                Pending::Json(value)
            }
            Answer::Receipt(commitment_id) => {
                let last = entries
                    .iter()
                    .rposition(|e| !matches!(e, LogEntryPayload::CommitmentAmended { .. }))
                    .ok_or_else(|| ApiError::internal("nothing written"))?;
                Pending::Receipt {
                    signatures: load_signatures(db, &commitment_id).await?,
                    commitment_id,
                    leaf_index: first + last as u64,
                    leaf_hash: self.leaf_hashes[hashes_before + last],
                    entry: Box::new(entries.swap_remove(last)),
                }
            }
            Answer::LatestReceipt(commitment_id) => Pending::LatestReceipt(commitment_id),
            Answer::Refusal(e) => Pending::Refusal(e),
        })
    }
}

impl Writer {
    async fn run(mut self, mut rx: mpsc::Receiver<Message>) {
        if let Err(e) = self.finish_interrupted().await {
            tracing::error!(error = %e.message, "completing interrupted commitments failed");
        }
        while let Some(message) = rx.recv().await {
            let mut stop = None;
            let (mut commands, mut replies) = (Vec::new(), Vec::new());
            let mut next = Some(message);
            while let Some(message) = next.take() {
                match message {
                    Message::Write(command, reply) => {
                        commands.push(*command);
                        replies.push(reply);
                        if commands.len() < MAX_GROUP {
                            next = rx.try_recv().ok();
                        }
                    }
                    Message::Stop(reply) => stop = Some(reply),
                }
            }
            if !commands.is_empty() {
                let answers = self.carry_out(commands).await;
                for (reply, answer) in replies.into_iter().zip(answers) {
                    let _ = reply.send(answer);
                }
            }
            if let Some(reply) = stop {
                rx.close();
                drop(self);
                let _ = reply.send(());
                return;
            }
            if self.log.is_poisoned() {
                tracing::error!("the log cannot be written; stopping the writer");
                return;
            }
        }
    }

    /// Carry out commands that arrived together. Always one answer per command.
    async fn carry_out(&mut self, commands: Vec<Command>) -> Vec<Result<Value, ApiError>> {
        let started = Instant::now();
        let failed = match self.write_group(&commands).await {
            Ok(answers) => {
                self.write_seconds.observe(started.elapsed());
                return answers;
            }
            Err(e) => e,
        };
        // Nothing was written. One command can spoil a transaction for the others, so each gets
        // a transaction of its own, unless the fault is not theirs.
        let hopeless = failed.status == axum::http::StatusCode::SERVICE_UNAVAILABLE;
        if commands.len() == 1 || hopeless || self.log.is_poisoned() {
            return commands.iter().map(|_| Err(failed.clone())).collect();
        }
        let mut answers = Vec::with_capacity(commands.len());
        for command in &commands {
            let answer = self.write_group(std::slice::from_ref(command)).await;
            answers.push(answer.map_or_else(Err, |mut a| a.remove(0)));
        }
        answers
    }

    /// Decide and write commands as one step. An error means that nothing was written.
    ///
    /// The database transaction is prepared first and committed last, around the single log
    /// write that decides. If anything fails before that write, nothing happened. If the
    /// database commit fails after it, the entries stand and the database catches up from the
    /// log: at once, before the next command, or on the next start.
    async fn write_group(
        &mut self,
        commands: &[Command],
    ) -> Result<Vec<Result<Value, ApiError>>, ApiError> {
        // Nothing is decided on a database that is behind the log.
        self.sync_database().await?;
        let mut tx = self.pool.begin().await?;
        let mut group = self.new_group();
        let mut pending = Vec::with_capacity(commands.len());
        for command in commands {
            pending.push(match decide(&mut tx, command.clone()).await {
                Ok(decision) => group.add(&mut tx, decision).await?,
                // After a database error the transaction is of no use to the others either.
                Err(e) if e.status.is_server_error() => return Err(e),
                Err(e) => Pending::Refusal(e),
            });
        }
        if group.raw.is_empty() {
            tx.rollback().await?;
            return Ok(self.answer(pending, None).await);
        }
        match self.commit(tx, group).await? {
            Ok(checkpoint) => Ok(self.answer(pending, Some(checkpoint)).await),
            Err(e) => Ok(commands.iter().map(|_| Err(e.clone())).collect()),
        }
    }

    fn new_group(&self) -> Group {
        Group {
            first: self.tree.read().unwrap().len(),
            raw: Vec::new(),
            leaf_hashes: Vec::new(),
            changes: Vec::new(),
        }
    }

    /// Write a group to the log, then commit its transaction. The outer error means that nothing
    /// was written; the inner one, that the log has the entries and the database does not yet.
    async fn commit(
        &mut self,
        mut tx: Transaction<'static, Postgres>,
        group: Group,
    ) -> Result<Result<Checkpoint, ApiError>, ApiError> {
        let root = self
            .tree
            .read()
            .unwrap()
            .root_with_appended(&group.leaf_hashes);
        let after = group.first + group.raw.len() as u64;
        let checkpoint = self
            .signer
            .sign_checkpoint(after, format!("sha256:{}", hex::encode(root)))
            .await?;
        projection::queue_webhooks(&mut tx, &group.changes, self.signer.notary_id()).await?;
        projection::insert_checkpoint(&mut tx, &checkpoint).await?;
        projection::advance(&mut tx, group.first, after).await?;

        self.log.append(&group.raw)?;
        {
            let mut tree = self.tree.write().unwrap();
            for leaf in &group.leaf_hashes {
                tree.push_leaf_hash(*leaf);
            }
        }
        if let Err(e) = tx.commit().await {
            tracing::error!(error = %e, "the database missed a commit that is in the log");
            self.behind = true;
            if self.sync_database().await.is_err() {
                return Ok(Err(ApiError::unavailable(
                    "the change is recorded in the log but the database is unavailable; retry to get the result",
                )));
            }
        } else {
            self.publish(group.changes);
        }
        Ok(Ok(checkpoint))
    }

    async fn answer(
        &self,
        pending: Vec<Pending>,
        checkpoint: Option<Checkpoint>,
    ) -> Vec<Result<Value, ApiError>> {
        let mut answers = Vec::with_capacity(pending.len());
        for p in pending {
            answers.push(self.answer_one(p, checkpoint.as_ref()).await);
        }
        answers
    }

    async fn answer_one(
        &self,
        pending: Pending,
        checkpoint: Option<&Checkpoint>,
    ) -> Result<Value, ApiError> {
        let receipt = match pending {
            Pending::Json(value) => return Ok(value),
            Pending::Refusal(e) => return Err(e),
            Pending::LatestReceipt(commitment_id) => {
                fetch_receipt_for_commitment(
                    &self.pool,
                    &self.reader,
                    &self.tree,
                    self.signer.as_ref(),
                    &commitment_id,
                )
                .await?
            }
            Pending::Receipt {
                commitment_id,
                leaf_index,
                leaf_hash,
                entry,
                signatures,
            } => build_receipt(
                &self.tree,
                &commitment_id,
                leaf_index,
                *entry,
                leaf_hash,
                signatures,
                checkpoint
                    .cloned()
                    .ok_or_else(|| ApiError::internal("a receipt without a checkpoint"))?,
            )?,
        };
        serde_json::to_value(receipt).map_err(|e| ApiError::internal(e.to_string()))
    }

    fn publish(&self, changes: Vec<CommitmentEvent>) {
        if !changes.is_empty() {
            self.outbox.notify_one();
        }
        for change in changes {
            let _ = self.sse_tx.send(change);
        }
    }

    async fn sync_database(&mut self) -> Result<(), ApiError> {
        if self.behind {
            let events =
                projection::catch_up(&self.pool, &self.reader, &self.tree, self.signer.as_ref())
                    .await?;
            self.behind = false;
            self.publish(events);
        }
        Ok(())
    }

    /// A crash in the middle of a log write can keep the first entries of a group only: the
    /// last signature without the activation, or the activation without the amendment of the
    /// previous agreement. Write what is missing.
    async fn finish_interrupted(&mut self) -> Result<(), ApiError> {
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT commitment_id FROM commitments c
             WHERE status = 'pending' AND (valid_until IS NULL OR valid_until > NOW())
               AND EXISTS (SELECT 1 FROM signatures s WHERE s.commitment_id = c.commitment_id)",
        )
        .fetch_all(&self.pool)
        .await?;
        for id in ids {
            let (commitment, _) = load_commitment(&self.pool, &id).await?;
            let signed = commitments::signed_parties(&mut *self.pool.acquire().await?, &id).await?;
            if commitment.missing_signatures(&signed).is_empty() {
                tracing::warn!(commitment_id = %id, "completing an interrupted activation");
                self.write_entries(commitments::activation(&commitment, &id, Timestamp::now()))
                    .await?;
            }
        }
        let amendments: Vec<(String, String)> = sqlx::query_as(
            "SELECT a.commitment_id, p.commitment_id FROM commitments a
             JOIN commitments p ON p.commitment_id = a.prev_id
             WHERE a.activated_leaf_index IS NOT NULL AND p.status = 'active'",
        )
        .fetch_all(&self.pool)
        .await?;
        for (amended_by, prev) in amendments {
            tracing::warn!(commitment_id = %prev, "completing an interrupted amendment");
            self.write_entries(vec![LogEntryPayload::CommitmentAmended {
                version: PROTOCOL_VERSION,
                commitment_id: prev,
                amended_by,
                timestamp: Timestamp::now(),
            }])
            .await?;
        }
        Ok(())
    }

    /// Write entries nobody asked for.
    async fn write_entries(&mut self, entries: Vec<LogEntryPayload>) -> Result<(), ApiError> {
        let mut tx = self.pool.begin().await?;
        let mut group = self.new_group();
        let decision = Decision {
            entries,
            answer: Answer::Json(json!({})),
        };
        group.add(&mut tx, decision).await?;
        self.commit(tx, group).await?.map(drop)
    }
}

async fn decide(db: &mut PgConnection, command: Command) -> Result<Decision, ApiError> {
    match command {
        Command::RegisterKey {
            key_id,
            pubkey,
            enc_pubkey,
        } => keys::register_key(db, key_id, pubkey, enc_pubkey).await,
        Command::RotateKey {
            old_key_id,
            new_key_id,
            new_pubkey,
            new_enc_pubkey,
            signature,
            new_key_signature,
        } => {
            keys::rotate_key(
                db,
                old_key_id,
                new_key_id,
                new_pubkey,
                new_enc_pubkey,
                signature,
                new_key_signature,
            )
            .await
        }
        Command::RevokeKey { key_id, signature } => keys::revoke_key(db, key_id, signature).await,
        Command::AttestKey {
            key_id,
            identity_level,
            attested_by,
            cert_fingerprint,
            provider_signature,
        } => {
            keys::attest_key(
                db,
                key_id,
                identity_level,
                attested_by,
                cert_fingerprint,
                provider_signature,
            )
            .await
        }
        Command::RegisterMandate(mandate) => keys::register_mandate(db, mandate).await,
        Command::AcceptMandate {
            mandate_id,
            actor_key_id,
            signature,
        } => keys::accept_mandate(db, mandate_id, actor_key_id, signature).await,
        Command::RevokeMandate {
            mandate_id,
            actor_key_id,
            signature,
        } => keys::revoke_mandate(db, mandate_id, actor_key_id, signature).await,
        Command::CreateCommitment {
            commitment,
            signature,
            idempotency_key,
            request_hash,
        } => {
            commitments::create_commitment(db, commitment, signature, idempotency_key, request_hash)
                .await
        }
        Command::AddSignature {
            commitment_id,
            signature,
        } => commitments::add_signature(db, commitment_id, signature).await,
        Command::RecordEvent {
            commitment_id,
            actor_key_id,
            event_type,
            payload_hash,
            signature,
        } => {
            commitments::record_event(
                db,
                commitment_id,
                actor_key_id,
                event_type,
                payload_hash,
                signature,
            )
            .await
        }
        Command::AnchorPeerCheckpoint {
            peer_notary_id,
            proven_from,
            peer_tree_size,
            peer_root_hash,
            cosignature,
        } => {
            anchor_peer_checkpoint(
                db,
                peer_notary_id,
                proven_from,
                peer_tree_size,
                peer_root_hash,
                cosignature,
            )
            .await
        }
    }
}

async fn anchor_peer_checkpoint(
    db: &mut PgConnection,
    peer_notary_id: String,
    proven_from: u64,
    peer_tree_size: u64,
    peer_root_hash: String,
    cosignature: String,
) -> Result<Decision, ApiError> {
    // The consistency proof was checked against the size read before this command was queued;
    // another checkpoint of the same peer may have been anchored since.
    let last: Option<i64> =
        sqlx::query_scalar("SELECT last_tree_size FROM federation_peers WHERE notary_id = $1")
            .bind(&peer_notary_id)
            .fetch_optional(db)
            .await?;
    if last != Some(proven_from as i64) {
        return Err(ApiError::conflict(
            "peer_advanced",
            "Another checkpoint of this peer was anchored meanwhile; retry with a proof from it",
        ));
    }
    let entry = LogEntryPayload::PeerCheckpointAnchored {
        version: PROTOCOL_VERSION,
        peer_notary_id,
        peer_tree_size,
        peer_root_hash,
        cosignature,
        timestamp: Timestamp::now(),
    };
    Ok(Decision::write(entry, json!({})))
}
