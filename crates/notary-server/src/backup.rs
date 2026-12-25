//! Copying a notary, checking a copy, and starting again from it.
//!
//! The log alone gives back every agreement, but not everything the notary has: witness
//! cosignatures, timestamps, webhooks and what is known of witnesses and other notaries are only in
//! PostgreSQL, evidence is only in its store, and without the signing key it is another notary.
//! A backup is a directory with all of it:
//!
//! ```text
//! backup.json   what is in the copy: tree size, root and the SHA-256 of every file
//! tables.json   the rows that the log cannot give back
//! log/          log segments and the signing key
//! evidence/     evidence files (not with S3, which is backed up on its own)
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use notary_core::Timestamp;
use notary_core::jcs::{canonicalize_struct, parse_sha256_prefixed};
use notary_core::keys::verify_checkpoint_signature;
use notary_core::merkle::MerkleTree;
use notary_core::types::{Checkpoint, NotaryPublicKeyInfo};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use sqlx::types::Json;

use crate::audit::LogAudit;
use crate::config::ServerConfig;
use crate::error::ApiError;
use crate::log_store::{LogReader, sync_dir};
use crate::projection::rebuild_db_from_log;
use crate::receipts::{CHECKPOINT_COLUMNS, CheckpointRow};
use crate::signer::{KEY_FILE, PUBLIC_KEYS_FILE, holds_secret};
use crate::{connect, open_signer, run_migrations};

const FORMAT: u32 = 1;
const MANIFEST: &str = "backup.json";
const TABLES: &str = "tables.json";

/// Rows the log cannot give back, with what to leave out. Order matters for nothing: there are
/// no references between these tables.
const TABLE_QUERIES: [(&str, &str); 11] = [
    ("notary_keys", "TRUE"),
    (
        "checkpoints",
        "tree_size <= $1 AND (tree_size = (SELECT MAX(tree_size) FROM checkpoints WHERE tree_size <= $1)
            OR witness_cosignatures_json <> '[]'::jsonb OR anchors_json <> '[]'::jsonb)",
    ),
    ("identity_providers", "TRUE"),
    ("witnesses", "TRUE"),
    ("federation_peers", "TRUE"),
    ("seen_checkpoints", "TRUE"),
    ("witness_logs", "TRUE"),
    ("webhooks", "TRUE"),
    (
        "webhook_deliveries",
        "delivered_at IS NULL AND failed_at IS NULL",
    ),
    ("evidence_blobs", "TRUE"),
    ("idempotency_keys", "expires_at > NOW()"),
];

#[derive(Serialize, Deserialize)]
struct Manifest {
    format: u32,
    created_at: Timestamp,
    server_version: String,
    notary_id: String,
    tree_size: u64,
    root_hash: String,
    /// The signing key is in the copy.
    has_key: bool,
    /// Evidence is in an S3 bucket and not in the copy.
    evidence_in_s3: bool,
    files: BTreeMap<String, FileInfo>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct FileInfo {
    size: u64,
    sha256: String,
}

type Tables = BTreeMap<String, Vec<Value>>;

pub struct Summary {
    pub tree_size: u64,
    pub root_hash: String,
    pub evidence_files: usize,
}

fn fail(what: impl std::fmt::Display) -> ApiError {
    ApiError::internal(what.to_string())
}

fn io(path: &Path) -> impl Fn(std::io::Error) -> ApiError + '_ {
    move |e| fail(format!("{}: {e}", path.display()))
}

/// Copy the notary to `dir`, next to a running server. A directory with an earlier copy of the
/// same notary is brought up to date: only what is new is copied.
pub async fn backup(
    config: &ServerConfig,
    dir: &Path,
    with_key: bool,
) -> Result<Summary, ApiError> {
    let earlier = read_manifest(dir)?;
    let mut tree = MerkleTree::new();
    let log = LogReader::open_with(&config.log_dir, |_, raw| {
        tree.push_leaf(raw);
    })?;
    if log.is_empty() {
        return Err(fail(format!(
            "there is no log in {}",
            config.log_dir.display()
        )));
    }
    // A damaged or replaced log must not overwrite the copy that could repair it.
    if let Some(earlier) = &earlier
        && !tree
            .root_at(earlier.tree_size)
            .is_ok_and(|r| root_string(r) == earlier.root_hash)
    {
        return Err(fail(format!(
            "the log does not continue the copy in {} ({} entries): keep that copy and use another directory",
            dir.display(),
            earlier.tree_size
        )));
    }

    // The log first, then the rows, then the files the rows name: nothing in the copy refers to
    // something that is not in it.
    let pool = connect(&config.database_url).await?;
    let tables = export_tables(&pool, log.len()).await?;
    pool.close().await;

    let known = earlier.map(|m| m.files).unwrap_or_default();
    let mut files = BTreeMap::new();
    for (path, size) in log.segments() {
        let name = format!("log/{}", file_name(&path));
        files.insert(name.clone(), copy(&path, &dir.join(name), Some(size))?);
    }
    let mut has_key = false;
    for name in [KEY_FILE, PUBLIC_KEYS_FILE] {
        let from = config.log_dir.join(name);
        if from.exists() && (with_key || name != KEY_FILE) {
            has_key |= name == KEY_FILE && holds_secret(&from)?;
            let name = format!("log/{name}");
            files.insert(name.clone(), copy(&from, &dir.join(name), None)?);
        }
    }
    let evidence_in_s3 = config.s3_uri().is_some();
    if !evidence_in_s3 {
        for root in evidence_roots(&tables) {
            let file = format!("{}.bin", hex::encode(parse_sha256_prefixed(root)?));
            let name = format!("evidence/{file}");
            let to = dir.join(&name);
            // Evidence never changes.
            let info = match known.get(&name) {
                Some(info) if fs::metadata(&to).is_ok_and(|m| m.len() == info.size) => info.clone(),
                _ => copy(&config.evidence_dir.join(file), &to, None)?,
            };
            files.insert(name, info);
        }
    }
    files.insert(TABLES.into(), write_json(&dir.join(TABLES), &tables)?);

    let manifest = Manifest {
        format: FORMAT,
        created_at: Timestamp::now(),
        server_version: env!("CARGO_PKG_VERSION").into(),
        notary_id: config.notary_id.clone(),
        tree_size: tree.len(),
        root_hash: root_string(tree.root()),
        has_key,
        evidence_in_s3,
        files,
    };
    write_json(&dir.join(MANIFEST), &manifest)?;
    Ok(summary(&manifest))
}

fn summary(m: &Manifest) -> Summary {
    Summary {
        tree_size: m.tree_size,
        root_hash: m.root_hash.clone(),
        evidence_files: m
            .files
            .keys()
            .filter(|f| f.starts_with("evidence/"))
            .count(),
    }
}

/// Check a copy: every file is there and unchanged, and the log holds up on its own.
pub fn verify_backup(dir: &Path) -> Result<(Summary, LogAudit), ApiError> {
    let (manifest, _, audit) = open_backup(dir)?;
    Ok((summary(&manifest), audit))
}

fn open_backup(dir: &Path) -> Result<(Manifest, Tables, LogAudit), ApiError> {
    let manifest = read_manifest(dir)?
        .ok_or_else(|| fail(format!("{} is not a backup: no {MANIFEST}", dir.display())))?;
    if manifest.format != FORMAT {
        return Err(fail(format!(
            "the backup has format {}, this version reads {FORMAT}",
            manifest.format
        )));
    }
    for (name, info) in &manifest.files {
        let path = dir.join(name);
        if !Path::new(name)
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            return Err(fail(format!("{MANIFEST} names a file outside: {name}")));
        }
        if digest(&path)? != *info {
            return Err(fail(format!("{} is damaged", path.display())));
        }
    }
    let tables: Tables = read_json(&dir.join(TABLES))?;
    let mut tree = MerkleTree::new();
    let mut audit = LogAudit::default();
    LogReader::open_with(&dir.join("log"), |index, raw| {
        tree.push_leaf(raw);
        audit.check(index, raw);
    })?;
    if (tree.len(), root_string(tree.root())) != (manifest.tree_size, manifest.root_hash.clone()) {
        return Err(fail(format!(
            "the log in the copy does not match {MANIFEST}"
        )));
    }
    let keys: Vec<NotaryPublicKeyInfo> = rows(&tables, "notary_keys")?;
    let checkpoints: Vec<CheckpointRow> = rows(&tables, "checkpoints")?;
    check_checkpoints(
        &mut audit,
        &tree,
        &keys,
        checkpoints.into_iter().map(Into::into),
    );
    Ok((manifest, tables, audit))
}

fn rows<T: serde::de::DeserializeOwned>(tables: &Tables, name: &str) -> Result<Vec<T>, ApiError> {
    let rows = tables.get(name).cloned().unwrap_or_default();
    serde_json::from_value(Value::Array(rows)).map_err(|e| fail(format!("{TABLES}, {name}: {e}")))
}

/// Every checkpoint the notary signed must agree with its log.
fn check_checkpoints(
    audit: &mut LogAudit,
    tree: &MerkleTree,
    keys: &[NotaryPublicKeyInfo],
    checkpoints: impl Iterator<Item = Checkpoint>,
) {
    for cp in checkpoints {
        let size = cp.payload.tree_size;
        if !tree
            .root_at(size)
            .is_ok_and(|r| root_string(r) == cp.payload.root_hash)
        {
            audit.report(format!(
                "checkpoint {size}: its root is not the one of the log"
            ));
            continue;
        }
        let signed = keys
            .iter()
            .find(|k| k.notary_key_id == cp.payload.notary_key_id)
            .is_some_and(|k| {
                canonicalize_struct(&cp.payload).is_ok_and(|jcs| {
                    verify_checkpoint_signature(&k.pubkey, &jcs, &cp.signature).is_ok()
                })
            });
        if !signed {
            audit.report(format!("checkpoint {size}: the signature is not valid"));
        }
    }
}

/// Check the log of this notary and the checkpoints in its database, next to a running server.
pub async fn verify_log(config: &ServerConfig) -> Result<(Summary, LogAudit), ApiError> {
    const PAGE: i64 = 10_000;
    let mut tree = MerkleTree::new();
    let mut audit = LogAudit::default();
    LogReader::open_with(&config.log_dir, |index, raw| {
        tree.push_leaf(raw);
        audit.check(index, raw);
    })?;
    let pool = connect(&config.database_url).await?;
    let keys: Vec<NotaryPublicKeyInfo> =
        sqlx::query_scalar::<_, Json<NotaryPublicKeyInfo>>("SELECT to_jsonb(k) FROM notary_keys k")
            .fetch_all(&pool)
            .await?
            .into_iter()
            .map(|Json(k)| k)
            .collect();
    let mut from = -1i64;
    loop {
        // What was signed after the log was read cannot be checked against it.
        let page: Vec<CheckpointRow> = sqlx::query_as(&format!(
            "SELECT {CHECKPOINT_COLUMNS} FROM checkpoints WHERE tree_size > $1 AND tree_size <= $2 ORDER BY tree_size LIMIT {PAGE}"
        ))
        .bind(from)
        .bind(tree.len() as i64)
        .fetch_all(&pool)
        .await?;
        let Some(last) = page.last() else { break };
        from = last.tree_size;
        check_checkpoints(&mut audit, &tree, &keys, page.into_iter().map(Into::into));
    }
    let summary = Summary {
        tree_size: tree.len(),
        root_hash: root_string(tree.root()),
        evidence_files: 0,
    };
    Ok((summary, audit))
}

/// Set up an empty log directory and an empty database from a copy.
pub async fn restore(config: &ServerConfig, dir: &Path) -> Result<Summary, ApiError> {
    let (manifest, tables, audit) = open_backup(dir)?;
    if audit.problems > 0 {
        tracing::warn!(
            problems = audit.problems,
            "the copy is complete, but `verify-log` finds problems in its log"
        );
    }
    if manifest.notary_id != config.notary_id {
        return Err(fail(format!(
            "this is a copy of {}, but NOTARY_ID is {}",
            manifest.notary_id, config.notary_id
        )));
    }
    if manifest.evidence_in_s3 != config.s3_uri().is_some() {
        return Err(fail(
            "the evidence of this notary was in S3 (NOTARY_EVIDENCE_S3_URI) when it was copied, or the other way round",
        ));
    }
    let own_key = config.kms().map_err(fail)?.is_some() || config.signing_key.is_some();
    if !manifest.has_key && !own_key {
        return Err(fail(
            "the copy has no signing key: configure the key of this notary, or it would continue as another one",
        ));
    }
    let used = |d: &PathBuf| fs::read_dir(d).is_ok_and(|mut entries| entries.next().is_some());
    if used(&config.log_dir) {
        return Err(fail(format!("{} is not empty", config.log_dir.display())));
    }
    let pool = connect(&config.database_url).await?;
    run_migrations(&pool).await?;
    let empty: bool = sqlx::query_scalar(
        "SELECT leaf_count = 0 AND NOT EXISTS (SELECT 1 FROM keys) AND NOT EXISTS (SELECT 1 FROM checkpoints)
         FROM projection_state WHERE id = 1",
    )
    .fetch_one(&pool)
    .await?;
    if !empty {
        return Err(fail("the database is not empty"));
    }

    for name in manifest.files.keys() {
        let to = match name.split_once('/') {
            Some(("log", file)) => config.log_dir.join(file),
            Some(("evidence", file)) => config.evidence_dir.join(file),
            _ => continue,
        };
        copy(&dir.join(name), &to, None)?;
    }
    import_tables(&pool, &tables).await?;
    let log = LogReader::open(&config.log_dir)?;
    let signer = open_signer(config)?;
    rebuild_db_from_log(&pool, &log, signer.as_ref()).await?;
    pool.close().await;
    Ok(summary(&manifest))
}

async fn export_tables(pool: &PgPool, tree_size: u64) -> Result<Tables, ApiError> {
    // One snapshot for all of them.
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let mut tables = Tables::new();
    for (table, condition) in TABLE_QUERIES {
        let rows: Vec<Value> = sqlx::query_scalar(&format!(
            "SELECT to_jsonb(t) FROM {table} t WHERE $1::bigint IS NOT NULL AND ({condition})"
        ))
        .bind(tree_size as i64)
        .fetch_all(&mut *tx)
        .await?;
        tables.insert(table.into(), rows);
    }
    Ok(tables)
}

async fn import_tables(pool: &PgPool, tables: &Tables) -> Result<(), ApiError> {
    let mut tx = pool.begin().await?;
    for (table, _) in TABLE_QUERIES {
        for rows in tables
            .get(table)
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .chunks(1000)
        {
            sqlx::query(&format!(
                "INSERT INTO {table} SELECT * FROM jsonb_populate_recordset(NULL::{table}, $1) ON CONFLICT DO NOTHING"
            ))
            .bind(Json(rows))
            .execute(&mut *tx)
            .await?;
        }
    }
    sqlx::query(
        "SELECT setval(pg_get_serial_sequence('webhook_deliveries', 'id'), (SELECT COALESCE(MAX(id), 0) + 1 FROM webhook_deliveries))",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

fn evidence_roots(tables: &Tables) -> BTreeSet<&str> {
    tables["evidence_blobs"]
        .iter()
        .filter_map(|row| row["evidence_root"].as_str())
        .collect()
}

fn root_string(root: [u8; 32]) -> String {
    format!("sha256:{}", hex::encode(root))
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, ApiError> {
    let raw = fs::read(path).map_err(io(path))?;
    serde_json::from_slice(&raw).map_err(|e| fail(format!("{}: {e}", path.display())))
}

fn read_manifest(dir: &Path) -> Result<Option<Manifest>, ApiError> {
    let path = dir.join(MANIFEST);
    path.exists().then(|| read_json(&path)).transpose()
}

/// Complete under its final name or not there at all, and readable by the owner only: a copy
/// holds the signing key and the evidence.
fn write_file(
    to: &Path,
    write: impl FnOnce(&mut File) -> std::io::Result<FileInfo>,
) -> Result<FileInfo, ApiError> {
    let parent = to.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent).map_err(io(parent))?;
    let tmp = to.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp).map_err(io(&tmp))?;
    let info = write(&mut file)
        .and_then(|info| file.sync_all().map(|()| info))
        .and_then(|info| fs::rename(&tmp, to).map(|()| info))
        .map_err(io(to))?;
    sync_dir(parent)?;
    Ok(info)
}

fn write_json(to: &Path, value: &impl Serialize) -> Result<FileInfo, ApiError> {
    let bytes = serde_json::to_vec_pretty(&json!(value)).map_err(fail)?;
    write_file(to, |file| {
        file.write_all(&bytes)?;
        Ok(FileInfo {
            size: bytes.len() as u64,
            sha256: hex::encode(Sha256::digest(&bytes)),
        })
    })
}

/// Copy a file, or its first `limit` bytes: a running server appends to the last log segment.
fn copy(from: &Path, to: &Path, limit: Option<u64>) -> Result<FileInfo, ApiError> {
    let source = File::open(from).map_err(io(from))?;
    let info = write_file(to, |file| {
        hash_stream(source.take(limit.unwrap_or(u64::MAX)), file)
    })?;
    if limit.is_some_and(|l| l != info.size) {
        return Err(fail(format!("{} got shorter meanwhile", from.display())));
    }
    Ok(info)
}

fn digest(path: &Path) -> Result<FileInfo, ApiError> {
    let file = File::open(path).map_err(io(path))?;
    hash_stream(file, &mut std::io::sink()).map_err(io(path))
}

fn hash_stream(mut from: impl Read, to: &mut impl Write) -> std::io::Result<FileInfo> {
    let mut hash = Sha256::new();
    let mut size = 0;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            return Ok(FileInfo {
                size,
                sha256: hex::encode(hash.finalize()),
            });
        }
        hash.update(&buf[..n]);
        to.write_all(&buf[..n])?;
        size += n as u64;
    }
}
