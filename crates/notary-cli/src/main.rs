use std::fs;
use std::path::PathBuf;

use anyhow::{Result, bail};
use chrono::{Duration, SubsecRound, Utc};
use clap::{Parser, Subcommand};
use notary_cli::client::NotaryHttpClient;
use notary_cli::keystore::{KeyFile, default_key_path};
use notary_cli::verify_files_with_witnesses;
use notary_core::c2sp::{format_c2sp_checkpoint_body, sign_c2sp_cosignature_v1};
use notary_core::envelope::{Recipient, seal_evidence};
use notary_core::jcs::{canonicalize_struct, compute_terms_hash, parse_sha256_prefixed};
use notary_core::keys::{
    sign_commitment, sign_event, sign_key_revocation, sign_key_rotation, sign_mandate,
    sign_mandate_revocation, sign_witness_checkpoint_at, verify_checkpoint_signature,
};
use notary_core::merkle::{EvidenceBundle, verify_consistency_proof};
use notary_core::types::{
    Checkpoint, CommitmentKind, CommitmentPayload, EventType, IdentityLevel, MandateConfirm,
    MandateLimits, MandatePayload, MandateScope, MoneyAmount, NotaryPublicKeyInfo,
    PROTOCOL_VERSION, Party, SignedBy, SignedMandate, StorageMode, WellKnownNotary,
};
use rand::RngCore;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Parser)]
#[command(
    name = "notary",
    version,
    about = "Notary CLI for cryptographic notarization"
)]
struct Cli {
    #[arg(
        long,
        env = "NOTARY_SERVER_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    server: String,

    #[arg(long, env = "NOTARY_KEY_FILE")]
    key_file: Option<PathBuf>,

    #[arg(long, default_value = "default")]
    key_name: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Keys {
        #[command(subcommand)]
        action: KeysCmd,
    },
    Mandates {
        #[command(subcommand)]
        action: MandatesCmd,
    },
    Commit {
        #[arg(long)]
        kind: String,
        #[arg(long)]
        terms: PathBuf,
        #[arg(long)]
        parties: PathBuf,
        #[arg(long, default_value = "sealed")]
        storage_mode: String,
        #[arg(long)]
        evidence: Option<PathBuf>,
        #[arg(long)]
        recipients: Option<PathBuf>,
        #[arg(long)]
        mandate_id: Option<String>,
        #[arg(long)]
        prev: Option<String>,
        #[arg(long)]
        amount: Option<String>,
        #[arg(long, default_value = "EUR")]
        currency: String,
        #[arg(long)]
        out_commitment: Option<PathBuf>,
        #[arg(long)]
        out_receipt: Option<PathBuf>,
        /// 16-byte salt as 32 hex chars. Omit to generate a fresh random salt.
        #[arg(long)]
        salt: Option<String>,
        /// Where to save the terms proof (terms + salt + terms_hash). Without it the proof
        /// is saved as `notary-terms-<id>.json` in the current directory.
        #[arg(long)]
        out_terms_proof: Option<PathBuf>,
    },
    Sign {
        commitment_id: String,
        #[arg(long)]
        commitment: PathBuf,
        #[arg(long)]
        mandate_id: Option<String>,
        #[arg(long)]
        out_receipt: Option<PathBuf>,
    },
    Event {
        commitment_id: String,
        #[arg(long)]
        event_type: String,
        #[arg(long)]
        payload_hash: Option<String>,
    },
    Chain {
        commitment_id: String,
    },
    Verify {
        receipt: PathBuf,
        #[arg(long)]
        commitment: PathBuf,
        #[arg(long)]
        notary_keys: Option<PathBuf>,
        #[arg(long)]
        mandates: Option<PathBuf>,
        #[arg(long)]
        disclosure: Option<PathBuf>,
        /// Trusted witness allowlist file (`GET /v1/log/witnesses` JSON or bare array).
        #[arg(long)]
        witnesses: Option<PathBuf>,
        /// Minimum number of valid trusted witness cosignatures required (defaults to 1 when --witnesses is given).
        #[arg(long)]
        min_witnesses: Option<usize>,
        /// Terms proof written by `notary commit`: checks that terms + salt give terms_hash.
        #[arg(long)]
        terms_proof: Option<PathBuf>,
        /// Accept the notary key named inside the receipt instead of a pinned key list.
        /// This only proves internal consistency, not who issued the receipt.
        #[arg(long)]
        trust_receipt_key: bool,
    },
    Witness {
        #[command(subcommand)]
        action: WitnessCmd,
    },
}

#[derive(Subcommand)]
enum WitnessCmd {
    List,
    Register {
        #[arg(long)]
        witness_id: String,
        #[arg(long)]
        pubkey: String,
        #[arg(long)]
        endpoint_url: Option<String>,
        #[arg(long, env = "NOTARY_ADMIN_TOKEN")]
        admin_token: Option<String>,
    },
    Revoke {
        witness_id: String,
        #[arg(long, env = "NOTARY_ADMIN_TOKEN")]
        admin_token: Option<String>,
    },
    Run {
        #[arg(long)]
        witness_id: String,
        #[arg(long)]
        state_file: PathBuf,
        #[arg(long, default_value_t = 60)]
        interval_sec: u64,
        #[arg(long)]
        once: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WitnessRunnerState {
    notary_id: String,
    pinned_public_keys: Vec<NotaryPublicKeyInfo>,
    last_tree_size: u64,
    last_root_hash: Option<String>,
}

#[derive(Subcommand)]
enum KeysCmd {
    Generate,
    Register {
        #[arg(long, default_value = "L0")]
        level: String,
        #[arg(long)]
        attested_by: Option<String>,
    },
    Rotate {
        #[arg(long)]
        new_key_file: PathBuf,
    },
    Revoke,
}

#[derive(Subcommand)]
enum MandatesCmd {
    Create {
        #[arg(long)]
        agent: String,
        #[arg(long, default_value = "bilateral,purchase")]
        kinds: String,
        #[arg(long)]
        max_amount: Option<String>,
        #[arg(long)]
        confirm_above: Option<String>,
        #[arg(long, default_value = "EUR")]
        currency: String,
        #[arg(long, default_value_t = 30)]
        valid_days: i64,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Revoke {
        mandate_id: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let key_path = cli
        .key_file
        .clone()
        .unwrap_or_else(|| default_key_path(&cli.key_name));
    let client = NotaryHttpClient::new(&cli.server);

    match cli.command {
        Commands::Verify {
            receipt,
            commitment,
            notary_keys,
            mandates,
            disclosure,
            witnesses,
            min_witnesses,
            terms_proof,
            trust_receipt_key,
        } => {
            if notary_keys.is_none() && !trust_receipt_key {
                bail!(
                    "--notary-keys is required: pass the notary's /.well-known/notary document \
                     (or a list of its public keys). Use --trust-receipt-key only for a self-check."
                );
            }
            let min_w = min_witnesses.unwrap_or(if witnesses.is_some() { 1 } else { 0 });
            let report = verify_files_with_witnesses(
                &receipt,
                &commitment,
                notary_keys.as_deref(),
                mandates.as_deref(),
                disclosure.as_deref(),
                witnesses.as_deref(),
                min_w,
            )?;
            let mut report = serde_json::to_value(&report)?;
            report["notary_key_pinned"] = json!(notary_keys.is_some());
            if let Some(tp) = terms_proof {
                let parsed: Commitment = serde_json::from_str(&fs::read_to_string(&commitment)?)?;
                verify_terms_proof(&tp, &parsed.terms_hash)?;
                report["terms_verified"] = json!(true);
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(());
        }
        Commands::Witness { action } => match action {
            WitnessCmd::List => {
                let (st, val) = client.unsigned_get("/v1/log/witnesses").await?;
                NotaryHttpClient::ensure_ok(st, &val)?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            WitnessCmd::Register {
                witness_id,
                pubkey,
                endpoint_url,
                admin_token,
            } => {
                let body = json!({
                    "witness_id": witness_id,
                    "pubkey": pubkey,
                    "endpoint_url": endpoint_url,
                });
                let (st, val) = client
                    .admin_json(
                        "POST",
                        "/v1/log/witnesses",
                        admin_token.as_deref(),
                        Some(&body),
                    )
                    .await?;
                NotaryHttpClient::ensure_ok(st, &val)?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            WitnessCmd::Revoke {
                witness_id,
                admin_token,
            } => {
                let path = format!("/v1/log/witnesses/{witness_id}");
                let (st, val) = client
                    .admin_json("DELETE", &path, admin_token.as_deref(), None)
                    .await?;
                NotaryHttpClient::ensure_ok(st, &val)?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            WitnessCmd::Run {
                witness_id,
                state_file,
                interval_sec,
                once,
            } => {
                let kf = KeyFile::load(&key_path)?;
                let sig_key = kf.signing_key()?;
                loop {
                    let result =
                        witness_sync_once(&client, &sig_key, &witness_id, &state_file).await?;
                    println!("{}", serde_json::to_string_pretty(&result)?);
                    if once {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(interval_sec.max(1))).await;
                }
            }
        },
        Commands::Keys { action } => match action {
            KeysCmd::Generate => {
                let kf = KeyFile::generate();
                kf.save(&key_path)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "key_file": key_path,
                        "key_id": kf.key_id,
                        "enc_pubkey": kf.enc_pubkey,
                    }))?
                );
            }
            KeysCmd::Register { level, attested_by } => {
                let kf = KeyFile::load(&key_path)?;
                let sig_key = kf.signing_key()?;
                let id_level: IdentityLevel =
                    serde_json::from_value(json!(level)).unwrap_or(IdentityLevel::L0);
                let body = json!({
                    "key_id": kf.key_id,
                    "pubkey": kf.key_id,
                    "enc_pubkey": kf.enc_pubkey,
                    "identity_level": id_level,
                    "attested_by": attested_by,
                });
                let (st, val) = client
                    .signed_json(&sig_key, "POST", "/v1/keys", Some(&body))
                    .await?;
                NotaryHttpClient::ensure_ok(st, &val)?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            KeysCmd::Rotate { new_key_file } => {
                let old_kf = KeyFile::load(&key_path)?;
                let old_sig = old_kf.signing_key()?;
                let new_kf = KeyFile::generate();
                new_kf.save(&new_key_file)?;
                let rot_sig = sign_key_rotation(&old_sig, &old_kf.key_id, &new_kf.key_id);
                let body = json!({
                    "new_key_id": new_kf.key_id,
                    "new_pubkey": new_kf.key_id,
                    "new_enc_pubkey": new_kf.enc_pubkey,
                    "signature": rot_sig,
                });
                let path = format!("/v1/keys/{}/rotate", old_kf.key_id);
                let (st, val) = client
                    .signed_json(&old_sig, "POST", &path, Some(&body))
                    .await?;
                NotaryHttpClient::ensure_ok(st, &val)?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            KeysCmd::Revoke => {
                let kf = KeyFile::load(&key_path)?;
                let sig_key = kf.signing_key()?;
                let rev_sig = sign_key_revocation(&sig_key, &kf.key_id);
                let body = json!({ "signature": rev_sig });
                let path = format!("/v1/keys/{}/revoke", kf.key_id);
                let (st, val) = client
                    .signed_json(&sig_key, "POST", &path, Some(&body))
                    .await?;
                NotaryHttpClient::ensure_ok(st, &val)?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
        },
        Commands::Mandates { action } => match action {
            MandatesCmd::Create {
                agent,
                kinds,
                max_amount,
                confirm_above,
                currency,
                valid_days,
                out,
            } => {
                let kf = KeyFile::load(&key_path)?;
                let sig_key = kf.signing_key()?;
                let parsed_kinds: Vec<CommitmentKind> = kinds
                    .split(',')
                    .map(|k| serde_json::from_value(json!(k.trim())))
                    .collect::<std::result::Result<_, _>>()?;
                let now = Utc::now();
                let payload = MandatePayload {
                    version: PROTOCOL_VERSION,
                    principal: kf.key_id.clone(),
                    agent,
                    scope: MandateScope {
                        kinds: parsed_kinds,
                        schemas: None,
                    },
                    limits: MandateLimits {
                        max_amount: max_amount
                            .map(|v| -> Result<MoneyAmount> {
                                Ok(MoneyAmount {
                                    currency: currency.clone(),
                                    value: v.parse::<Decimal>()?,
                                })
                            })
                            .transpose()?,
                        counterparties: None,
                    },
                    confirm: MandateConfirm {
                        above: confirm_above
                            .map(|v| -> Result<MoneyAmount> {
                                Ok(MoneyAmount {
                                    currency: currency.clone(),
                                    value: v.parse::<Decimal>()?,
                                })
                            })
                            .transpose()?,
                    },
                    valid_from: now,
                    valid_until: now + Duration::days(valid_days),
                };
                let mid = payload.mandate_id()?;
                let signed = SignedMandate {
                    mandate_id: mid.clone(),
                    payload,
                    signature: sign_mandate(&sig_key, &mid),
                };
                let (st, val) = client
                    .signed_json(
                        &sig_key,
                        "POST",
                        "/v1/mandates",
                        Some(&serde_json::to_value(&signed)?),
                    )
                    .await?;
                NotaryHttpClient::ensure_ok(st, &val)?;
                if let Some(out_path) = out {
                    fs::write(out_path, serde_json::to_string_pretty(&signed)?)?;
                }
                println!("{}", serde_json::to_string_pretty(&signed)?);
            }
            MandatesCmd::Revoke { mandate_id } => {
                let kf = KeyFile::load(&key_path)?;
                let sig_key = kf.signing_key()?;
                let sig = sign_mandate_revocation(&sig_key, &mandate_id);
                let path = format!("/v1/mandates/{mandate_id}/revoke");
                let (st, val) = client
                    .signed_json(&sig_key, "POST", &path, Some(&json!({ "signature": sig })))
                    .await?;
                NotaryHttpClient::ensure_ok(st, &val)?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
        },
        Commands::Commit {
            kind,
            terms,
            parties,
            storage_mode,
            evidence,
            recipients,
            mandate_id,
            prev,
            amount,
            currency,
            out_commitment,
            out_receipt,
            salt: salt_hex,
            out_terms_proof,
        } => {
            let kf = KeyFile::load(&key_path)?;
            let sig_key = kf.signing_key()?;
            let terms_val: Value = serde_json::from_str(&fs::read_to_string(&terms)?)?;
            let parties_vec: Vec<Party> = serde_json::from_str(&fs::read_to_string(&parties)?)?;
            let parsed_kind: CommitmentKind = serde_json::from_value(json!(kind))?;
            let parsed_mode: StorageMode = serde_json::from_value(json!(storage_mode))?;

            let salt = match salt_hex {
                Some(h) => parse_salt(&h)?,
                None => {
                    let mut s = [0u8; 16];
                    rand::rngs::OsRng.fill_bytes(&mut s);
                    s
                }
            };
            let terms_hash = compute_terms_hash(&salt, &terms_val)?;

            let evidence_root = if let Some(ev_path) = evidence {
                let mut bundle: EvidenceBundle =
                    serde_json::from_str(&fs::read_to_string(&ev_path)?)?;
                // evidence_root is public: salt it like terms_hash so short terms cannot be guessed.
                if bundle.salt.is_none() {
                    bundle.salt = Some(hex::encode(salt));
                }
                let (ev_root, _, _) = bundle.build_evidence_tree()?;
                match parsed_mode {
                    StorageMode::Sealed | StorageMode::Escrowed => {
                        let rec_path = recipients.ok_or_else(|| {
                            anyhow::anyhow!("--recipients required for sealed/escrowed evidence")
                        })?;
                        let rec_list: Vec<Recipient> =
                            serde_json::from_str(&fs::read_to_string(rec_path)?)?;
                        let env = seal_evidence(
                            &serde_json::to_vec(&bundle)?,
                            &ev_root,
                            &rec_list,
                            None,
                        )?;
                        let put_body = json!({
                            "storage_mode": parsed_mode,
                            "envelope": env,
                        });
                        let (st, val) = client
                            .signed_json(
                                &sig_key,
                                "PUT",
                                &format!("/v1/evidence/{ev_root}"),
                                Some(&put_body),
                            )
                            .await?;
                        NotaryHttpClient::ensure_ok(st, &val)?;
                    }
                    StorageMode::Public => {
                        let put_body = json!({
                            "storage_mode": "public",
                            "public_bundle": bundle,
                        });
                        let (st, val) = client
                            .signed_json(
                                &sig_key,
                                "PUT",
                                &format!("/v1/evidence/{ev_root}"),
                                Some(&put_body),
                            )
                            .await?;
                        NotaryHttpClient::ensure_ok(st, &val)?;
                    }
                    StorageMode::SelfOnly => {}
                }
                Some(ev_root)
            } else {
                None
            };

            let commitment = CommitmentPayload {
                version: PROTOCOL_VERSION,
                kind: parsed_kind,
                terms_hash: terms_hash.clone(),
                evidence_root,
                storage_mode: parsed_mode,
                parties: parties_vec,
                quorum: None,
                prev,
                valid_until: None,
                meta: None,
            };
            let cid = commitment.commitment_id()?;
            // The salt is the only way to prove the terms later: save it before anything is sent.
            let proof_path = out_terms_proof.unwrap_or_else(|| {
                let short = cid.trim_start_matches("sha256:");
                PathBuf::from(format!(
                    "notary-terms-{}.json",
                    &short[..16.min(short.len())]
                ))
            });
            write_private(
                &proof_path,
                &serde_json::to_string_pretty(&json!({
                    "version": PROTOCOL_VERSION,
                    "commitment_id": cid,
                    "terms_hash": terms_hash,
                    "salt": hex::encode(salt),
                    "terms": terms_val,
                }))?,
            )?;
            eprintln!(
                "terms proof saved to {} (keep it private: it holds the terms and the salt)",
                proof_path.display()
            );
            let phash = commitment.parties_hash()?;
            let sig = sign_commitment(&sig_key, &cid, &terms_hash, &phash);
            let signed_by = if mandate_id.is_some() {
                SignedBy::Agent
            } else {
                SignedBy::Human
            };
            let amt = amount
                .map(|v| -> Result<MoneyAmount> {
                    Ok(MoneyAmount {
                        currency,
                        value: v.parse::<Decimal>()?,
                    })
                })
                .transpose()?;

            let req_body = json!({
                "commitment": commitment,
                "signature": sig,
                "signed_by": signed_by,
                "mandate_id": mandate_id,
                "amount": amt,
            });
            if let Some(p) = out_commitment {
                fs::write(p, serde_json::to_string_pretty(&commitment)?)?;
            }
            let (st, val) = client
                .signed_json(&sig_key, "POST", "/v1/commitments", Some(&req_body))
                .await?;
            NotaryHttpClient::ensure_ok(st, &val)?;
            if let Some(p) = out_receipt {
                fs::write(p, serde_json::to_string_pretty(&val)?)?;
            }
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Commands::Sign {
            commitment_id,
            commitment,
            mandate_id,
            out_receipt,
        } => {
            let kf = KeyFile::load(&key_path)?;
            let sig_key = kf.signing_key()?;
            let c: CommitmentPayload = serde_json::from_str(&fs::read_to_string(&commitment)?)?;
            if c.commitment_id()? != commitment_id {
                bail!("commitment file does not match commitment_id");
            }
            let phash = c.parties_hash()?;
            let sig = sign_commitment(&sig_key, &commitment_id, &c.terms_hash, &phash);
            let signed_by = if mandate_id.is_some() {
                SignedBy::Agent
            } else {
                SignedBy::Human
            };
            let body = json!({
                "signature": sig,
                "signed_by": signed_by,
                "mandate_id": mandate_id,
            });
            let path = format!("/v1/commitments/{commitment_id}/signatures");
            let (st, val) = client
                .signed_json(&sig_key, "POST", &path, Some(&body))
                .await?;
            NotaryHttpClient::ensure_ok(st, &val)?;
            if let Some(p) = out_receipt {
                fs::write(p, serde_json::to_string_pretty(&val)?)?;
            }
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Commands::Event {
            commitment_id,
            event_type,
            payload_hash,
        } => {
            let kf = KeyFile::load(&key_path)?;
            let sig_key = kf.signing_key()?;
            let ev: EventType = serde_json::from_value(json!(event_type))?;
            let sig = sign_event(
                &sig_key,
                &commitment_id,
                ev.as_str(),
                payload_hash.as_deref().unwrap_or(""),
            );
            let body = json!({
                "event_type": ev,
                "payload_hash": payload_hash,
                "signature": sig,
            });
            let path = format!("/v1/commitments/{commitment_id}/events");
            let (st, val) = client
                .signed_json(&sig_key, "POST", &path, Some(&body))
                .await?;
            NotaryHttpClient::ensure_ok(st, &val)?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Commands::Chain { commitment_id } => {
            let kf = KeyFile::load(&key_path)?;
            let sig_key = kf.signing_key()?;
            let path = format!("/v1/commitments/{commitment_id}/chain");
            let (st, val) = client.signed_json(&sig_key, "GET", &path, None).await?;
            NotaryHttpClient::ensure_ok(st, &val)?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
    }
    Ok(())
}

type Commitment = CommitmentPayload;

fn parse_salt(h: &str) -> Result<[u8; 16]> {
    let bytes = hex::decode(h.trim())?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("--salt must be exactly 16 bytes (32 hex chars)"))
}

fn verify_terms_proof(path: &std::path::Path, expected: &str) -> Result<()> {
    let v: Value = serde_json::from_str(&fs::read_to_string(path)?)?;
    let salt = parse_salt(
        v.get("salt")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("terms proof has no 'salt'"))?,
    )?;
    let terms = v
        .get("terms")
        .ok_or_else(|| anyhow::anyhow!("terms proof has no 'terms'"))?;
    let computed = compute_terms_hash(&salt, terms)?;
    if computed != expected {
        bail!("terms proof does not match terms_hash: computed {computed}, expected {expected}");
    }
    Ok(())
}

fn write_private(path: &std::path::Path, data: &str) -> Result<()> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(data.as_bytes())?;
    Ok(())
}

fn write_private_atomic(path: &std::path::Path, data: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    write_private(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

async fn witness_sync_once(
    client: &NotaryHttpClient,
    sig_key: &notary_core::keys::SigningKeyPair,
    witness_id: &str,
    state_file: &std::path::Path,
) -> Result<Value> {
    let mut state: WitnessRunnerState = if state_file.exists() {
        serde_json::from_str(&fs::read_to_string(state_file)?)?
    } else {
        let (st, wk_val) = client.unsigned_get("/.well-known/notary").await?;
        NotaryHttpClient::ensure_ok(st, &wk_val)?;
        let wk: WellKnownNotary = serde_json::from_value(wk_val)?;
        WitnessRunnerState {
            notary_id: wk.notary_id,
            pinned_public_keys: wk.public_keys,
            last_tree_size: 0,
            last_root_hash: None,
        }
    };

    let (st, cp_val) = client.unsigned_get("/v1/log/checkpoint").await?;
    NotaryHttpClient::ensure_ok(st, &cp_val)?;
    let cp: Checkpoint = serde_json::from_value(cp_val)?;

    if cp.payload.notary_id != state.notary_id {
        bail!(
            "checkpoint notary_id '{}' does not match pinned '{}'",
            cp.payload.notary_id,
            state.notary_id
        );
    }
    let Some(pk) = state
        .pinned_public_keys
        .iter()
        .find(|k| k.notary_key_id == cp.payload.notary_key_id)
    else {
        bail!(
            "checkpoint signed by unknown notary_key_id '{}'",
            cp.payload.notary_key_id
        );
    };
    let cp_jcs = canonicalize_struct(&cp.payload)?;
    verify_checkpoint_signature(&pk.pubkey, &cp_jcs, &cp.signature)?;

    if cp.payload.tree_size == 0 {
        return Ok(json!({
            "status": "idle",
            "reason": "empty_log",
            "tree_size": 0
        }));
    }

    if state.last_tree_size > 0 {
        if cp.payload.tree_size < state.last_tree_size {
            bail!(
                "split-view/rollback detected: tree_size regressed from {} to {}",
                state.last_tree_size,
                cp.payload.tree_size
            );
        }
        if cp.payload.tree_size == state.last_tree_size {
            if state.last_root_hash.as_deref() != Some(cp.payload.root_hash.as_str()) {
                bail!(
                    "split-view detected: root_hash changed at tree_size {}",
                    cp.payload.tree_size
                );
            }
            return Ok(json!({
                "status": "unchanged",
                "tree_size": cp.payload.tree_size,
                "root_hash": cp.payload.root_hash
            }));
        }
        let prev_root_str = state
            .last_root_hash
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("state file missing last_root_hash"))?;
        let proof_path = format!(
            "/v1/log/proof/consistency?from={}&to={}",
            state.last_tree_size, cp.payload.tree_size
        );
        let (pst, proof_val) = client.unsigned_get(&proof_path).await?;
        NotaryHttpClient::ensure_ok(pst, &proof_val)?;
        let proof_strs: Vec<String> = proof_val
            .get("consistency_proof")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let r1 = parse_sha256_prefixed(prev_root_str)?;
        let r2 = parse_sha256_prefixed(&cp.payload.root_hash)?;
        let nodes: Vec<[u8; 32]> = proof_strs
            .iter()
            .map(|s| parse_sha256_prefixed(s))
            .collect::<Result<_, _>>()?;
        verify_consistency_proof(state.last_tree_size, cp.payload.tree_size, &r1, &r2, &nodes)?;
    }

    let w_ts = Utc::now().trunc_subsecs(6);
    let sig = sign_witness_checkpoint_at(sig_key, &cp_jcs, w_ts);
    let c2sp_body = format_c2sp_checkpoint_body(
        &cp.payload.notary_id,
        cp.payload.tree_size,
        &cp.payload.root_hash,
    )?;
    let c2sp_sig =
        sign_c2sp_cosignature_v1(sig_key, witness_id, &c2sp_body, w_ts.timestamp() as u64);

    let body = json!({
        "tree_size": cp.payload.tree_size,
        "witness_id": witness_id,
        "witness_key_id": sig_key.key_id(),
        "timestamp": w_ts,
        "signature": sig,
        "c2sp_signature": c2sp_sig,
    });
    let (wst, wval) = client.unsigned_post_json("/v1/log/witness", &body).await?;
    NotaryHttpClient::ensure_ok(wst, &wval)?;

    state.last_tree_size = cp.payload.tree_size;
    state.last_root_hash = Some(cp.payload.root_hash.clone());
    write_private_atomic(state_file, &serde_json::to_string_pretty(&state)?)?;

    Ok(json!({
        "status": "cosigned",
        "witness_id": witness_id,
        "tree_size": cp.payload.tree_size,
        "root_hash": cp.payload.root_hash,
        "timestamp": w_ts,
    }))
}
