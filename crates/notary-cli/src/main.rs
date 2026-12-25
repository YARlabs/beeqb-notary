use std::fs;
use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use notary_cli::client::{NotaryHttpClient, is_temporary};
use notary_cli::verify_files_with_witnesses;
use notary_core::Timestamp;
use notary_core::c2sp::{format_c2sp_checkpoint_body, sign_c2sp_cosignature_v1};
use notary_core::envelope::{
    Recipient, ReleasedShare, SealedEnvelope, escrow_evidence, open_escrowed, open_evidence,
    release_share, seal_evidence,
};
use notary_core::jcs::{canonicalize_struct, compute_terms_hash, parse_sha256_prefixed};
use notary_core::keyfile::{KeyFile, default_key_path, passphrase_from_env};
use notary_core::keys::{
    sign_commitment, sign_event, sign_key_revocation, sign_key_rotation,
    sign_key_rotation_acceptance, sign_mandate, sign_mandate_acceptance, sign_mandate_revocation,
    sign_witness_checkpoint_at, verify_checkpoint_signature,
};
use notary_core::merkle::{EvidenceBundle, verify_consistency_proof};
use notary_core::types::{
    Checkpoint, CommitmentKind, CommitmentPayload, CommitmentStatus, CounterpartyPolicy, EventType,
    MandateConfirm, MandateLimits, MandatePayload, MandateScope, MoneyAmount, NotaryPublicKeyInfo,
    PROTOCOL_VERSION, Party, SignedBy, SignedMandate, StorageMode, WellKnownNotary,
};
use rand::RngCore;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;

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
        /// Recorded in the commitment as `meta.amount`, where the limits of a mandate apply to it.
        #[arg(long)]
        amount: Option<String>,
        #[arg(long, default_value = "EUR")]
        currency: String,
        /// JSON file with the public `meta` object, e.g. `{"schema": "rental/v1"}`.
        #[arg(long)]
        meta: Option<PathBuf>,
        /// Signatures needed (multilateral only). Without it every required party must sign.
        #[arg(long)]
        quorum: Option<u32>,
        /// End of the commitment, e.g. `2027-01-31T00:00:00Z`.
        #[arg(long)]
        valid_until: Option<Timestamp>,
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
    /// Your commitments, newest first.
    List {
        /// pending, active, fulfilled, disputed, amended, revoked, withdrawn or expired.
        #[arg(long)]
        status: Option<String>,
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u32).range(1..=200))]
        limit: u32,
        /// `next` of the previous page.
        #[arg(long)]
        before: Option<u64>,
    },
    /// A commitment with its status, signatures and events.
    Show {
        commitment_id: String,
    },
    /// Fetch the latest receipt of a commitment.
    Receipt {
        commitment_id: String,
        #[arg(long)]
        out: Option<PathBuf>,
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
        /// Accept a commitment that not every required party has signed yet.
        #[arg(long)]
        allow_incomplete: bool,
    },
    Witness {
        #[command(subcommand)]
        action: WitnessCmd,
    },
    /// Read stored evidence.
    Evidence {
        #[command(subcommand)]
        action: EvidenceCmd,
    },
}

#[derive(Subcommand)]
enum EvidenceCmd {
    /// Fetch and decrypt evidence, and check it against its root.
    Open {
        evidence_root: String,
        /// Escrowed evidence: the share that another holder released to this key.
        #[arg(long)]
        share: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Agree that another person opens escrowed evidence: writes this key's share, encrypted for
    /// them. Together with their own share it is enough.
    Release {
        evidence_root: String,
        /// Key ID (ed25519:...) of the person who gets the share.
        #[arg(long)]
        to: String,
        /// Their encryption key (x25519:...). Default: the one named in the evidence.
        #[arg(long)]
        to_enc_pubkey: Option<String>,
        #[arg(long)]
        out: PathBuf,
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
    /// Create a key. With NOTARY_KEY_PASSPHRASE (or `_FILE`, `_COMMAND`) set, the file is
    /// encrypted.
    Generate,
    /// Encrypt an existing key file under the passphrase from the environment.
    Encrypt,
    /// Register the key. Its identity level is L0 until an identity provider attests it.
    Register,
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
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=36500))]
        valid_days: u64,
        /// Comma-separated `meta.schema` values the agent may sign. Default: any.
        #[arg(long)]
        schemas: Option<String>,
        /// Comma-separated key IDs the agent may deal with. Default: any.
        #[arg(long)]
        counterparties: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Mandates given and received; what is not accepted yet has no `accepted_at`.
    List,
    /// Agree, as the agent, to act under a mandate. It has no effect before that.
    Accept {
        mandate_id: String,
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
            allow_incomplete,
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
                allow_incomplete,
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
                let kf = KeyFile::load(&key_path, passphrase_from_env)?;
                let sig_key = kf.signing_key();
                loop {
                    match witness_sync_once(&client, &sig_key, &witness_id, &state_file).await {
                        Ok(result) => println!("{}", serde_json::to_string_pretty(&result)?),
                        // A witness outlives a restart of the notary; a split view ends it.
                        Err(e) if !once && is_temporary(&e) => eprintln!("will retry: {e:#}"),
                        Err(e) => return Err(e),
                    }
                    if once {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(interval_sec.max(1))).await;
                }
            }
        },
        Commands::Evidence { action } => {
            let kf = KeyFile::load(&key_path, passphrase_from_env)?;
            let secret = kf.encryption_key().secret;
            let (EvidenceCmd::Open { evidence_root, .. }
            | EvidenceCmd::Release { evidence_root, .. }) = &action;
            let path = format!("/v1/evidence/{evidence_root}");
            let (st, val) = client
                .signed_json(&kf.signing_key(), "GET", &path, None)
                .await?;
            NotaryHttpClient::ensure_ok(st, &val)?;
            match action {
                EvidenceCmd::Open {
                    evidence_root,
                    share,
                    out,
                } => {
                    let bundle = if val.get("ciphertext_b64").is_none() {
                        val
                    } else {
                        let env: SealedEnvelope = serde_json::from_value(val)?;
                        let plaintext = match share {
                            Some(p) => {
                                let released: ReleasedShare =
                                    serde_json::from_str(&fs::read_to_string(p)?)?;
                                open_escrowed(&env, &kf.key_id, &secret, &released)?
                            }
                            None => open_evidence(&env, &kf.key_id, &secret)?,
                        };
                        serde_json::from_slice(&plaintext)?
                    };
                    let mut parsed: EvidenceBundle = serde_json::from_value(bundle.clone())?;
                    if parsed.build_evidence_tree()?.0 != evidence_root {
                        // The Node MCP server before 0.3.0 left the salt out of the root.
                        parsed.salt = None;
                        if parsed.build_evidence_tree()?.0 != evidence_root {
                            bail!("the evidence does not match {evidence_root}");
                        }
                        eprintln!("note: evidence_root does not cover the salt of this bundle");
                    }
                    let text = serde_json::to_string_pretty(&bundle)?;
                    match out {
                        Some(p) => write_private(&p, &text)?,
                        None => println!("{text}"),
                    }
                }
                EvidenceCmd::Release {
                    to,
                    to_enc_pubkey,
                    out,
                    ..
                } => {
                    let env: SealedEnvelope = serde_json::from_value(val)?;
                    let enc_pubkey = to_enc_pubkey
                        .or_else(|| {
                            let holder = env.wrapped_ceks.iter().find(|w| w.recipient_key_id == to);
                            holder.map(|w| w.recipient_enc_pubkey.clone())
                        })
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "{to} holds no share of this evidence: --to-enc-pubkey is needed"
                            )
                        })?;
                    let to = Recipient {
                        key_id: to,
                        enc_pubkey,
                    };
                    let released = release_share(&env, &kf.key_id, &secret, &to)?;
                    write_private(&out, &serde_json::to_string_pretty(&released)?)?;
                    eprintln!("share for {} saved to {}", to.key_id, out.display());
                }
            }
        }
        Commands::Keys { action } => match action {
            KeysCmd::Generate => {
                let kf = KeyFile::generate();
                let passphrase = passphrase_from_env()?;
                kf.save(&key_path, passphrase.as_deref())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "key_file": key_path,
                        "key_id": kf.key_id,
                        "enc_pubkey": kf.enc_pubkey,
                        "encrypted": passphrase.is_some(),
                    }))?
                );
            }
            KeysCmd::Encrypt => {
                let Some(passphrase) = passphrase_from_env()? else {
                    bail!("set NOTARY_KEY_PASSPHRASE (or _FILE, _COMMAND) to the new passphrase");
                };
                let kf = KeyFile::load(&key_path, || Ok(Some(passphrase.clone())))?;
                kf.replace(&key_path, &passphrase)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "key_file": key_path,
                        "key_id": kf.key_id,
                        "encrypted": true,
                    }))?
                );
            }
            KeysCmd::Register => {
                let kf = KeyFile::load(&key_path, passphrase_from_env)?;
                let sig_key = kf.signing_key();
                let body = json!({
                    "key_id": kf.key_id,
                    "pubkey": kf.key_id,
                    "enc_pubkey": kf.enc_pubkey,
                });
                let (st, val) = client
                    .signed_json(&sig_key, "POST", "/v1/keys", Some(&body))
                    .await?;
                NotaryHttpClient::ensure_ok(st, &val)?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            KeysCmd::Rotate { new_key_file } => {
                let old_kf = KeyFile::load(&key_path, passphrase_from_env)?;
                let old_sig = old_kf.signing_key();
                if new_key_file.exists() {
                    bail!("{} already exists", new_key_file.display());
                }
                let new_kf = KeyFile::generate();
                new_kf.save(&new_key_file, passphrase_from_env()?.as_deref())?;
                let rot_sig = sign_key_rotation(&old_sig, &old_kf.key_id, &new_kf.key_id);
                let body = json!({
                    "new_key_id": new_kf.key_id,
                    "new_pubkey": new_kf.key_id,
                    "new_enc_pubkey": new_kf.enc_pubkey,
                    "signature": rot_sig,
                    "new_key_signature": sign_key_rotation_acceptance(
                        &new_kf.signing_key(),
                        &old_kf.key_id,
                        &new_kf.key_id,
                    ),
                });
                let path = format!("/v1/keys/{}/rotate", old_kf.key_id);
                let (st, val) = client
                    .signed_json(&old_sig, "POST", &path, Some(&body))
                    .await?;
                NotaryHttpClient::ensure_ok(st, &val)?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            KeysCmd::Revoke => {
                let kf = KeyFile::load(&key_path, passphrase_from_env)?;
                let sig_key = kf.signing_key();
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
                schemas,
                counterparties,
                out,
            } => {
                let kf = KeyFile::load(&key_path, passphrase_from_env)?;
                let sig_key = kf.signing_key();
                let parsed_kinds: Vec<CommitmentKind> = kinds
                    .split(',')
                    .map(|k| serde_json::from_value(json!(k.trim())))
                    .collect::<std::result::Result<_, _>>()?;
                let now = Timestamp::now();
                let payload = MandatePayload {
                    version: PROTOCOL_VERSION,
                    principal: kf.key_id.clone(),
                    agent,
                    scope: MandateScope {
                        kinds: parsed_kinds,
                        schemas: schemas.as_deref().map(split_list),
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
                        counterparties: counterparties
                            .as_deref()
                            .map(|c| CounterpartyPolicy::List(split_list(c))),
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
                    valid_until: now + Duration::from_hours(24 * valid_days),
                };
                let mid = payload.mandate_id()?;
                let signed = SignedMandate {
                    mandate_id: mid.clone(),
                    payload,
                    signature: sign_mandate(&sig_key, &mid),
                    agent_signature: None,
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
            MandatesCmd::List => {
                let kf = KeyFile::load(&key_path, passphrase_from_env)?;
                let (st, val) = client
                    .signed_json(&kf.signing_key(), "GET", "/v1/mandates", None)
                    .await?;
                NotaryHttpClient::ensure_ok(st, &val)?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            MandatesCmd::Accept { mandate_id } => {
                let kf = KeyFile::load(&key_path, passphrase_from_env)?;
                let sig_key = kf.signing_key();
                let sig = sign_mandate_acceptance(&sig_key, &mandate_id);
                let path = format!("/v1/mandates/{mandate_id}/accept");
                let (st, val) = client
                    .signed_json(&sig_key, "POST", &path, Some(&json!({ "signature": sig })))
                    .await?;
                NotaryHttpClient::ensure_ok(st, &val)?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            MandatesCmd::Revoke { mandate_id } => {
                let kf = KeyFile::load(&key_path, passphrase_from_env)?;
                let sig_key = kf.signing_key();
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
            meta,
            quorum,
            valid_until,
            out_commitment,
            out_receipt,
            salt: salt_hex,
            out_terms_proof,
        } => {
            let kf = KeyFile::load(&key_path, passphrase_from_env)?;
            let sig_key = kf.signing_key();
            let terms_val: Value = serde_json::from_str(&fs::read_to_string(&terms)?)?;
            let parties_vec: Vec<Party> = serde_json::from_str(&fs::read_to_string(&parties)?)?;
            let parsed_kind: CommitmentKind = serde_json::from_value(json!(kind))?;
            let parsed_mode: StorageMode = serde_json::from_value(json!(storage_mode))?;
            if evidence.is_none()
                && matches!(parsed_mode, StorageMode::Sealed | StorageMode::Escrowed)
            {
                bail!(
                    "--storage-mode {storage_mode} stores evidence: --evidence and --recipients are needed. \
                     To store nothing, use --storage-mode self"
                );
            }

            let mut meta: Option<Value> = meta
                .map(|p| anyhow::Ok(serde_json::from_str(&fs::read_to_string(p)?)?))
                .transpose()?;
            if let Some(v) = amount {
                let amount = MoneyAmount {
                    currency,
                    value: v.parse::<Decimal>()?,
                };
                let meta = meta.get_or_insert_with(|| json!({}));
                let fields = meta
                    .as_object_mut()
                    .ok_or_else(|| anyhow::anyhow!("--meta must hold a JSON object"))?;
                fields.insert("amount".into(), serde_json::to_value(amount)?);
            }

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
                        let plaintext = serde_json::to_vec(&bundle)?;
                        let env = if parsed_mode == StorageMode::Escrowed {
                            escrow_evidence(&plaintext, &ev_root, &rec_list)?
                        } else {
                            seal_evidence(&plaintext, &ev_root, &rec_list, None)?
                        };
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
                quorum,
                prev,
                valid_until,
                meta,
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
            let req_body = json!({
                "commitment": commitment,
                "signature": sig,
                "signed_by": signed_by,
                "mandate_id": mandate_id,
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
            let kf = KeyFile::load(&key_path, passphrase_from_env)?;
            let sig_key = kf.signing_key();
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
            let kf = KeyFile::load(&key_path, passphrase_from_env)?;
            let sig_key = kf.signing_key();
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
            let path = format!("/v1/commitments/{commitment_id}/chain");
            let val = signed_get(&client, &key_path, &path).await?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Commands::List {
            status,
            limit,
            before,
        } => {
            let mut path = format!("/v1/commitments?limit={limit}");
            if let Some(status) = status {
                let status: CommitmentStatus = serde_json::from_value(json!(status))?;
                let name = serde_json::to_value(status)?;
                path += &format!("&status={}", name.as_str().unwrap_or_default());
            }
            if let Some(before) = before {
                path += &format!("&before={before}");
            }
            let val = signed_get(&client, &key_path, &path).await?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Commands::Show { commitment_id } => {
            let path = format!("/v1/commitments/{commitment_id}");
            let val = signed_get(&client, &key_path, &path).await?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Commands::Receipt { commitment_id, out } => {
            let path = format!("/v1/commitments/{commitment_id}/receipt");
            let val = signed_get(&client, &key_path, &path).await?;
            if let Some(p) = out {
                fs::write(p, serde_json::to_string_pretty(&val)?)?;
            }
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
    }
    Ok(())
}

async fn signed_get(
    client: &NotaryHttpClient,
    key_path: &std::path::Path,
    path: &str,
) -> Result<Value> {
    let key = KeyFile::load(key_path, passphrase_from_env)?.signing_key();
    let (st, val) = client.signed_json(&key, "GET", path, None).await?;
    NotaryHttpClient::ensure_ok(st, &val)?;
    Ok(val)
}

type Commitment = CommitmentPayload;

fn split_list(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .collect()
}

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

    let w_ts = Timestamp::now().trunc_micros();
    let sig = sign_witness_checkpoint_at(sig_key, &cp_jcs, w_ts);
    let c2sp_body = format_c2sp_checkpoint_body(
        &cp.payload.notary_id,
        cp.payload.tree_size,
        &cp.payload.root_hash,
    )?;
    let c2sp_sig = sign_c2sp_cosignature_v1(sig_key, witness_id, &c2sp_body, w_ts.unix() as u64);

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
