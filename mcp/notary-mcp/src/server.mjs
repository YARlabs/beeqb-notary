import { execFileSync } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  buildEvidenceRoot,
  computeCommitmentId,
  computePartiesHash,
  computeTermsHash,
  decryptSecret,
  ed25519KeyFromSeedHex,
  encryptSecret,
  escrowEvidence,
  generateAgentKeys,
  mandateIsGenuine,
  normalizeCommitment,
  sealEvidence,
  signCommitment,
  signDomain,
  signEvent,
  signMandateAcceptance,
  verifyReceipt,
} from "./crypto.mjs";

/** Shared with the Rust server, so that both offer the same tools. */
export const TOOL_DEFINITIONS = JSON.parse(
  fs.readFileSync(new URL("./tools.json", import.meta.url), "utf8"),
);

const VERSION = JSON.parse(
  fs.readFileSync(new URL("../package.json", import.meta.url), "utf8"),
).version;

/**
 * The passphrase of the key file, from the same places as in the CLI: the variable, a file, or a
 * command such as a system keychain.
 */
export function passphraseFromEnv(env = process.env) {
  let text;
  if (env.NOTARY_KEY_PASSPHRASE) text = env.NOTARY_KEY_PASSPHRASE;
  else if (env.NOTARY_KEY_PASSPHRASE_FILE) {
    text = fs.readFileSync(env.NOTARY_KEY_PASSPHRASE_FILE, "utf8");
  } else if (env.NOTARY_KEY_PASSPHRASE_COMMAND) {
    text = execFileSync("sh", ["-c", env.NOTARY_KEY_PASSPHRASE_COMMAND], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "inherit"],
    });
  } else return null;
  text = text.replace(/[\r\n]+$/, "");
  if (!text) throw new Error("the passphrase is empty");
  return text;
}

const isOk = (status) => status >= 200 && status < 300;

export class NotaryMcpServer {
  constructor(opts = {}) {
    this.serverUrl = (
      opts.serverUrl ||
      process.env.NOTARY_SERVER_URL ||
      "https://beeqb.com"
    ).replace(/\/$/, "");
    this.keyFile =
      opts.keyFile ||
      process.env.NOTARY_MCP_KEY_FILE ||
      path.join(os.homedir(), ".notary", "agent.key");
    this.principalKeyId = opts.principalKeyId || process.env.NOTARY_PRINCIPAL_KEY_ID || null;
    this.principalEncPubkey =
      opts.principalEncPubkey || process.env.NOTARY_PRINCIPAL_ENC_PUBKEY || null;
    this.mandateId = opts.mandateId || process.env.NOTARY_MANDATE_ID || null;
    this._keyState = null;
    this._registered = false;
  }

  _loadOrCreateKey() {
    if (this._keyState) return this._keyState;

    let rawJson;
    if (fs.existsSync(this.keyFile)) {
      rawJson = JSON.parse(fs.readFileSync(this.keyFile, "utf8"));
    } else {
      rawJson = generateAgentKeys();
      const { signing_secret_hex, enc_secret_hex, ...stored } = rawJson;
      const passphrase = passphraseFromEnv();
      if (passphrase) {
        const secrets = Buffer.from(signing_secret_hex + enc_secret_hex, "hex");
        stored.encrypted = encryptSecret(passphrase, secrets);
      } else Object.assign(stored, { signing_secret_hex, enc_secret_hex });
      fs.mkdirSync(path.dirname(this.keyFile), { recursive: true, mode: 0o700 });
      fs.writeFileSync(this.keyFile, JSON.stringify(stored, null, 2) + "\n", {
        mode: 0o600,
        flag: "wx",
      });
    }

    let seedHex = rawJson.signing_secret_hex;
    if (rawJson.encrypted) {
      const passphrase = passphraseFromEnv();
      if (!passphrase) {
        throw new Error(`the key ${this.keyFile} is encrypted: set NOTARY_KEY_PASSPHRASE`);
      }
      seedHex = decryptSecret(passphrase, rawJson.encrypted).subarray(0, 32).toString("hex");
    }
    const { keyId, privObj } = ed25519KeyFromSeedHex(seedHex);
    this._keyState = {
      keyId,
      privObj,
      encPubkey: rawJson.enc_pubkey,
    };
    return this._keyState;
  }

  async _ensureRegistered() {
    const key = this._loadOrCreateKey();
    if (this._registered) return key;

    const res = await this._signedHttp("POST", "/v1/keys", {
      key_id: key.keyId,
      pubkey: key.keyId,
      enc_pubkey: key.encPubkey,
    });
    // 2xx = newly registered; 409 = already registered on server
    if (isOk(res.status) || res.status === 409) {
      this._registered = true;
      return key;
    }
    throw new Error(`failed to register agent key on ${this.serverUrl} (${res.status}): ${JSON.stringify(res.data)}`);
  }

  async _signedHttp(method, reqPath, body) {
    const key = this._loadOrCreateKey();
    const bodyStr = body !== undefined ? JSON.stringify(body) : "";
    const bodyHash = createHash("sha256").update(bodyStr).digest("hex");
    const ts = Math.floor(Date.now() / 1000).toString();
    const nonce = randomUUID();
    const sig = signDomain(
      key.privObj,
      `NOTARY-v1/http\0${method}\0${reqPath}\0${ts}\0${nonce}\0${bodyHash}`,
    );

    const res = await fetch(`${this.serverUrl}${reqPath}`, {
      method,
      headers: {
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
        "x-notary-key": key.keyId,
        "x-notary-signature": sig,
        "x-notary-timestamp": ts,
        "x-notary-nonce": nonce,
      },
      body: body !== undefined ? bodyStr : undefined,
      signal: AbortSignal.timeout(120_000),
    });
    const text = await res.text();
    let data = text;
    try {
      data = JSON.parse(text);
    } catch {}
    return { status: res.status, data };
  }

  async handleRequest(req) {
    // A notification gets no answer.
    if (req.id === undefined || req.id === null) return null;
    const id = req.id;
    try {
      switch (req.method) {
        case "initialize":
          return {
            jsonrpc: "2.0",
            id,
            result: {
              protocolVersion: "2024-11-05",
              capabilities: { tools: {} },
              serverInfo: { name: "notary-mcp", version: VERSION },
            },
          };
        case "ping":
          return { jsonrpc: "2.0", id, result: {} };
        case "tools/list":
          return { jsonrpc: "2.0", id, result: { tools: TOOL_DEFINITIONS } };
        case "tools/call": {
          const name = req.params?.name;
          const args = req.params?.arguments ?? {};
          // The model reads a failed tool as a result; a protocol error may never reach it.
          let result;
          try {
            const out = await this.callTool(name, args);
            result = {
              content: [{ type: "text", text: JSON.stringify(out, null, 2) }],
              structuredContent: out,
            };
          } catch (err) {
            result = { isError: true, content: [{ type: "text", text: err?.message || String(err) }] };
          }
          return { jsonrpc: "2.0", id, result };
        }
        default:
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `method not found: ${req.method}` },
          };
      }
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32000, message: err?.message || String(err) },
      };
    }
  }

  async callTool(name, args) {
    switch (name) {
      case "notary_prepare_commitment":
        return this._toolPrepareCommitment(args);
      case "notary_sign_or_propose":
        return this._toolSignOrPropose(args);
      case "notary_list":
        return this._toolList(args);
      case "notary_status":
        return this._toolStatus(args);
      case "notary_receipt":
        return this._toolReceipt(args);
      case "notary_chain":
        return this._toolChain(args);
      case "notary_record_event":
        return this._toolRecordEvent(args);
      case "notary_verify":
        return this._toolVerify(args);
      default:
        throw new Error(`unknown tool: ${name}`);
    }
  }

  async _toolPrepareCommitment(args) {
    const key = await this._ensureRegistered();
    const kind = args.kind || "bilateral";
    if (!args.terms) throw new Error("missing 'terms'");
    if (!Array.isArray(args.parties)) throw new Error("missing 'parties'");

    let meta = args.meta ?? null;
    if (args.amount) {
      const { currency, value } = args.amount;
      if (!currency || typeof value !== "string" || !/^\d+(\.\d+)?$/.test(value)) {
        throw new Error('\'amount\' must look like {"currency": "EUR", "value": "120.00"}');
      }
      meta = { ...meta, amount: { currency, value } };
    }
    let valid_until = null;
    if (args.valid_until) {
      const end = new Date(args.valid_until);
      if (Number.isNaN(end.getTime())) throw new Error("invalid 'valid_until'");
      // As the server writes it, because the text is part of commitment_id.
      valid_until = end.toISOString().replace(".000Z", "Z");
    }

    const storage_mode = args.storage_mode || "sealed";
    const salt = randomBytes(16);
    const terms_hash = computeTermsHash(salt, args.terms);

    const bundle = {
      terms: args.terms,
      transcript_turns: args.transcript_turns || [],
      attachments: args.attachments || [],
      page_snapshots: args.page_snapshots || [],
      salt: salt.toString("hex"),
    };
    const evidence_root = buildEvidenceRoot(bundle);

    if (storage_mode === "sealed" || storage_mode === "escrowed") {
      // Three holders are named for escrow, and nobody is added: whoever got a second share could
      // open it alone.
      const escrowed = storage_mode === "escrowed";
      const recipients = Array.isArray(args.recipients) ? [...args.recipients] : [];
      if (!escrowed && !recipients.some((r) => r.key_id === key.keyId)) {
        recipients.push({ key_id: key.keyId, enc_pubkey: key.encPubkey });
      }
      if (
        !escrowed &&
        this.principalKeyId &&
        this.principalEncPubkey &&
        !recipients.some((r) => r.key_id === this.principalKeyId)
      ) {
        recipients.push({
          key_id: this.principalKeyId,
          enc_pubkey: this.principalEncPubkey,
        });
      }
      const plaintext = Buffer.from(JSON.stringify(bundle), "utf8");
      if (escrowed && this.principalKeyId && !recipients.some((r) => r.key_id === this.principalKeyId)) {
        throw new Error(`the principal ${this.principalKeyId} must be one of the three recipients`);
      }
      const envelope = escrowed
        ? escrowEvidence(plaintext, evidence_root, recipients)
        : sealEvidence(plaintext, evidence_root, recipients, this.principalKeyId);
      const res = await this._signedHttp("PUT", `/v1/evidence/${encodeURIComponent(evidence_root)}`, {
        storage_mode,
        envelope,
      });
      if (!isOk(res.status)) {
        throw new Error(`evidence upload failed (${res.status}): ${JSON.stringify(res.data)}`);
      }
    } else if (storage_mode === "public") {
      const res = await this._signedHttp("PUT", `/v1/evidence/${encodeURIComponent(evidence_root)}`, {
        storage_mode: "public",
        public_bundle: bundle,
      });
      if (!isOk(res.status)) {
        throw new Error(`evidence upload failed (${res.status}): ${JSON.stringify(res.data)}`);
      }
    }

    const commitment = normalizeCommitment({
      kind,
      terms_hash,
      evidence_root,
      storage_mode,
      parties: args.parties,
      prev: args.prev,
      quorum: args.quorum,
      valid_until,
      meta,
    });
    const commitment_id = computeCommitmentId(commitment);

    return {
      commitment_id,
      evidence_root,
      evidence_uploaded: storage_mode !== "self",
      commitment,
      terms_proof: {
        terms_hash,
        salt: salt.toString("hex"),
      },
    };
  }

  async _toolSignOrPropose(args) {
    const key = await this._ensureRegistered();
    if (!args.commitment) throw new Error("missing 'commitment'");
    const commitment = normalizeCommitment(args.commitment);

    const cid = computeCommitmentId(commitment);
    const pHash = computePartiesHash(commitment.parties);
    const signature = signCommitment(key.privObj, cid, commitment.terms_hash, pHash);
    const mandate_id = args.mandate_id ?? this.mandateId ?? null;
    const signed_by = mandate_id ? "agent" : "human";
    const body = { signature, signed_by, mandate_id };
    const send = () =>
      args.existing
        ? this._signedHttp("POST", `/v1/commitments/${encodeURIComponent(cid)}/signatures`, body)
        : this._signedHttp("POST", "/v1/commitments", { commitment, ...body });

    let res = await send();
    if (res.data?.error?.code === "mandate_not_accepted" && (await this._acceptMandate(mandate_id))) {
      res = await send();
    }
    // Only this answer waits for the principal. Others, such as mandate_exceeded, are final, and
    // an agent told to wait for a human would wait forever.
    if (res.data?.error?.code === "needs_human") {
      return {
        status: "pending_human_approval",
        action_required: "needs_human",
        code: "needs_human",
        commitment_id: cid,
        mandate_id,
        details: res.data.error.details ?? {},
        message: res.data.error.message,
      };
    }
    if (!isOk(res.status)) {
      throw new Error(`sign_or_propose failed (${res.status}): ${JSON.stringify(res.data)}`);
    }
    return res.data;
  }

  /**
   * Accept a mandate for this agent key, if its operator configured it: by its ID, or by the
   * principal it comes from. The model cannot bind the key to anybody else.
   */
  async _acceptMandate(mandateId) {
    const key = this._loadOrCreateKey();
    const listed = await this._signedHttp("GET", "/v1/mandates");
    const mandate = (listed.data?.mandates ?? [])
      .map((item) => item.mandate)
      .find((m) => m.mandate_id === mandateId);
    const trusted =
      mandate &&
      mandate.agent === key.keyId &&
      (await mandateIsGenuine(mandate)) &&
      (this.principalKeyId
        ? mandate.principal === this.principalKeyId
        : mandateId === this.mandateId);
    if (!trusted) return false;
    const res = await this._signedHttp(
      "POST",
      `/v1/mandates/${encodeURIComponent(mandateId)}/accept`,
      { signature: signMandateAcceptance(key.privObj, mandateId) },
    );
    if (!isOk(res.status)) {
      throw new Error(`cannot accept mandate ${mandateId} (${res.status}): ${JSON.stringify(res.data)}`);
    }
    return true;
  }

  async _toolList(args) {
    await this._ensureRegistered();
    const query = new URLSearchParams({ limit: args.limit ?? 20 });
    if (args.status) query.set("status", args.status);
    if (args.before != null) query.set("before", args.before);
    const res = await this._signedHttp("GET", `/v1/commitments?${query}`);
    if (!isOk(res.status)) {
      throw new Error(`list failed (${res.status}): ${JSON.stringify(res.data)}`);
    }
    return res.data;
  }

  async _toolStatus(args) {
    await this._ensureRegistered();
    if (!args.commitment_id) throw new Error("missing 'commitment_id'");
    const res = await this._signedHttp(
      "GET",
      `/v1/commitments/${encodeURIComponent(args.commitment_id)}`,
    );
    if (!isOk(res.status)) {
      throw new Error(`status failed (${res.status}): ${JSON.stringify(res.data)}`);
    }
    return res.data;
  }

  async _toolReceipt(args) {
    await this._ensureRegistered();
    if (!args.commitment_id) throw new Error("missing 'commitment_id'");
    const res = await this._signedHttp(
      "GET",
      `/v1/commitments/${encodeURIComponent(args.commitment_id)}/receipt`,
    );
    if (!isOk(res.status)) {
      throw new Error(`receipt failed (${res.status}): ${JSON.stringify(res.data)}`);
    }
    return res.data;
  }

  async _toolChain(args) {
    await this._ensureRegistered();
    if (!args.commitment_id) throw new Error("missing 'commitment_id'");
    const res = await this._signedHttp(
      "GET",
      `/v1/commitments/${encodeURIComponent(args.commitment_id)}/chain`,
    );
    if (!isOk(res.status)) {
      throw new Error(`chain failed (${res.status}): ${JSON.stringify(res.data)}`);
    }
    return res.data;
  }

  async _toolRecordEvent(args) {
    const key = await this._ensureRegistered();
    if (!args.commitment_id) throw new Error("missing 'commitment_id'");
    if (!args.event_type) throw new Error("missing 'event_type'");
    const payload_hash = args.payload_hash ?? null;
    const signature = signEvent(key.privObj, args.commitment_id, args.event_type, payload_hash || "");
    const res = await this._signedHttp(
      "POST",
      `/v1/commitments/${encodeURIComponent(args.commitment_id)}/events`,
      {
        event_type: args.event_type,
        payload_hash,
        signature,
      },
    );
    if (!isOk(res.status)) {
      throw new Error(`record_event failed (${res.status}): ${JSON.stringify(res.data)}`);
    }
    return res.data;
  }

  async _toolVerify(args) {
    if (!args.receipt) throw new Error("missing 'receipt'");
    if (!args.commitment) throw new Error("missing 'commitment'");

    let publicKeys;
    let keySource;
    if (args.well_known) {
      publicKeys = args.well_known.public_keys || [];
      keySource = "well_known";
    } else {
      const r = await fetch(`${this.serverUrl}/.well-known/notary`, {
        signal: AbortSignal.timeout(30_000),
      });
      if (!r.ok) throw new Error(`failed to fetch /.well-known/notary (${r.status})`);
      const wk = await r.json();
      publicKeys = wk.public_keys || [];
      keySource = "server";
    }

    const report = await verifyReceipt({
      receipt: args.receipt,
      commitment: args.commitment,
      publicKeys,
      mandates: args.mandates ?? undefined,
      allowIncomplete: args.allow_incomplete === true,
      disclosure: args.disclosure,
      termsProof: args.terms_proof,
      witnesses: args.witnesses ?? undefined,
      minWitnesses: args.min_witnesses ?? undefined,
    });
    return {
      ...report,
      notary_key_source: keySource,
    };
  }
}
