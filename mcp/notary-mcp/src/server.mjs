import { createHash, randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  buildEvidenceRoot,
  computeCommitmentId,
  computePartiesHash,
  computeTermsHash,
  ed25519KeyFromSeedHex,
  generateAgentKeys,
  sealEvidence,
  signCommitment,
  signDomain,
  signEvent,
  verifyReceipt,
} from "./crypto.mjs";

export const TOOL_DEFINITIONS = [
  {
    name: "notary_prepare_commitment",
    description:
      "Canonicalize terms, compute terms_hash and evidence_root, seal evidence via HPKE (including principal), upload to Notary before signing, and return prepared commitment plus terms_proof (salt) that the principal must keep.",
    inputSchema: {
      type: "object",
      required: ["kind", "terms", "parties"],
      properties: {
        kind: { type: "string", enum: ["unilateral", "bilateral", "multilateral", "purchase"] },
        terms: { type: "object" },
        parties: { type: "array" },
        storage_mode: { type: "string", enum: ["sealed", "self", "escrowed", "public"] },
        transcript_turns: { type: "array" },
        attachments: { type: "array" },
        page_snapshots: { type: "array" },
        recipients: { type: "array" },
        prev: {
          type: "string",
          description: "Optional commitment_id of the active commitment being amended",
        },
        meta: { type: "object" },
      },
    },
  },
  {
    name: "notary_sign_or_propose",
    description:
      "Sign commitment with local agent key under mandate; returns needs_human escalation payload if confirm.above is exceeded.",
    inputSchema: {
      type: "object",
      required: ["commitment"],
      properties: {
        commitment: { type: "object" },
        mandate_id: { type: "string" },
        amount: { type: "object" },
        existing: { type: "boolean" },
      },
    },
  },
  {
    name: "notary_status",
    description: "Fetch current status, parties, and events for a commitment.",
    inputSchema: {
      type: "object",
      required: ["commitment_id"],
      properties: { commitment_id: { type: "string" } },
    },
  },
  {
    name: "notary_receipt",
    description: "Fetch the latest cryptographic receipt for a commitment.",
    inputSchema: {
      type: "object",
      required: ["commitment_id"],
      properties: { commitment_id: { type: "string" } },
    },
  },
  {
    name: "notary_chain",
    description:
      "Fetch the full amendment chain (root -> head -> pending_amendments) for a commitment.",
    inputSchema: {
      type: "object",
      required: ["commitment_id"],
      properties: { commitment_id: { type: "string" } },
    },
  },
  {
    name: "notary_record_event",
    description: "Sign and record a lifecycle event (fulfilled, disputed, settled, revoke).",
    inputSchema: {
      type: "object",
      required: ["commitment_id", "event_type"],
      properties: {
        commitment_id: { type: "string" },
        event_type: { type: "string", enum: ["fulfilled", "disputed", "settled", "revoke"] },
        payload_hash: { type: "string" },
      },
    },
  },
  {
    name: "notary_verify",
    description:
      "Offline cryptographic verification of a Notary receipt against commitment and optional mandates/disclosure proof.",
    inputSchema: {
      type: "object",
      required: ["receipt", "commitment"],
      properties: {
        receipt: { type: "object" },
        commitment: { type: "object" },
        well_known: {
          type: "object",
          description: "Notary discovery document; fetched from the configured server when omitted",
        },
        mandates: { type: "array" },
        disclosure: { type: "object" },
        witnesses: {
          type: "array",
          description: "Optional trusted witness allowlist entries ({ witness_id, pubkey, active? })",
        },
        min_witnesses: {
          type: "integer",
          description: "Minimum number of valid trusted witness cosignatures required",
        },
        terms_proof: {
          type: "object",
          description: "{ terms, salt } to check against terms_hash",
        },
      },
    },
  },
];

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
      fs.mkdirSync(path.dirname(this.keyFile), { recursive: true });
      fs.writeFileSync(this.keyFile, JSON.stringify(rawJson, null, 2) + "\n", {
        mode: 0o600,
      });
    }

    const { keyId, privObj } = ed25519KeyFromSeedHex(rawJson.signing_secret_hex);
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
      identity_level: "L0",
    });
    // 2xx = newly registered; 409 = already registered on server
    if ((res.status >= 200 && res.status < 300) || res.status === 409) {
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
    });
    const text = await res.text();
    let data = text;
    try {
      data = JSON.parse(text);
    } catch {}
    return { status: res.status, data };
  }

  async handleRequest(req) {
    const id = req.id ?? null;
    try {
      switch (req.method) {
        case "initialize":
          return {
            jsonrpc: "2.0",
            id,
            result: {
              protocolVersion: "2024-11-05",
              capabilities: { tools: {} },
              serverInfo: { name: "notary-mcp", version: "0.2.0" },
            },
          };
        case "notifications/initialized":
          return null;
        case "ping":
          return { jsonrpc: "2.0", id, result: {} };
        case "tools/list":
          return { jsonrpc: "2.0", id, result: { tools: TOOL_DEFINITIONS } };
        case "tools/call": {
          const name = req.params?.name;
          const args = req.params?.arguments ?? {};
          const out = await this.callTool(name, args);
          return {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify(out, null, 2) }],
            },
          };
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
      const recipients = Array.isArray(args.recipients) ? [...args.recipients] : [];
      if (!recipients.some((r) => r.key_id === key.keyId)) {
        recipients.push({ key_id: key.keyId, enc_pubkey: key.encPubkey });
      }
      if (
        this.principalKeyId &&
        this.principalEncPubkey &&
        !recipients.some((r) => r.key_id === this.principalKeyId)
      ) {
        recipients.push({
          key_id: this.principalKeyId,
          enc_pubkey: this.principalEncPubkey,
        });
      }
      const envelope = sealEvidence(
        Buffer.from(JSON.stringify(bundle), "utf8"),
        evidence_root,
        recipients,
        this.principalKeyId,
      );
      const res = await this._signedHttp("PUT", `/v1/evidence/${encodeURIComponent(evidence_root)}`, {
        storage_mode,
        envelope,
      });
      if (res.status < 200 || res.status >= 300) {
        throw new Error(`evidence upload failed (${res.status}): ${JSON.stringify(res.data)}`);
      }
    } else if (storage_mode === "public") {
      const res = await this._signedHttp("PUT", `/v1/evidence/${encodeURIComponent(evidence_root)}`, {
        storage_mode: "public",
        public_bundle: bundle,
      });
      if (res.status < 200 || res.status >= 300) {
        throw new Error(`evidence upload failed (${res.status}): ${JSON.stringify(res.data)}`);
      }
    }

    const commitment = {
      version: 1,
      kind,
      terms_hash,
      evidence_root,
      storage_mode,
      parties: args.parties,
      prev: args.prev ?? null,
      ...(args.quorum !== undefined && args.quorum !== null ? { quorum: args.quorum } : {}),
      ...(args.meta !== undefined && args.meta !== null ? { meta: args.meta } : {}),
    };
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
    const commitment = args.commitment;
    if (!commitment) throw new Error("missing 'commitment'");

    const cid = computeCommitmentId(commitment);
    const pHash = computePartiesHash(commitment.parties || []);
    const signature = signCommitment(key.privObj, cid, commitment.terms_hash, pHash);
    const mandate_id = args.mandate_id ?? this.mandateId ?? null;
    const signed_by = mandate_id ? "agent" : "human";
    const amount = args.amount ?? null;

    let res;
    if (args.existing) {
      res = await this._signedHttp(
        "POST",
        `/v1/commitments/${encodeURIComponent(cid)}/signatures`,
        {
          signature,
          signed_by,
          mandate_id,
          amount,
        },
      );
    } else {
      res = await this._signedHttp("POST", "/v1/commitments", {
        commitment,
        signature,
        signed_by,
        mandate_id,
        amount,
      });
    }

    if (res.status === 422) {
      return {
        action_required: "needs_human",
        commitment_id: cid,
        details: res.data,
      };
    }
    if (res.status < 200 || res.status >= 300) {
      throw new Error(`sign_or_propose failed (${res.status}): ${JSON.stringify(res.data)}`);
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
    if (res.status < 200 || res.status >= 300) {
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
    if (res.status < 200 || res.status >= 300) {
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
    if (res.status < 200 || res.status >= 300) {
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
    if (res.status < 200 || res.status >= 300) {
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
      const r = await fetch(`${this.serverUrl}/.well-known/notary`);
      if (!r.ok) throw new Error(`failed to fetch /.well-known/notary (${r.status})`);
      const wk = await r.json();
      publicKeys = wk.public_keys || [];
      keySource = "server";
    }

    const witnesses = Array.isArray(args.witnesses) ? args.witnesses : [];
    const minWitnesses =
      typeof args.min_witnesses === "number"
        ? args.min_witnesses
        : witnesses.length > 0
          ? 1
          : 0;

    const report = verifyReceipt({
      receipt: args.receipt,
      commitment: args.commitment,
      publicKeys,
      termsProof: args.terms_proof,
      witnesses,
      minWitnesses,
    });
    return {
      ...report,
      notary_key_source: keySource,
    };
  }
}
