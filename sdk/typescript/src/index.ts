import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, sign, verify } from "node:crypto";

export interface NotaryKeyPair {
  keyId: string;
  publicKeyDer: Buffer;
  privateKeyDer: Buffer;
}

export function jcsCanonicalize(val: unknown): string {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return "[" + val.map(jcsCanonicalize).join(",") + "]";
  const obj = val as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + jcsCanonicalize(obj[k])).join(",") + "}";
}

export function sha256Prefixed(data: Buffer | string): string {
  return "sha256:" + createHash("sha256").update(data).digest("hex");
}

export function termsHash(terms: unknown, salt: Buffer = randomBytes(16)): string {
  const canonical = Buffer.from(jcsCanonicalize(terms), "utf8");
  return sha256Prefixed(Buffer.concat([salt, canonical]));
}

export function generateEd25519KeyPair(): NotaryKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pubDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const privDer = privateKey.export({ type: "pkcs8", format: "der" }) as Buffer;
  const rawPub = pubDer.subarray(pubDer.length - 32);
  return {
    keyId: "ed25519:" + rawPub.toString("base64url"),
    publicKeyDer: pubDer,
    privateKeyDer: privDer,
  };
}

function signDomain(privateKeyDer: Buffer, msg: Buffer): string {
  const keyObj = createPrivateKey({ key: privateKeyDer, format: "der", type: "pkcs8" });
  const sig = sign(null, msg, keyObj);
  return "ed25519sig:" + sig.toString("base64url");
}

export function verifyDomain(keyId: string, msg: Buffer, sigStr: string): boolean {
  const rawPub = Buffer.from(keyId.replace(/^ed25519:/, ""), "base64url");
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), rawPub]);
  const pubObj = createPublicKey({ key: spki, format: "der", type: "spki" });
  const sigBytes = Buffer.from(sigStr.replace(/^ed25519sig:/, ""), "base64url");
  return verify(null, msg, pubObj, sigBytes);
}

export function commitmentId(commitment: Record<string, unknown>): string {
  return sha256Prefixed(jcsCanonicalize(commitment));
}

export function partiesHash(parties: unknown[]): string {
  return sha256Prefixed(jcsCanonicalize(parties));
}

export function signCommitment(kp: NotaryKeyPair, cid: string, tHash: string, pHash: string): string {
  const msg = Buffer.from(`NOTARY-v1/commit\0${cid}${tHash}${pHash}`, "utf8");
  return signDomain(kp.privateKeyDer, msg);
}

export function signEvent(kp: NotaryKeyPair, cid: string, eventType: string, payloadHash = ""): string {
  const msg = Buffer.from(`NOTARY-v1/event\0${cid}\0${eventType}\0${payloadHash}`, "utf8");
  return signDomain(kp.privateKeyDer, msg);
}

export function signMandate(kp: NotaryKeyPair, mandateId: string): string {
  return signDomain(kp.privateKeyDer, Buffer.from(`NOTARY-v1/mandate\0${mandateId}`, "utf8"));
}

export function signKeyRotation(kp: NotaryKeyPair, oldKeyId: string, newKeyId: string): string {
  return signDomain(kp.privateKeyDer, Buffer.from(`NOTARY-v1/key-rotate\0${oldKeyId}\0${newKeyId}`, "utf8"));
}

export function signKeyRevocation(kp: NotaryKeyPair, keyId: string): string {
  return signDomain(kp.privateKeyDer, Buffer.from(`NOTARY-v1/key-revoke\0${keyId}`, "utf8"));
}

export function signMandateRevocation(kp: NotaryKeyPair, mandateId: string): string {
  return signDomain(kp.privateKeyDer, Buffer.from(`NOTARY-v1/mandate-revoke\0${mandateId}`, "utf8"));
}

export class NotaryClient {
  private readonly baseUrl: string;
  constructor(baseUrl: string) {
    this.baseUrl = baseUrl.replace(/\/$/, "");
  }

  private async publicFetch(method: string, path: string, body?: unknown, extraHeaders: Record<string, string> = {}) {
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: {
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
        ...extraHeaders,
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data: unknown = text;
    try { data = JSON.parse(text); } catch {}
    return { status: res.status, data };
  }

  private async signedFetch(
    kp: NotaryKeyPair,
    method: string,
    path: string,
    body?: unknown,
    extraHeaders: Record<string, string> = {},
  ) {
    const bodyStr = body !== undefined ? JSON.stringify(body) : "";
    const bodyHash = createHash("sha256").update(bodyStr).digest("hex");
    const ts = Math.floor(Date.now() / 1000).toString();
    const nonce = randomUUID();
    const sig = signDomain(kp.privateKeyDer, Buffer.from(`NOTARY-v1/http\0${method}\0${path}\0${ts}\0${nonce}\0${bodyHash}`, "utf8"));
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: {
        "content-type": "application/json",
        "x-notary-key": kp.keyId,
        "x-notary-signature": sig,
        "x-notary-timestamp": ts,
        "x-notary-nonce": nonce,
        ...extraHeaders,
      },
      body: body !== undefined ? bodyStr : undefined,
    });
    return { status: res.status, data: await res.json() };
  }

  healthz = () => this.publicFetch("GET", "/healthz");
  readyz = () => this.publicFetch("GET", "/readyz");
  wellKnown = () => this.publicFetch("GET", "/.well-known/notary");

  keys = {
    register: (kp: NotaryKeyPair, encPubkey?: string, identityLevel = "L0") =>
      this.signedFetch(kp, "POST", "/v1/keys", {
        key_id: kp.keyId,
        pubkey: kp.keyId,
        enc_pubkey: encPubkey ?? null,
        identity_level: identityLevel,
      }),
    rotate: (oldKp: NotaryKeyPair, newKp: NotaryKeyPair, newEncPubkey?: string) =>
      this.signedFetch(oldKp, "POST", `/v1/keys/${encodeURIComponent(oldKp.keyId)}/rotate`, {
        new_key_id: newKp.keyId,
        new_pubkey: newKp.keyId,
        new_enc_pubkey: newEncPubkey ?? null,
        signature: signKeyRotation(oldKp, oldKp.keyId, newKp.keyId),
      }),
    revoke: (kp: NotaryKeyPair) =>
      this.signedFetch(kp, "POST", `/v1/keys/${encodeURIComponent(kp.keyId)}/revoke`, {
        signature: signKeyRevocation(kp, kp.keyId),
      }),
    attest: (providerKp: NotaryKeyPair, keyId: string, payload: Record<string, unknown>) =>
      this.signedFetch(providerKp, "POST", `/v1/keys/${encodeURIComponent(keyId)}/attest`, payload),
  };

  identity = {
    registerProvider: (providerKp: NotaryKeyPair, providerId: string, maxLevel: string, adminToken?: string) =>
      this.signedFetch(
        providerKp,
        "POST",
        "/v1/identity/providers",
        { provider_id: providerId, pubkey: providerKp.keyId, max_level: maxLevel },
        adminToken ? { "x-notary-admin-token": adminToken } : {},
      ),
  };

  mandates = {
    create: (principalKp: NotaryKeyPair, mandate: Record<string, unknown>) =>
      this.signedFetch(principalKp, "POST", "/v1/mandates", mandate),
    list: (kp: NotaryKeyPair) => this.signedFetch(kp, "GET", "/v1/mandates"),
    revoke: (principalKp: NotaryKeyPair, mandateId: string) =>
      this.signedFetch(principalKp, "POST", `/v1/mandates/${encodeURIComponent(mandateId)}/revoke`, {
        signature: signMandateRevocation(principalKp, mandateId),
      }),
  };

  approvals = {
    pending: (kp: NotaryKeyPair) => this.signedFetch(kp, "GET", "/v1/approvals/pending"),
  };

  commitments = {
    create: (kp: NotaryKeyPair, payload: Record<string, unknown>, idempotencyKey?: string) =>
      this.signedFetch(
        kp,
        "POST",
        "/v1/commitments",
        payload,
        idempotencyKey ? { "idempotency-key": idempotencyKey } : {},
      ),
    get: (kp: NotaryKeyPair, cid: string) =>
      this.signedFetch(kp, "GET", `/v1/commitments/${encodeURIComponent(cid)}`),
    chain: (kp: NotaryKeyPair, cid: string) =>
      this.signedFetch(kp, "GET", `/v1/commitments/${encodeURIComponent(cid)}/chain`),
    sign: (kp: NotaryKeyPair, cid: string, payload: Record<string, unknown>) =>
      this.signedFetch(kp, "POST", `/v1/commitments/${encodeURIComponent(cid)}/signatures`, payload),
    event: (kp: NotaryKeyPair, cid: string, payload: Record<string, unknown>) =>
      this.signedFetch(kp, "POST", `/v1/commitments/${encodeURIComponent(cid)}/events`, payload),
    verifyDisclosure: (cid: string, proof: Record<string, unknown>) =>
      this.publicFetch("POST", `/v1/commitments/${encodeURIComponent(cid)}/verify-disclosure`, proof),
    webhooks: {
      list: (kp: NotaryKeyPair, cid: string) =>
        this.signedFetch(kp, "GET", `/v1/commitments/${encodeURIComponent(cid)}/webhooks`),
      register: (kp: NotaryKeyPair, cid: string, url: string) =>
        this.signedFetch(kp, "POST", `/v1/commitments/${encodeURIComponent(cid)}/webhooks`, { url }),
    },
  };

  receipts = {
    get: (kp: NotaryKeyPair, cid: string) =>
      this.signedFetch(kp, "GET", `/v1/commitments/${encodeURIComponent(cid)}/receipt`),
  };

  evidence = {
    put: (kp: NotaryKeyPair, evidenceRoot: string, payload: Record<string, unknown>) =>
      this.signedFetch(kp, "PUT", `/v1/evidence/${encodeURIComponent(evidenceRoot)}`, payload),
    get: (kp: NotaryKeyPair, evidenceRoot: string) =>
      this.signedFetch(kp, "GET", `/v1/evidence/${encodeURIComponent(evidenceRoot)}`),
  };

  log = {
    checkpoint: () => this.publicFetch("GET", "/v1/log/checkpoint"),
    checkpointC2sp: async () => {
      const res = await fetch(`${this.baseUrl}/v1/log/checkpoint.txt`);
      return { status: res.status, data: await res.text() };
    },
    inclusionProof: (leaf: number, treeSize?: number) =>
      this.publicFetch("GET", `/v1/log/proof/inclusion?leaf=${leaf}${treeSize !== undefined ? `&tree_size=${treeSize}` : ""}`),
    consistencyProof: (from: number, to: number) =>
      this.publicFetch("GET", `/v1/log/proof/consistency?from=${from}&to=${to}`),
    entries: (from = 0, to?: number) =>
      this.publicFetch("GET", `/v1/log/entries?from=${from}${to !== undefined ? `&to=${to}` : ""}`),
    witness: (payload: Record<string, unknown>) =>
      this.publicFetch("POST", "/v1/log/witness", payload),
    listWitnesses: () => this.publicFetch("GET", "/v1/log/witnesses"),
    registerWitness: (witnessId: string, pubkey: string, endpointUrl?: string, adminToken?: string) =>
      this.publicFetch(
        "POST",
        "/v1/log/witnesses",
        { witness_id: witnessId, pubkey, endpoint_url: endpointUrl ?? null },
        adminToken ? { "x-notary-admin-token": adminToken } : {},
      ),
    revokeWitness: (witnessId: string, adminToken?: string) =>
      this.publicFetch(
        "DELETE",
        `/v1/log/witnesses/${encodeURIComponent(witnessId)}`,
        undefined,
        adminToken ? { "x-notary-admin-token": adminToken } : {},
      ),
  };

  federation = {
    listPeers: () => this.publicFetch("GET", "/v1/federation/peers"),
    registerPeer: (wellKnown: Record<string, unknown>, endpointUrl?: string, adminToken?: string) =>
      this.publicFetch(
        "POST",
        "/v1/federation/peers",
        { well_known: wellKnown, endpoint_url: endpointUrl ?? null },
        adminToken ? { "x-notary-admin-token": adminToken } : {},
      ),
    cosign: (checkpoint: Record<string, unknown>, consistencyProof?: string[]) =>
      this.publicFetch("POST", "/v1/federation/cosign", {
        checkpoint,
        consistency_proof: consistencyProof ?? null,
      }),
    verifyReceipt: (payload: Record<string, unknown>) =>
      this.publicFetch("POST", "/v1/federation/verify-receipt", payload),
  };
}
