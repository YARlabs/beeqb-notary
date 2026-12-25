export interface NotaryPublicKey {
  notary_key_id: string;
  pubkey: string;
  rotated_at?: string | null;
}

export interface TrustedWitness {
  witness_id: string;
  pubkey: string;
  /** Missing means true. */
  active?: boolean;
}

export interface VerifyReceiptOptions {
  receipt: any;
  commitment: any;
  /** `public_keys` of the notary's `/.well-known/notary`, kept from a time you trust. */
  publicKeys: NotaryPublicKey[];
  /** Signed mandates; needed when an agent signed. */
  mandates?: any[];
  /** Accept a commitment that is not signed by everyone yet. */
  allowIncomplete?: boolean;
  /** Checks one disclosed evidence item against evidence_root. */
  disclosure?: any;
  /** Checks the terms against terms_hash. `salt` is 32 hex characters. */
  termsProof?: { terms: unknown; salt: string };
  witnesses?: TrustedWitness[];
  /** Default: 1 when `witnesses` are given. */
  minWitnesses?: number;
}

export interface VerificationReport {
  commitment_id: string;
  event: string;
  fully_signed: boolean;
  notary_id: string;
  notary_key_id: string;
  tree_size: number;
  leaf_index: number;
  verified_parties: string[];
  missing_signatures: string[];
  verified_witnesses: string[];
  disclosure_verified: boolean;
  terms_verified: boolean;
  /** What a receipt cannot prove. Read them before relying on it. */
  warnings: string[];
}

/** RFC 8785 canonical JSON. */
export function jcsCanonicalize(val: unknown): string;
/** The one way the notary writes a point in time; signatures and hashes cover that text. */
export function canonicalTimestamp(text: string): string;
/** The shape whose hash is commitment_id. */
export function normalizeCommitment(commitment: any): any;
/** Verify a receipt offline. Rejects when anything is missing or wrong. */
export function verifyReceipt(options: VerifyReceiptOptions): Promise<VerificationReport>;
