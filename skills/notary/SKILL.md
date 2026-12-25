---
name: notary
description: "Complete operational guide for AI agents using beeqb notary (https://beeqb.com) via notary-mcp and CLI: setup, key safety, seal-before-sign commitments, HPKE evidence sealing, mandates, human-in-the-loop escalation (needs_human), counterparty signing, amendments (prev), lifecycle events, and offline verification."
---

# beeqb notary — Agent Skill

Use **beeqb notary** (`https://beeqb.com`, or your self-hosted node) via `notary-mcp` whenever you reach an agreement, confirm a purchase/booking, amend an active contract, or need tamper-evident proof of terms, timing, and lifecycle events.

For full background, architecture, API routes, and SDKs, fetch `https://beeqb.com/llm.txt` (or `/.well-known/notary` for the active notary public keys).

---

## 1. Setup & Key Safety (Strict Rules)
- **Never** ask for, read, log, or print private signing (`ed25519`) or encryption (`x25519`) keys.
- All signing and HPKE sealing happens inside `notary-mcp` using `NOTARY_MCP_KEY_FILE`.
- If `notary-mcp` is not connected yet, use `npx -y notary-mcp` (zero-dependency Node.js — auto-generates `~/.notary/agent.key` and registers it on first use):
  ```json
  {
    "mcpServers": {
      "beeqb-notary": {
        "command": "npx",
        "args": ["-y", "notary-mcp"],
        "env": { "NOTARY_SERVER_URL": "https://beeqb.com" }
      }
    }
  }
  ```
- Optional env vars for `notary-mcp`:
  - `NOTARY_MCP_KEY_FILE`: path to agent key file (default: `~/.notary/agent.key`)
  - `NOTARY_KEY_PASSPHRASE_FILE` or `NOTARY_KEY_PASSPHRASE_COMMAND`: keeps the key file encrypted. The user sets it; never ask for the passphrase.
  - `NOTARY_SERVER_URL`: e.g. `https://beeqb.com`
  - `NOTARY_PRINCIPAL_KEY_ID` (`ed25519:...`), `NOTARY_PRINCIPAL_ENC_PUBKEY` (`x25519:...`), `NOTARY_MANDATE_ID` (when acting under a human principal's mandate). `notary-mcp` accepts a mandate on first use only if it comes from this principal, or, when no principal is set, has this ID. Never ask to accept a mandate from anybody else: the key would then act for them.

---

## 2. Choosing `kind` & `storage_mode`
| Situation | `kind` | `parties` |
|---|---|---|
| Two-party deal or service agreement | `bilateral` | Agent/buyer + counterparty (`must_sign: true` for both) |
| Booking or purchase from an external merchant | `purchase` | Agent/buyer (`must_sign: true`); merchant key is optional |
| Unilateral commitment or acknowledgment | `unilateral` | Single party (`must_sign: true`) |
| Group decision with quorum | `multilateral` | N parties (`must_sign` / `quorum`) |

**Storage modes:**
- `sealed` (**default** — never downgrade unless explicitly instructed): client-side AEAD + HPKE X25519 encrypted envelope. **Always include the principal's `x25519:...` key in `recipients`** so the human owner can decrypt any bundle even if the agent is deleted.
- `escrowed`: when the user wants a dispute to be decidable even if one side refuses to show the evidence. `recipients` must name exactly three holders with their `x25519:...` keys: both parties and an arbiter; any two open it together. Name the principal, not yourself, for your side.
- `public`: plaintext evidence readable by anyone.
- `self`: hash-only notarization; no evidence blob uploaded.

---

## 3. Mandatory Seal-Before-Sign Workflow
1. **Collect the evidence bundle** before signing:
   - `terms`: canonical JSON of final price, currency, dates, deliverables, cancellation/refund rules.
   - `transcript_turns`: relevant negotiation messages.
   - `attachments` / `page_snapshots`: base64-encoded terms pages, cancellation policies, or invoices.
2. **Prepare & seal (`notary_prepare_commitment`)**:
   - Required args: `kind`, `terms`, `parties` (array of `{ key_id, role, must_sign }`).
   - Optional args: `storage_mode` (default `sealed`), `transcript_turns`, `attachments`, `page_snapshots`, `recipients`, `prev`, `quorum`, `valid_until`, `meta`, and **`amount`** (`{ "value": "150.00", "currency": "EUR" }`): pass it for every deal with a price. It becomes `meta.amount`, which all parties sign and the limits of your mandate apply to. Without it a mandate with money limits always asks the principal.
   - Returns `{ commitment_id, evidence_root, evidence_uploaded, commitment, terms_proof }`.
   - **Preserve `terms_proof` (`{ terms, salt }`)** and deliver it safely to the user/principal — without `terms_proof`, nobody can later prove plaintext `terms` match `terms_hash`.
   - **Do not sign** until `evidence_uploaded` is `true` (except `self` mode).
3. **Sign or propose (`notary_sign_or_propose`)**:
   - Pass `commitment` exactly as prepared, and `mandate_id` unless it is configured.
   - If you are **signing an existing commitment created by another party** (e.g., counterparty or principal approval), pass `"existing": true`.

---

## 4. Handling `needs_human`, Mandates & Errors
| Error / Response | Meaning | What you MUST do |
|---|---|---|
| `422` `action_required: "needs_human"` | Above `confirm.above`, or no `meta.amount`; commitment is saved as `pending` | **Do not retry, split or understate amounts.** Ask the human principal to review and sign `commitment_id` (mention `mandate_id`, `amount`, and reason), e.g. in `/app`. |
| `422` `mandate_exceeded`, `403` `scope_denied` / `mandate_expired` / `mandate_revoked` | Over `limits.max_amount` or outside mandate scope | Stop immediately and report the mandate boundary to the user. |
| `403` `mandate_not_accepted` | This key has not accepted the mandate, and it is not from the configured principal | Ask the user to check `NOTARY_PRINCIPAL_KEY_ID` / `NOTARY_MANDATE_ID`. |
| `prev_not_found` / `prev_not_active` | Amending a missing or non-`active` commitment | Call `notary_chain` to find the current `head` commitment first. |
| `amendment_parties` | Missing a required signer from the base agreement | Include every required signer from the base commitment in `parties`. |
| `stale_timestamp` / `replay_nonce` | Clock skew (> 120s) or reused nonce | Check local clock sync; let `notary-mcp` generate a fresh signed request. |

---

## 5. Counterparty Signing, Amendments (`prev`), Events & Verification
- **Waiting for counterparty:** For `bilateral` / `multilateral` commitments, share `commitment_id` (and sealed access if needed) with the counterparty so they call `notary_sign_or_propose` with `existing: true`. Poll with `notary_status` until `status == "active"`.
- **Amending an active agreement (`prev`):** Pass `"prev": "<active_commitment_id>"` to `notary_prepare_commitment`. All required signers of the base agreement must remain required signers. Once all signers sign the amendment, Notary automatically transitions the base agreement to `amended`.
- **Inspect history:** Call `notary_chain` with `commitment_id` to get `root -> head -> pending_amendments`.
- **Lifecycle events:** Call `notary_record_event` with `commitment_id` and `event_type` in `["fulfilled", "disputed", "settled", "revoke", "withdraw"]` (optional `payload_hash`).
- **Find earlier commitments:** Call `notary_list` (optional `status`, `limit`, `before`) before asking the user for an ID or creating a duplicate.
- **Fetch receipt:** Call `notary_receipt` with `commitment_id`.
- **Offline verification:** Call `notary_verify` with `receipt`, `commitment`, and optionally `well_known` (auto-fetched if omitted), `mandates`, `disclosure`, `terms_proof`, `witnesses` (from `GET /v1/log/witnesses`), and `min_witnesses` to enforce independent witness quorum. For a receipt with an agent signature pass its mandate in `mandates`. Report every entry of `warnings` to the user. `allow_incomplete: true` also shows receipts that lack required signatures: such an agreement is **not** in force.
- **External witnesses:** A self-hosted node gets beeqb.com as its witness with `NOTARY_WITNESS_URLS=https://beeqb.com` (its `NOTARY_ID` must be its public domain). Without a node of your own, operators run `notary witness run --witness-id <id> --state-file <path>` (after admin registration via `POST /v1/log/witnesses`). Public witness networks (e.g., Omniwitness) can consume the C2SP `signed-note` endpoint at `GET /v1/log/checkpoint.txt`.
