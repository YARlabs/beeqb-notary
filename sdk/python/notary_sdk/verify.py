"""Offline verification of receipts, by the same rules as `notary-core/src/verify.rs`.

Needs `pip install notary-sdk[signing]`. `testdata/receipts.json` holds what every SDK must
accept and refuse.
"""

import base64
import re
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .client import (
    canonicalize_jcs,
    commitment_id,
    hash_leaf,
    parties_hash,
    sha256_prefixed,
    terms_hash,
    verify_inclusion_proof,
)

Json = Dict[str, Any]


class VerificationError(ValueError):
    """The receipt does not prove what it says."""


def _require(condition: Any, message: str) -> None:
    if not condition:
        raise VerificationError(message)


# --- Timestamps ---

_TIMESTAMP = re.compile(
    r"(\d{4})-(\d\d)-(\d\d)[Tt ](\d\d):(\d\d):(\d\d)(?:\.(\d+))?(?:[Zz]|([+-])(\d\d):(\d\d))", re.ASCII
)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _parse_timestamp(text: Any) -> int:
    """RFC 3339 as nanoseconds since 1970: `datetime` stops at microseconds, the notary does not."""
    m = _TIMESTAMP.fullmatch(text) if isinstance(text, str) else None
    _require(m, f"invalid timestamp: {text}")
    assert m is not None
    offset = timedelta(hours=int(m[9] or 0), minutes=int(m[10] or 0))
    _require(int(m[9] or 0) < 24 and int(m[10] or 0) < 60, f"invalid timestamp: {text}")
    try:
        local = datetime(*(int(m[i]) for i in range(1, 7)), tzinfo=timezone.utc)  # type: ignore[arg-type,misc]
    except ValueError:
        raise VerificationError(f"invalid timestamp: {text}") from None
    seconds = (local - _EPOCH) // timedelta(seconds=1)
    seconds -= (offset // timedelta(seconds=1)) * (-1 if m[8] == "-" else 1)
    return seconds * 10**9 + int((m[7] or "")[:9].ljust(9, "0"))


def _write_timestamp(at: int) -> str:
    seconds, nanos = divmod(at, 10**9)
    fraction = f"{nanos:09}"
    while fraction.endswith("000"):
        fraction = fraction[:-3]
    date = (_EPOCH + timedelta(seconds=seconds)).replace(tzinfo=None).isoformat(timespec="seconds")
    return f"{date}{'.' if fraction else ''}{fraction}Z"


def canonical_timestamp(text: str) -> str:
    """The one way the notary writes a point in time; signatures and hashes cover that text."""
    return _write_timestamp(_parse_timestamp(text))


# --- Hashes and signatures ---


def _hash_bytes(text: Any) -> bytes:
    ok = isinstance(text, str) and re.fullmatch(r"sha256:[0-9a-fA-F]{64}", text)
    _require(ok, f"expected a sha256: hash, got {text}")
    return bytes.fromhex(text[len("sha256:") :])


def verify_signature(key_id: Any, message: str, signature: Any) -> bool:
    """Whether the owner of `key_id` signed `message`."""
    # The last character carries unused bits, which must be zero.
    if not (isinstance(key_id, str) and re.fullmatch(r"ed25519:[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]", key_id)):
        return False
    if not (isinstance(signature, str) and re.fullmatch(r"ed25519sig:[A-Za-z0-9_-]{85}[AQgw]", signature)):
        return False
    raw = base64.urlsafe_b64decode(key_id[len("ed25519:") :] + "=")
    sig = base64.urlsafe_b64decode(signature[len("ed25519sig:") :] + "==")
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(sig, message.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError):
        return False


def _check_inclusion(leaf_hash: str, index: Any, size: Any, proof: Sequence[str], root: str) -> None:
    valid = type(index) is int and type(size) is int and 0 <= index < size
    _require(valid, "invalid leaf_index or tree_size")
    nodes = [_hash_bytes(p) for p in proof]
    _require(
        verify_inclusion_proof(index, size, _hash_bytes(leaf_hash), nodes, _hash_bytes(root)),
        "the inclusion proof does not lead to the root",
    )


def _leaf_hash(value: Any) -> str:
    return "sha256:" + hash_leaf(canonicalize_jcs(value).encode("utf-8")).hex()


# --- Commitments and mandates ---


def normalize_commitment(c: Json) -> Json:
    """Same field rules as the server, so commitment_id matches whatever shape the JSON came in."""
    _require(isinstance(c, dict), "commitment must be a JSON object")
    version, mode = c.get("version"), c.get("storage_mode")
    for p in c.get("parties") or []:
        _require(isinstance(p.get("must_sign") or False, bool), "must_sign must be true or false")
    out: Json = {
        "version": 1 if version is None else version,
        "kind": c.get("kind"),
        "terms_hash": c.get("terms_hash"),
        "storage_mode": "sealed" if mode is None else mode,
        "parties": [
            {"key_id": p["key_id"], "role": p.get("role"), "must_sign": bool(p.get("must_sign"))}
            for p in c.get("parties") or []
        ],
        "prev": c.get("prev"),
    }
    for k in ("evidence_root", "quorum", "valid_until", "meta"):
        if c.get(k) is not None:
            out[k] = c[k]
    if "valid_until" in out:
        out["valid_until"] = canonical_timestamp(out["valid_until"])
    return out


def _amount(value: Any) -> Tuple[Any, Decimal]:
    _require(isinstance(value, dict) and isinstance(value.get("value"), str), "an amount needs a value written as a string")
    _require(re.fullmatch(r"[0-9]+(\.[0-9]+)?", value["value"]), f"not a decimal number: {value['value']}")
    return value.get("currency"), Decimal(value["value"])


def _missing_signatures(commitment: Json, signed: List[str]) -> List[str]:
    """Parties whose signature is still needed before the commitment is in force."""
    parties = commitment["parties"]
    unsigned = [p for p in parties if p["key_id"] not in signed]
    if commitment["kind"] == "multilateral" and "quorum" in commitment:
        needed = max(commitment["quorum"], 1)
    elif not any(p["must_sign"] for p in parties):
        needed = 1
    else:
        return [p["key_id"] for p in unsigned if p["must_sign"]]
    return [] if len(parties) - len(unsigned) >= needed else [p["key_id"] for p in unsigned]


def _mandate_is_genuine(m: Json) -> bool:
    """The mandate is what its principal signed, and what its agent accepted if it says so."""
    payload = {k: v for k, v in m.items() if k not in ("mandate_id", "signature", "agent_signature")}
    mandate_id = m.get("mandate_id")
    if sha256_prefixed(canonicalize_jcs(payload).encode("utf-8")) != mandate_id:
        return False
    if not verify_signature(m.get("principal"), f"NOTARY-v1/mandate\0{mandate_id}", m.get("signature")):
        return False
    accepted = m.get("agent_signature")
    return not accepted or verify_signature(m.get("agent"), f"NOTARY-v1/mandate-accept\0{mandate_id}", accepted)


def _mandate_scope_problem(m: Json, commitment: Json, signed_at: str) -> Optional[str]:
    at = _parse_timestamp(signed_at)
    if not _parse_timestamp(m.get("valid_from")) <= at <= _parse_timestamp(m.get("valid_until")):
        return f"it was not valid at {signed_at}"
    if commitment["kind"] not in m["scope"]["kinds"]:
        return f"it does not cover the kind \"{commitment['kind']}\""
    schema, schemas = (commitment.get("meta") or {}).get("schema"), m["scope"].get("schemas")
    if schemas is not None and schema not in schemas:
        return f'it does not cover the schema "{schema}"'
    allowed = (m.get("limits") or {}).get("counterparties")
    if isinstance(allowed, list):
        for p in commitment["parties"]:
            if p["key_id"] not in (m["agent"], m["principal"], *allowed):
                return f"it does not allow the counterparty {p['key_id']}"
    return None


def _check_authority(record: Json, commitment: Json, mandates: Sequence[Json], warnings: List[str]) -> str:
    """Who stands behind one signature record: returns the key that must have signed."""
    agent, principal, mandate_id = record["party_key_id"], record.get("principal"), record.get("mandate_id")
    _require(
        any(p["key_id"] == agent for p in commitment["parties"]),
        f"signature from a key that is not a party: {agent}",
    )
    if record["signed_by"] == "human" and not principal:
        return agent
    if record["signed_by"] == "human":
        linked = [
            m
            for m in mandates
            if (m["principal"], m["agent"]) == (principal, agent)
            and m.get("agent_signature")
            and mandate_id in (None, m["mandate_id"])
            and not _mandate_scope_problem(m, commitment, record["signed_at"])
        ]
        _require(
            linked,
            f"{principal} signed for the agent {agent}: add the mandate that links them, accepted by the agent",
        )
        _require(any(map(_mandate_is_genuine, linked)), f"the mandate behind the signature of {agent} is not genuine")
        return principal  # type: ignore[return-value]
    _require(record["signed_by"] == "agent" and mandate_id, "agent signature without mandate_id")
    m = next((m for m in mandates if m["mandate_id"] == mandate_id), None)
    if m is None:
        raise VerificationError(f"the agent {agent} signed under mandate {mandate_id}: add that mandate to check it")
    _require(m["agent"] == agent, "the mandate belongs to a different agent")
    _require(principal in (None, m["principal"]), "signature principal differs from mandate principal")
    problem = _mandate_scope_problem(m, commitment, record["signed_at"])
    _require(not problem, f"mandate {mandate_id}: {problem}")
    if not m.get("agent_signature"):
        warnings.append(f"mandate {mandate_id} carries no acceptance by its agent")
    maximum, above = (m.get("limits") or {}).get("max_amount"), (m.get("confirm") or {}).get("above")
    declared = (commitment.get("meta") or {}).get("amount")
    if (maximum or above) and not declared:
        warnings.append(
            f"the commitment carries no meta.amount: the money limits of mandate {mandate_id} cannot be checked"
        )
    elif maximum or above:
        currency, value = _amount(declared)

        def exceeds(limit: Json) -> bool:
            limit_currency, limit_value = _amount(limit)
            return currency != limit_currency or value > limit_value

        _require(not (maximum and exceeds(maximum)), f"the amount exceeds mandate {mandate_id}")
        _require(
            not (above and exceeds(above)),
            f"the amount is above confirm.above of mandate {mandate_id} and the principal did not sign",
        )
    _require(_mandate_is_genuine(m), f"the mandate behind the signature of {agent} is not genuine")
    return agent


# --- Receipts ---


def _check_leaf(receipt: Json, commitment: Json, cid: str) -> None:
    """The logged entry must be about this commitment and say what the receipt claims.

    Otherwise any valid entry of the log could pass as proof of an unrelated commitment.
    """
    e = receipt["leaf_payload"]
    events = {
        "commitment_created": "created",
        "signature_added": "signed",
        "commitment_activated": "activated",
        "commitment_amended": "amended",
        "event_recorded": e.get("event_type"),
    }
    kind = e.get("entry_type")
    _require(kind in events, "the log entry is not about a commitment")
    _require(e.get("commitment_id") == cid, "the log entry is about a different commitment")
    _require(
        receipt.get("event") == events[kind],
        f"the receipt says \"{receipt.get('event')}\" but the log entry says \"{events[kind]}\"",
    )
    if kind == "commitment_created":
        _require(
            canonicalize_jcs(normalize_commitment(e["commitment"])) == canonicalize_jcs(commitment),
            "the logged commitment differs from the given one",
        )
    if kind == "signature_added":
        logged = (e.get("party_key_id"), e.get("signature"))
        _require(
            any((s["party_key_id"], s["signature"]) == logged for s in receipt.get("signatures") or []),
            "the logged signature is missing from the receipt",
        )
    if kind == "event_recorded":
        actor = e.get("actor_key_id")
        _require(
            any(p["key_id"] == actor for p in commitment["parties"]), "the logged event was not recorded by a party"
        )
        message = f"NOTARY-v1/event\0{cid}\0{e['event_type']}\0{e.get('payload_hash') or ''}"
        _require(
            verify_signature(actor, message, e.get("signature")), "the signature of the logged event is invalid"
        )
    _require(receipt.get("leaf_hash") == _leaf_hash(e), "leaf_hash does not match the log entry")


def _check_checkpoint(cp: Json, public_keys: Sequence[Json]) -> str:
    """Checks the notary's signature and returns the signed text."""
    key = next((k for k in public_keys if k["notary_key_id"] == cp["notary_key_id"]), None)
    if key is None:
        raise VerificationError(f"notary key {cp['notary_key_id']} not found in the pinned public_keys of the notary")
    retired = key.get("rotated_at")
    _require(
        retired is None or _parse_timestamp(cp["timestamp"]) <= _parse_timestamp(retired),
        f"the checkpoint was signed by a notary key retired at {retired}",
    )
    fields = ("notary_id", "notary_key_id", "tree_size", "root_hash", "timestamp")
    text = canonicalize_jcs({"version": cp.get("version", 1), **{k: cp[k] for k in fields}})
    _require(
        verify_signature(key["pubkey"], f"NOTARY-v1/checkpoint\0{text}", cp.get("signature")),
        "the signature of the checkpoint is invalid",
    )
    return text


def _check_disclosure(d: Json, evidence_root: Optional[str]) -> None:
    _require(evidence_root, "disclosure given but the commitment has no evidence_root")
    _require(d["evidence_root"] == evidence_root, "disclosure is for a different evidence_root")
    _require(_leaf_hash(d["leaf"]) == d["leaf_hash"], "the disclosed item does not match its leaf_hash")
    _check_inclusion(d["leaf_hash"], d["leaf_index"], d["tree_size"], d.get("inclusion_proof") or [], d["evidence_root"])


def _check_terms(proof: Json, expected: str) -> None:
    _require(proof.get("salt") and "terms" in proof, "terms_proof must contain 'terms' and 'salt'")
    _require(re.fullmatch(r"[0-9a-fA-F]{32}", proof["salt"]), "terms_proof.salt must be 16 bytes (32 hex chars)")
    _require(
        terms_hash(proof["terms"], bytes.fromhex(proof["salt"])) == expected,
        "terms_proof does not match terms_hash of the commitment",
    )


def _check_witnesses(cp: Json, text: str, trusted: Sequence[Json], required: int) -> List[str]:
    verified: List[str] = []
    for cosig in cp.get("witness_cosignatures") or []:
        name = cosig["witness_id"]
        witness = next((w for w in trusted if w.get("active") in (None, True) and w["witness_id"] == name), None)
        if witness is None:
            continue
        _require(
            witness["pubkey"] == cosig["witness_key_id"],
            f"witness key mismatch for '{name}': receipt has '{cosig['witness_key_id']}', trusted '{witness['pubkey']}'",
        )
        micros = _write_timestamp(_parse_timestamp(cosig["timestamp"]) // 1000 * 1000)
        messages = (
            f"NOTARY-v1/witness\0{text}\0{micros}",
            f"NOTARY-v1/federation\0{text}",
            f"NOTARY-v1/witness\0{text}",
        )
        _require(
            any(verify_signature(witness["pubkey"], m, cosig["signature"]) for m in messages),
            f"invalid witness cosignature from '{name}'",
        )
        if name not in verified:
            verified.append(name)
    _require(len(verified) >= required, f"witness quorum not met: verified {len(verified)}, required {required}")
    return verified


def verify_receipt(
    receipt: Json,
    commitment: Json,
    public_keys: Sequence[Json],
    *,
    mandates: Sequence[Json] = (),
    allow_incomplete: bool = False,
    disclosure: Optional[Json] = None,
    terms_proof: Optional[Json] = None,
    witnesses: Sequence[Json] = (),
    min_witnesses: Optional[int] = None,
) -> Json:
    """Verify a receipt offline. Raises `VerificationError` when anything is missing or wrong.

    `public_keys` are the `public_keys` of the notary's `/.well-known/notary`, kept from a time you
    trust: the key named inside a receipt proves nothing. `mandates` are needed when an agent signed.
    `warnings` of the report are what a receipt cannot prove; read them before relying on it.
    """
    try:
        return _verify_receipt(
            receipt,
            normalize_commitment(commitment),
            public_keys,
            mandates,
            allow_incomplete,
            disclosure,
            terms_proof,
            witnesses,
            (1 if witnesses else 0) if min_witnesses is None else min_witnesses,
        )
    except VerificationError:
        raise
    except (KeyError, TypeError, AttributeError, ValueError, OverflowError) as e:
        raise VerificationError(f"malformed input: {type(e).__name__}: {e}") from e


def _verify_receipt(
    receipt: Json,
    commitment: Json,
    public_keys: Sequence[Json],
    mandates: Sequence[Json],
    allow_incomplete: bool,
    disclosure: Optional[Json],
    terms_proof: Optional[Json],
    witnesses: Sequence[Json],
    min_witnesses: int,
) -> Json:
    cid = commitment_id(commitment)
    claimed = receipt["commitment_id"]
    _require(claimed == cid, f"commitment_id mismatch: receipt={claimed}, computed={cid}")

    _check_leaf(receipt, commitment, cid)
    cp = receipt["checkpoint"]
    proof = receipt.get("inclusion_proof") or []
    _check_inclusion(receipt["leaf_hash"], receipt["leaf_index"], cp["tree_size"], proof, cp["root_hash"])
    text = _check_checkpoint(cp, public_keys)

    signed = f"NOTARY-v1/commit\0{cid}{commitment['terms_hash']}{parties_hash(commitment['parties'])}"
    verified: List[str] = []
    warnings: List[str] = []
    for s in receipt.get("signatures") or []:
        signer = _check_authority(s, commitment, mandates, warnings)
        _require(verify_signature(signer, signed, s["signature"]), f"the signature of {s['party_key_id']} is invalid")
        if s["party_key_id"] not in verified:
            verified.append(s["party_key_id"])
    missing = _missing_signatures(commitment, verified)
    _require(
        not missing or allow_incomplete, f"the commitment is not fully signed: no signature from {', '.join(missing)}"
    )

    if disclosure:
        _check_disclosure(disclosure, commitment.get("evidence_root"))
    if terms_proof:
        _check_terms(terms_proof, commitment["terms_hash"])
    trusted = _check_witnesses(cp, text, witnesses, min_witnesses) if witnesses or min_witnesses else []
    return {
        "commitment_id": cid,
        "event": receipt["event"],
        "fully_signed": not missing,
        "notary_id": cp["notary_id"],
        "notary_key_id": cp["notary_key_id"],
        "tree_size": cp["tree_size"],
        "leaf_index": receipt["leaf_index"],
        "verified_parties": verified,
        "missing_signatures": missing,
        "verified_witnesses": trusted,
        "disclosure_verified": bool(disclosure),
        "terms_verified": bool(terms_proof),
        "warnings": warnings,
    }
