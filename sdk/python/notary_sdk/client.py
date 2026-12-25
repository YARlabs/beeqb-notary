import hashlib
import json
import math
import os
import urllib.parse
import urllib.error
import urllib.request
from decimal import Decimal
from typing import Any, Dict, List, Optional


def _jcs_float(value: float) -> str:
    """A number as JavaScript writes it, which is what RFC 8785 asks for."""
    if not math.isfinite(value):
        raise ValueError(f"JSON has no {value}")
    if value == 0:
        return "0"
    sign, digits, exponent = Decimal(repr(value)).normalize().as_tuple()
    text = "".join(map(str, digits))
    point = len(text) + int(exponent)  # position of the decimal point within the digits
    if 0 < point <= 21:
        out = text[:point].ljust(point, "0") + ("." + text[point:] if len(text) > point else "")
    elif -6 < point <= 0:
        out = "0." + "0" * -point + text
    else:
        out = text[0] + ("." + text[1:] if len(text) > 1 else "") + f"e{point - 1:+d}"
    return ("-" if sign else "") + out


def canonicalize_jcs(value: Any) -> str:
    """RFC 8785 canonical JSON, byte for byte as the server and the other SDKs write it."""
    if isinstance(value, float):
        return _jcs_float(value)
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) > 2**53:
        raise ValueError(f"{value} is not exact in JSON: send it as a string")
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            raise TypeError("JSON object keys must be strings")
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(f"{canonicalize_jcs(k)}:{canonicalize_jcs(value[k])}" for k in keys) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(map(canonicalize_jcs, value)) + "]"
    return json.dumps(value, ensure_ascii=False)


def sha256_prefixed(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def terms_hash(terms: Any, salt: Optional[bytes] = None) -> str:
    if salt is None:
        salt = os.urandom(16)
    canonical = canonicalize_jcs(terms).encode("utf-8")
    return sha256_prefixed(salt + canonical)


def commitment_id(commitment: Dict[str, Any]) -> str:
    return sha256_prefixed(canonicalize_jcs(commitment).encode("utf-8"))


def hash_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def verify_inclusion_proof(
    leaf_index: int,
    tree_size: int,
    leaf_hash: bytes,
    proof: List[bytes],
    root: bytes,
) -> bool:
    if tree_size == 0 or leaf_index >= tree_size:
        return False
    if tree_size == 1:
        return len(proof) == 0 and leaf_hash == root
    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash
    for p in proof:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = hash_node(p, r)
            if (fn & 1) == 0:
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = hash_node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def parties_hash(parties: List[Dict[str, Any]]) -> str:
    return sha256_prefixed(canonicalize_jcs(parties).encode("utf-8"))


class NotaryError(Exception):
    """The notary refused a request. `code` says why, e.g. `needs_human`."""

    def __init__(self, status: int, body: Any) -> None:
        error = body.get("error") if isinstance(body, dict) else None
        error = error if isinstance(error, dict) else {}
        self.status = status
        self.code: str = error.get("code", "http_error")
        self.message: str = error.get("message", str(body)[:500])
        self.details: Any = error.get("details")
        super().__init__(f"HTTP {status} {self.code}: {self.message}")


class NotaryClient:
    """`key` (see `notary_sdk.signing.KeyPair`) signs every request that is made without headers."""

    def __init__(self, base_url: str, key: Any = None, timeout: float = 60) -> None:
        self.base_url = base_url.rstrip("/")
        self.key = key
        self.timeout = timeout

    def _send(self, method: str, path: str, data: Optional[bytes], headers: Optional[Dict[str, str]]) -> str:
        hdrs = dict(headers or {})
        if not hdrs and self.key is not None:
            hdrs = self.key.request_headers(method, path, data or b"")
        if data is not None:
            hdrs.setdefault("content-type", "application/json")
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")
            try:
                body = json.loads(text)
            except ValueError:
                body = text
            raise NotaryError(e.code, body) from None

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Any:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        return json.loads(self._send(method, path, data, headers))

    def get_json(self, path: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return self._request("GET", path, None, headers)

    def post_json(self, path: str, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return self._request("POST", path, body, headers)

    def put_json(self, path: str, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return self._request("PUT", path, body, headers)

    def delete_json(self, path: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return self._request("DELETE", path, None, headers)

    def get_text(self, path: str, headers: Optional[Dict[str, str]] = None) -> str:
        return self._send("GET", path, None, headers)

    # Discovery & health
    def healthz(self) -> Any:
        return self.get_json("/healthz")

    def readyz(self) -> Any:
        return self.get_json("/readyz")

    def well_known(self) -> Any:
        return self.get_json("/.well-known/notary")

    # Keys & identity
    def keys_register(self, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return self.post_json("/v1/keys", body, headers)

    def keys_rotate(self, key_id: str, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return self.post_json(f"/v1/keys/{urllib.parse.quote(key_id, safe='')}/rotate", body, headers)

    def keys_revoke(self, key_id: str, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return self.post_json(f"/v1/keys/{urllib.parse.quote(key_id, safe='')}/revoke", body, headers)

    def keys_attest(self, key_id: str, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return self.post_json(f"/v1/keys/{urllib.parse.quote(key_id, safe='')}/attest", body, headers)

    # Mandates & approvals
    def mandates_create(self, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return self.post_json("/v1/mandates", body, headers)

    def mandates_list(self, headers: Optional[Dict[str, str]] = None) -> Any:
        return self.get_json("/v1/mandates", headers)

    def mandates_accept(self, mandate_id: str, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        """Agree, as the agent, to act under a mandate: it has no effect before that."""
        return self.post_json(f"/v1/mandates/{urllib.parse.quote(mandate_id, safe='')}/accept", body, headers)

    def mandates_revoke(self, mandate_id: str, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return self.post_json(f"/v1/mandates/{urllib.parse.quote(mandate_id, safe='')}/revoke", body, headers)

    def approvals_pending(self, headers: Optional[Dict[str, str]] = None) -> Any:
        return self.get_json("/v1/approvals/pending", headers)

    # Commitments, receipts, webhooks, disclosure
    def commitments_create(self, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return self.post_json("/v1/commitments", body, headers)

    def commitments_list(
        self,
        status: Optional[str] = None,
        before: Optional[int] = None,
        limit: Optional[int] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Any:
        """Commitments of this key, newest first; `next` in the answer is `before` of the next page."""
        given = {"status": status, "before": before, "limit": limit}
        q = urllib.parse.urlencode({k: v for k, v in given.items() if v is not None})
        return self.get_json("/v1/commitments" + (f"?{q}" if q else ""), headers)

    def commitments_get(self, cid: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return self.get_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}", headers)

    def commitments_chain(self, cid: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return self.get_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}/chain", headers)

    def commitments_sign(self, cid: str, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return self.post_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}/signatures", body, headers)

    def commitments_event(self, cid: str, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return self.post_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}/events", body, headers)

    def commitments_receipt(self, cid: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return self.get_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}/receipt", headers)

    def commitments_verify_disclosure(self, cid: str, proof: Dict[str, Any]) -> Any:
        return self.post_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}/verify-disclosure", proof, {})

    def commitments_webhooks_list(self, cid: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return self.get_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}/webhooks", headers)

    def commitments_webhooks_register(self, cid: str, url: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return self.post_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}/webhooks", {"url": url}, headers)

    # Evidence
    def evidence_put(self, evidence_root: str, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return self.put_json(f"/v1/evidence/{urllib.parse.quote(evidence_root, safe='')}", body, headers)

    def evidence_get(self, evidence_root: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return self.get_json(f"/v1/evidence/{urllib.parse.quote(evidence_root, safe='')}", headers)

    # Merkle log & federation
    def log_checkpoint(self) -> Any:
        return self.get_json("/v1/log/checkpoint")

    def log_checkpoint_c2sp(self) -> str:
        return self.get_text("/v1/log/checkpoint.txt")

    def log_witnesses_list(self) -> Any:
        return self.get_json("/v1/log/witnesses")

    def log_witnesses_register(self, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return self.post_json("/v1/log/witnesses", body, headers or {})

    def log_witnesses_revoke(self, witness_id: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return self.delete_json(f"/v1/log/witnesses/{urllib.parse.quote(witness_id, safe='')}", headers or {})

    def log_inclusion_proof(self, leaf: int, tree_size: Optional[int] = None) -> Any:
        q = f"?leaf={leaf}" + (f"&tree_size={tree_size}" if tree_size is not None else "")
        return self.get_json(f"/v1/log/proof/inclusion{q}")

    def log_consistency_proof(self, from_size: int, to_size: int) -> Any:
        return self.get_json(f"/v1/log/proof/consistency?from={from_size}&to={to_size}")

    def log_entries(self, from_idx: int = 0, to_idx: Optional[int] = None) -> Any:
        """One page of the log; `next` in the answer is where the following page starts."""
        q = f"?from={from_idx}" + (f"&to={to_idx}" if to_idx is not None else "")
        return self.get_json(f"/v1/log/entries{q}")

    def log_witness(self, body: Dict[str, Any]) -> Any:
        return self.post_json("/v1/log/witness", body, {})

    def federation_peers_list(self) -> Any:
        return self.get_json("/v1/federation/peers")

    def federation_peers_register(self, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return self.post_json("/v1/federation/peers", body, headers or {})

    def federation_cosign(self, body: Dict[str, Any]) -> Any:
        return self.post_json("/v1/federation/cosign", body, {})

    def federation_verify_receipt(self, body: Dict[str, Any]) -> Any:
        return self.post_json("/v1/federation/verify-receipt", body, {})
