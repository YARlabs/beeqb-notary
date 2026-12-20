import hashlib
import json
import os
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional


def canonicalize_jcs(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False)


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


class NotaryClient:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Any:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        hdrs = dict(headers or {})
        if body is not None:
            hdrs.setdefault("content-type", "application/json")
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=hdrs, method=method)
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def get_json(self, path: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return self._request("GET", path, None, headers)

    def post_json(self, path: str, body: Dict[str, Any], headers: Dict[str, str]) -> Any:
        return self._request("POST", path, body, headers)

    def put_json(self, path: str, body: Dict[str, Any], headers: Dict[str, str]) -> Any:
        return self._request("PUT", path, body, headers)

    def delete_json(self, path: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return self._request("DELETE", path, None, headers)

    def get_text(self, path: str, headers: Optional[Dict[str, str]] = None) -> str:
        req = urllib.request.Request(f"{self.base_url}{path}", headers=dict(headers or {}), method="GET")
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.read().decode("utf-8")

    # Discovery & health
    def healthz(self) -> Any:
        return self.get_json("/healthz")

    def readyz(self) -> Any:
        return self.get_json("/readyz")

    def well_known(self) -> Any:
        return self.get_json("/.well-known/notary")

    # Keys & identity
    def keys_register(self, body: Dict[str, Any], headers: Dict[str, str]) -> Any:
        return self.post_json("/v1/keys", body, headers)

    def keys_rotate(self, key_id: str, body: Dict[str, Any], headers: Dict[str, str]) -> Any:
        return self.post_json(f"/v1/keys/{urllib.parse.quote(key_id, safe='')}/rotate", body, headers)

    def keys_revoke(self, key_id: str, body: Dict[str, Any], headers: Dict[str, str]) -> Any:
        return self.post_json(f"/v1/keys/{urllib.parse.quote(key_id, safe='')}/revoke", body, headers)

    def keys_attest(self, key_id: str, body: Dict[str, Any], headers: Dict[str, str]) -> Any:
        return self.post_json(f"/v1/keys/{urllib.parse.quote(key_id, safe='')}/attest", body, headers)

    # Mandates & approvals
    def mandates_create(self, body: Dict[str, Any], headers: Dict[str, str]) -> Any:
        return self.post_json("/v1/mandates", body, headers)

    def mandates_list(self, headers: Dict[str, str]) -> Any:
        return self.get_json("/v1/mandates", headers)

    def mandates_revoke(self, mandate_id: str, body: Dict[str, Any], headers: Dict[str, str]) -> Any:
        return self.post_json(f"/v1/mandates/{urllib.parse.quote(mandate_id, safe='')}/revoke", body, headers)

    def approvals_pending(self, headers: Dict[str, str]) -> Any:
        return self.get_json("/v1/approvals/pending", headers)

    # Commitments, receipts, webhooks, disclosure
    def commitments_create(self, body: Dict[str, Any], headers: Dict[str, str]) -> Any:
        return self.post_json("/v1/commitments", body, headers)

    def commitments_get(self, cid: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return self.get_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}", headers)

    def commitments_chain(self, cid: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return self.get_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}/chain", headers)

    def commitments_sign(self, cid: str, body: Dict[str, Any], headers: Dict[str, str]) -> Any:
        return self.post_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}/signatures", body, headers)

    def commitments_event(self, cid: str, body: Dict[str, Any], headers: Dict[str, str]) -> Any:
        return self.post_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}/events", body, headers)

    def commitments_receipt(self, cid: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return self.get_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}/receipt", headers)

    def commitments_verify_disclosure(self, cid: str, proof: Dict[str, Any]) -> Any:
        return self.post_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}/verify-disclosure", proof, {})

    def commitments_webhooks_list(self, cid: str, headers: Dict[str, str]) -> Any:
        return self.get_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}/webhooks", headers)

    def commitments_webhooks_register(self, cid: str, url: str, headers: Dict[str, str]) -> Any:
        return self.post_json(f"/v1/commitments/{urllib.parse.quote(cid, safe='')}/webhooks", {"url": url}, headers)

    # Evidence
    def evidence_put(self, evidence_root: str, body: Dict[str, Any], headers: Dict[str, str]) -> Any:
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
