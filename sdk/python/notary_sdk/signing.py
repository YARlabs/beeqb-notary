"""Ed25519 signatures of the notary protocol. Needs `pip install notary-sdk[signing]`."""

import base64
import hashlib
import time
import uuid
from typing import Any, Dict

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from .client import commitment_id, parties_hash


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


class KeyPair:
    """A signing key. `secret_hex` is `signing_secret_hex` of the key files of the CLI."""

    def __init__(self, secret_hex: str) -> None:
        self._key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(secret_hex))
        raw = self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.key_id = "ed25519:" + _b64(raw)

    @classmethod
    def generate(cls) -> "KeyPair":
        raw = Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        return cls(Ed25519PrivateKey.generate().private_bytes(*raw).hex())

    @property
    def secret_hex(self) -> str:
        return self._key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()

    def sign(self, purpose: str, *fields: str) -> str:
        """Every signature names its purpose, so none can be used for another."""
        message = "\0".join((f"NOTARY-v1/{purpose}", *fields)).encode("utf-8")
        return "ed25519sig:" + _b64(self._key.sign(message))

    def request_headers(self, method: str, path: str, body: bytes = b"") -> Dict[str, str]:
        timestamp, nonce = str(int(time.time())), str(uuid.uuid4())
        digest = hashlib.sha256(body).hexdigest()
        return {
            "x-notary-key": self.key_id,
            "x-notary-timestamp": timestamp,
            "x-notary-nonce": nonce,
            "x-notary-signature": self.sign("http", method, path, timestamp, nonce, digest),
        }

    def sign_commitment(self, commitment: Dict[str, Any]) -> str:
        cid, parties = commitment_id(commitment), parties_hash(commitment["parties"])
        return self.sign("commit", cid + commitment["terms_hash"] + parties)

    def sign_event(self, cid: str, event_type: str, payload_hash: str = "") -> str:
        return self.sign("event", cid, event_type, payload_hash)

    def sign_mandate(self, mandate_id: str) -> str:
        return self.sign("mandate", mandate_id)

    def sign_mandate_acceptance(self, mandate_id: str) -> str:
        return self.sign("mandate-accept", mandate_id)

    def sign_mandate_revocation(self, mandate_id: str) -> str:
        return self.sign("mandate-revoke", mandate_id)

    def sign_key_revocation(self) -> str:
        return self.sign("key-revoke", self.key_id)

    def rotation(self, new_key: "KeyPair") -> Dict[str, str]:
        """Body for `keys_rotate`: both keys sign, so whoever rotates holds both."""
        ids = (self.key_id, new_key.key_id)
        return {
            "new_key_id": new_key.key_id,
            "new_pubkey": new_key.key_id,
            "signature": self.sign("key-rotate", *ids),
            "new_key_signature": new_key.sign("key-rotate-accept", *ids),
        }
