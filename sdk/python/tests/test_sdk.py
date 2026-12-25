import http.server
import json
import os
import threading
import unittest
from pathlib import Path
from typing import Any

from notary_sdk import (
    NotaryClient,
    NotaryError,
    canonicalize_jcs,
    commitment_id,
    hash_leaf,
    hash_node,
    terms_hash,
    verify_inclusion_proof,
)

try:
    from notary_sdk.verify import VerificationError, canonical_timestamp, verify_receipt
except ImportError:  # the extra `signing` is not installed
    verify_receipt = None  # type: ignore[assignment]


def testdata(name: str) -> Any:
    return json.loads((Path(__file__).parents[3] / "testdata" / name).read_text("utf-8"))


class TestNotaryPythonSdk(unittest.TestCase):
    def test_jcs_and_hashes(self) -> None:
        a = {"b": 2, "a": 1, "nested": {"z": True, "a": [3, 2, 1]}}
        b = {"nested": {"a": [3, 2, 1], "z": True}, "a": 1, "b": 2}
        self.assertEqual(canonicalize_jcs(a), canonicalize_jcs(b))
        self.assertEqual(
            canonicalize_jcs(a),
            '{"a":1,"b":2,"nested":{"a":[3,2,1],"z":true}}',
        )
        t_hash = terms_hash(a, b"\x07" * 16)
        self.assertTrue(t_hash.startswith("sha256:"))
        cid = commitment_id({"version": 1, "kind": "unilateral", "terms_hash": t_hash})
        self.assertTrue(cid.startswith("sha256:"))

    def test_jcs_numbers_and_key_order(self) -> None:
        # Expected values are what JSON.stringify gives.
        for value, text in [
            (1.0, "1"), (-0.0, "0"), (1.5, "1.5"), (100.0, "100"), (1e20, "100000000000000000000"),
            (1e21, "1e+21"), (1.5e300, "1.5e+300"), (1e-6, "0.000001"), (1.5e-7, "1.5e-7"),
            (-123.456, "-123.456"), (0.1 + 0.2, "0.30000000000000004"), (True, "true"), (None, "null"),
        ]:
            self.assertEqual(canonicalize_jcs(value), text)
        # UTF-16 order: the surrogates of an emoji sort before U+FB33.
        self.assertEqual(canonicalize_jcs({"\ufb33": 1, "\U0001f600": 2}), '{"\U0001f600":2,"\ufb33":1}')
        for bad in (float("nan"), float("inf"), 2**53 + 1):
            with self.assertRaises(ValueError):
                canonicalize_jcs(bad)

    def test_jcs_as_in_other_languages(self) -> None:
        for case in testdata("jcs.json"):
            self.assertEqual(canonicalize_jcs(json.loads(case["input"])), case["canonical"])

    @unittest.skipUnless(verify_receipt, "cryptography is not installed")
    def test_receipts_as_in_other_languages(self) -> None:
        for case in testdata("receipts.json")["cases"]:
            with self.subTest(case["name"]):
                given = dict(case["input"])
                args = [given.pop(k) for k in ("receipt", "commitment", "public_keys")]
                if "refused" in case:
                    with self.assertRaises(VerificationError) as caught:
                        verify_receipt(*args, **given)
                    self.assertIn(case["refused"], str(caught.exception))
                    continue
                report = verify_receipt(*args, **given)
                report["warnings"] = len(report["warnings"])
                self.assertEqual({k: report[k] for k in case["accepted"]}, case["accepted"])
                self.assertEqual(report["disclosure_verified"], "disclosure" in given)
                self.assertEqual(report["terms_verified"], "terms_proof" in given)

    @unittest.skipUnless(verify_receipt, "cryptography is not installed")
    def test_malformed_input_is_refused(self) -> None:
        good = testdata("receipts.json")["cases"][0]["input"]
        for damage in ({}, {"commitment_id": 1}, {**good["receipt"], "checkpoint": None}, {**good["receipt"], "signatures": [1]}):
            with self.assertRaises(VerificationError):
                verify_receipt(damage, good["commitment"], good["public_keys"])

    @unittest.skipUnless(verify_receipt, "cryptography is not installed")
    def test_timestamps_as_in_other_languages(self) -> None:
        for case in testdata("timestamps.json"):
            if case["canonical"] is None:
                with self.assertRaises(VerificationError):
                    canonical_timestamp(case["input"])
            else:
                self.assertEqual(canonical_timestamp(case["input"]), case["canonical"])

    @unittest.skipUnless(os.environ.get("NOTARY_TEST_SERVER_URL"), "NOTARY_TEST_SERVER_URL not set")
    def test_live(self) -> None:
        from notary_sdk.signing import KeyPair

        url = os.environ["NOTARY_TEST_SERVER_URL"]
        alice, agent, new = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
        client, as_agent = NotaryClient(url, alice), NotaryClient(url, agent)
        for c in (client, as_agent):
            c.keys_register({"key_id": c.key.key_id, "pubkey": c.key.key_id})

        mandate = {
            "version": 1, "principal": alice.key_id, "agent": agent.key_id,
            "scope": {"kinds": ["purchase"]}, "limits": {}, "confirm": {},
            "valid_from": "2026-01-01T00:00:00Z", "valid_until": "2099-01-01T00:00:00Z",
        }
        mid = commitment_id(mandate)
        client.mandates_create({**mandate, "mandate_id": mid, "signature": alice.sign_mandate(mid)})
        as_agent.mandates_accept(mid, {"signature": agent.sign_mandate_acceptance(mid)})

        commitment = {
            "version": 1, "kind": "unilateral", "terms_hash": terms_hash({"price": 1.0}),
            "storage_mode": "sealed", "prev": None, "meta": {"rate": 1.0, "é": 1e-7},
            "parties": [{"key_id": alice.key_id, "role": "issuer", "must_sign": True}],
        }
        body = {"commitment": commitment, "signature": alice.sign_commitment(commitment)}
        receipt = client.commitments_create(body)
        cid = commitment_id(commitment)
        self.assertEqual((receipt["commitment_id"], receipt["event"]), (cid, "activated"))
        event = {"event_type": "fulfilled", "signature": alice.sign_event(cid, "fulfilled")}
        self.assertEqual(client.commitments_event(cid, event)["event"], "fulfilled")
        listed = client.commitments_list(status="fulfilled", limit=5)["commitments"]
        self.assertEqual([c["commitment_id"] for c in listed], [cid])
        keys = client.well_known()["public_keys"]
        report = verify_receipt(client.commitments_receipt(cid), commitment, keys)
        self.assertEqual((report["event"], report["fully_signed"]), ("fulfilled", True))
        with self.assertRaises(NotaryError) as refused:
            as_agent.commitments_get(cid)
        self.assertEqual(refused.exception.status, 403)

        old = KeyPair.generate()
        c = NotaryClient(url, old)
        c.keys_register({"key_id": old.key_id, "pubkey": old.key_id})
        self.assertEqual(c.keys_rotate(old.key_id, old.rotation(new))["new_key_id"], new.key_id)

    def test_rfc9162_inclusion_proof(self) -> None:
        l0 = hash_leaf(b"a")
        l1 = hash_leaf(b"b")
        l2 = hash_leaf(b"c")
        n01 = hash_node(l0, l1)
        root = hash_node(n01, l2)
        self.assertTrue(verify_inclusion_proof(0, 3, l0, [l1, l2], root))
        self.assertTrue(verify_inclusion_proof(2, 3, l2, [n01], root))
        self.assertFalse(verify_inclusion_proof(2, 3, l0, [n01], root))

    def test_client_all_endpoints(self) -> None:
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                seen.append(f"GET {self.path}")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True}).encode())

            def do_POST(self) -> None:
                n = int(self.headers.get("content-length", "0"))
                if n > 0:
                    self.rfile.read(n)
                seen.append(f"POST {self.path}")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True}).encode())

            def do_PUT(self) -> None:
                n = int(self.headers.get("content-length", "0"))
                if n > 0:
                    self.rfile.read(n)
                seen.append(f"PUT {self.path}")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True}).encode())

            def log_message(self, format: str, *args: object) -> None:
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            c = NotaryClient(f"http://127.0.0.1:{srv.server_address[1]}")
            hdr = {"x-notary-key": "k"}
            c.healthz()
            c.readyz()
            c.well_known()
            c.keys_register({}, hdr)
            c.keys_rotate("k1", {}, hdr)
            c.keys_revoke("k1", {}, hdr)
            c.keys_attest("k1", {}, hdr)
            c.mandates_create({}, hdr)
            c.mandates_list(hdr)
            c.mandates_accept("m1", {}, hdr)
            c.mandates_revoke("m1", {}, hdr)
            c.approvals_pending(hdr)
            c.commitments_create({}, hdr)
            c.commitments_list("active", limit=5, headers=hdr)
            c.commitments_get("c1", hdr)
            c.commitments_chain("c1", hdr)
            c.commitments_sign("c1", {}, hdr)
            c.commitments_event("c1", {}, hdr)
            c.commitments_receipt("c1", hdr)
            c.commitments_verify_disclosure("c1", {})
            c.commitments_webhooks_list("c1", hdr)
            c.commitments_webhooks_register("c1", "https://example.com", hdr)
            c.evidence_put("e1", {}, hdr)
            c.evidence_get("e1", hdr)
            c.log_checkpoint()
            c.log_inclusion_proof(0, 1)
            c.log_consistency_proof(1, 2)
            c.log_entries(0, 10)
            c.log_witness({})
            c.federation_peers_list()
            c.federation_peers_register({}, hdr)
            c.federation_cosign({})
            c.federation_verify_receipt({})
            self.assertEqual(len(seen), 33)
            self.assertIn("GET /v1/commitments?status=active&limit=5", seen)
            self.assertIn("GET /v1/commitments/c1/chain", seen)
            self.assertIn("PUT /v1/evidence/e1", seen)
            self.assertIn("POST /v1/federation/verify-receipt", seen)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
