import http.server
import json
import threading
import unittest

from notary_sdk import (
    NotaryClient,
    canonicalize_jcs,
    commitment_id,
    hash_leaf,
    hash_node,
    terms_hash,
    verify_inclusion_proof,
)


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
            c.mandates_revoke("m1", {}, hdr)
            c.approvals_pending(hdr)
            c.commitments_create({}, hdr)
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
            self.assertEqual(len(seen), 31)
            self.assertIn("GET /v1/commitments/c1/chain", seen)
            self.assertIn("PUT /v1/evidence/e1", seen)
            self.assertIn("POST /v1/federation/verify-receipt", seen)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
