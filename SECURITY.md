# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Notary** (cryptographic flaws, signature bypass, Merkle proof forgery, mandate enforcement bypass, or key leakage), **do not open a public GitHub issue**.

Instead, please report it privately to the maintainers with:
- A clear description of the issue and affected crate/endpoint.
- Steps to reproduce or a minimal proof-of-concept.
- Any suggested remediation.

We will acknowledge receipt within 48 hours and work with you on a coordinated disclosure.

## Cryptographic & Operational Guarantees

- Notary never receives or stores party private signing keys (`Ed25519`) or encryption keys (`X25519`).
- All state-mutating HTTP requests are authenticated via domain-separated `Ed25519` signatures (`NOTARY-v1/http\0...`) with timestamp skew limits and single-use nonces.
- `notary-mcp` keeps agent private keys isolated from LLM context.
- For production deployments, always set `NOTARY_ADMIN_TOKEN`, terminate TLS via a reverse proxy, and use an external KMS/HSM (`NOTARY_KMS_ENDPOINT` + `NOTARY_KMS_KEY_ID`).
