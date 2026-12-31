# Security Policy

## Security Architecture

OpenSpaceFix is designed around least privilege and end-to-end encryption:

- **Unprivileged GUI:** `openspacefix-gui` runs strictly as a normal user (never Administrator/root). Elevated TUN access is isolated to the optional, on-demand `osf-vlan` service / `CAP_NET_ADMIN` helper.
- **End-to-End Encryption:** Permanent and passphrase-protected rooms use ChaCha20-Poly1305 encryption, Argon2 key derivation, and Ed25519 peer identities with mandatory host approval and optional allowlists.
- **TLS Pinning & Safe Patching:** Non-loopback private signaling/relay endpoints require TLS (with optional SHA-256 certificate pinning), and wrapper downloads are verified against SHA-256 hashes.

For detailed cryptographic and hardening status, see [`docs/SECURITY_HARDENING_STATUS.md`](./docs/SECURITY_HARDENING_STATUS.md).

---

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately via **[GitHub Security Advisories](https://github.com/Omjihn/OpenSpaceFix/security/advisories/new)** on this repository.

Please include:
- A clear description of the vulnerability and its potential impact
- Steps to reproduce or a minimal proof of concept
- Affected crate(s) or version(s) (e.g., `osf-vlan`, `osf-relay`, `osf-gui`, `native/`)

We will acknowledge your report as soon as possible and coordinate a fix before public disclosure.
