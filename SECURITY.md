# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |

## Reporting a Vulnerability

**Do NOT report security vulnerabilities through public GitHub issues.**

If you discover a security vulnerability in @brivora/crypto, please report it responsibly:

1. **Email:** security@brivora.dev
2. **Subject:** `[SECURITY] @brivora/crypto — <brief description>`
3. **Include:**
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact assessment
   - Suggested fix (if any)

### Response Timeline

- **Acknowledgment:** Within 48 hours
- **Initial assessment:** Within 5 business days
- **Fix timeline:** Depends on severity (see below)

### Severity Levels

| Severity | Description | Target Fix Time |
|----------|-------------|-----------------|
| Critical | Key compromise, signature forgery, plaintext recovery | 24-48 hours |
| High | Side-channel leaks, weak randomness, algorithm downgrade | 7 days |
| Medium | Information disclosure, DoS via crafted input | 14 days |
| Low | Minor issues, documentation gaps | 30 days |

## Bug Bounty

Brivora operates a bug bounty program for security vulnerabilities:

| Category | Bounty Range |
|----------|-------------|
| Encryption flaws (plaintext recovery) | $5,000 — $50,000 |
| Signature forgery | $5,000 — $50,000 |
| Key compromise | $5,000 — $50,000 |
| Side-channel attacks (practical) | $1,000 — $10,000 |
| Privacy leaks | $1,000 — $25,000 |
| Implementation bugs | $500 — $5,000 |

Bounties are paid after responsible disclosure and verification. All payouts are on-chain.

## Security Principles

### What we guarantee

- **No telemetry.** Zero analytics, zero phone home, zero error reporting.
- **No network calls.** All operations are pure local computation.
- **Constant-time comparisons.** All byte comparisons use constant-time algorithms.
- **CSPRNG only.** All random bytes come from the OS-level `crypto.getRandomValues()`.
- **Audited primitives.** Built on @noble/post-quantum, which has been [audited by Cure53](https://github.com/nicolo-ribaudo/tc39-proposal-structs/blob/main/noble-audits.md).

### What we do NOT guarantee

- **Side-channel resistance beyond constant-time comparisons.** JavaScript cannot fully prevent cache-timing or power-analysis attacks. For hardware-level side-channel resistance, use a hardware security module.
- **Protection against compromised runtime.** If your Node.js/browser runtime is compromised, all bets are off.
- **Forward secrecy for stored data.** If a private key is compromised, past encrypted data can be decrypted. Use key rotation to limit exposure.

### Algorithm Choices

| Algorithm | Standard | Security Level | Rationale |
|-----------|----------|---------------|-----------|
| ML-KEM-768 | FIPS 203 | 192-bit | NIST recommended level for most applications |
| ML-DSA-65 | FIPS 204 | 192-bit | NIST recommended level for most applications |
| X25519 | RFC 7748 | 128-bit | Proven classical ECDH, hybrid defense-in-depth |
| Ed25519 | RFC 8032 | 128-bit | Proven classical signatures, hybrid defense-in-depth |
| AES-256-GCM | FIPS 197 | 256-bit | Standard authenticated encryption |
| HKDF-SHA256 | RFC 5869 | N/A | Standard key derivation |

### Hybrid Mode

Hybrid mode (enabled by default) combines classical and post-quantum algorithms. This provides **defense-in-depth**: an attacker must break BOTH classical AND post-quantum algorithms to compromise security. If either algorithm family is later found to be weak, the other still provides protection.

## Responsible Disclosure

We follow a coordinated disclosure process:

1. Reporter contacts us privately
2. We acknowledge and begin investigation
3. We develop and test a fix
4. We release the fix
5. We publicly disclose the vulnerability (with credit to the reporter, if desired)
6. Bounty is paid

We will **never** take legal action against security researchers acting in good faith.

## Dependencies

This package depends on:

- `@noble/post-quantum` (MIT) — ML-KEM, ML-DSA implementations
- `@noble/hashes` (MIT) — Hash functions
- `@noble/curves` (MIT) — Elliptic curve operations

All are maintained by [Paul Miller](https://paulmillr.com) and have been independently audited.

## Contact

- **Security issues:** security@brivora.dev
- **General issues:** https://github.com/brivorai/crypto/issues
- **Website:** https://brivora.dev

---

*Brivora, LLC — Prove, Don't Trust.*
