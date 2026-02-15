# Changelog

All notable changes to `@brivora/crypto` will be documented in this file.

This project adheres to [Semantic Versioning](https://semver.org/).

---

## [0.1.0] — 2026-02-14

### Added

- **Hybrid encryption**: ML-KEM-768 + X25519 with AES-256-GCM symmetric layer
- **Hybrid signatures**: ML-DSA-65 + Ed25519 dual signing and verification
- **Hash-based signatures**: SLH-DSA-128f for stateless post-quantum signing
- **Identity management**: `createIdentity()` with fingerprinting and key export/import
- **Key rotation**: `rotateKeys()` with automatic re-encryption support
- **Key derivation**: `deriveKey()` via HKDF-SHA256
- **Migration utilities**: `upgradeKey()` for Ed25519 to hybrid migration
- **Cryptographic utilities**: `hash()` (SHA-3-256), `fingerprint()`, `randomBytes()`, `constantTimeEqual()`
- Self-describing versioned payloads for all encrypted and signed data
- Full TypeScript type definitions with strict mode
- Dual ESM + CommonJS output with source maps
- 124 tests across 8 test files
- 98.83% line coverage, 100% function coverage
- Benchmarks: 1.2-1.5x overhead vs raw @noble for 50+ lines to 3 lines DX improvement

### Dependencies

- `@noble/post-quantum` ^0.5.4 (audited)
- `@noble/hashes` ^2.0.1 (audited)
- `@noble/curves` ^2.0.1 (audited)

### Security

- All cryptographic primitives from audited @noble libraries
- No custom cryptographic implementations
- Constant-time comparison for sensitive operations
- CSPRNG via OS-level `crypto.getRandomValues()`
- No telemetry, no network calls, no data collection
