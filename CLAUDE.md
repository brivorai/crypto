# @brivora/crypto — Builder Context

> Post-quantum cryptography in 3 lines of TypeScript. Ships FIRST.

---

## READ FIRST

Before starting any session, read:
1. This file (CLAUDE.md)
2. `D:\brivora\Reference\CLAUDE_MEMORY.md` — full project context, strategy, decisions
3. `D:\brivora\Products\Crypto\Overview.md` — product spec

## What You Are Building

`@brivora/crypto` — An opinionated, batteries-included post-quantum cryptography library for JavaScript/TypeScript. The "Stripe for PQC."

**One command:** `npm install @brivora/crypto`
**Three lines:**
```typescript
import { crypto } from '@brivora/crypto';
const keys = await crypto.createIdentity();
const signed = await crypto.sign(data, keys.privateKey);
```

## Technical Spec

### Core Dependencies
- `@noble/post-quantum` — ML-KEM, ML-DSA (audited, performant)
- `@noble/hashes` — SHA-3, SHAKE, classical hashes
- `@noble/curves` — Ed25519, X25519 (for hybrid mode)
- Pure TypeScript. No native modules. No WASM. Works everywhere (Node, Deno, Bun, browsers).

### Algorithms (NIST FIPS, finalized August 2024)
- **ML-KEM-768** (FIPS 203) — Key encapsulation. Default for encryption.
- **ML-DSA-65** (FIPS 204) — Digital signatures. Default for signing.
- **SLH-DSA-128f** (FIPS 205) — Hash-based signatures (stateless fallback).
- **X25519** + **Ed25519** — Classical crypto for hybrid mode.

### Hybrid Mode (Default)
All operations use classical + PQC by default. Defense-in-depth.
- Encrypt: X25519 + ML-KEM-768 (both must be broken to decrypt)
- Sign: Ed25519 + ML-DSA-65 (both signatures required)
- Can be toggled: `{ hybrid: false }` for PQC-only

### API Surface

```typescript
// === Identity ===
crypto.createIdentity(options?) -> { publicKey, privateKey, fingerprint, algorithm }
crypto.importKey(serialized) -> Key
crypto.exportKey(key, format?) -> serialized

// === Encryption ===
crypto.encrypt(data, recipientPublicKey, options?) -> EncryptedPayload
crypto.decrypt(encrypted, privateKey) -> data

// === Signing ===
crypto.sign(data, privateKey, options?) -> SignedPayload
crypto.verify(signed, publicKey) -> { valid: boolean, data }

// === Key Management ===
crypto.rotateKeys(oldKey, newKey?) -> { newKey, migration }
crypto.deriveKey(masterKey, context) -> DerivedKey

// === Migration ===
crypto.upgradeKey(existingEd25519Key) -> HybridKey

// === Utilities ===
crypto.hash(data, algorithm?) -> hash
crypto.randomBytes(length) -> Uint8Array
crypto.fingerprint(publicKey) -> string
```

### Payload Format (self-describing)

```typescript
interface EncryptedPayload {
  version: 1;
  algorithm: 'hybrid-pqc-v1' | 'ml-kem-768' | 'x25519';
  classical?: Uint8Array;  // X25519 ciphertext (hybrid)
  pqc: Uint8Array;         // ML-KEM ciphertext
  nonce: Uint8Array;
  ciphertext: Uint8Array;  // AES-256-GCM encrypted data
  tag: Uint8Array;         // Authentication tag
}

interface SignedPayload {
  version: 1;
  algorithm: 'hybrid-pqc-v1' | 'ml-dsa-65' | 'ed25519';
  data: Uint8Array;
  classical?: Uint8Array;  // Ed25519 signature (hybrid)
  pqc: Uint8Array;         // ML-DSA signature
  publicKey: Uint8Array;   // Signer's public key
}

interface Identity {
  publicKey: {
    classical: Uint8Array;  // Ed25519
    pqc: Uint8Array;        // ML-DSA + ML-KEM
  };
  privateKey: {
    classical: Uint8Array;
    pqc: Uint8Array;
  };
  fingerprint: string;      // SHA-256 of combined public keys
  algorithm: 'hybrid-pqc-v1';
  createdAt: string;        // ISO-8601
}
```

### Project Structure

```
@brivora/crypto/
├── src/
│   ├── index.ts           # Public API (re-exports)
│   ├── crypto.ts          # Main crypto facade
│   ├── identity.ts        # Key generation, import/export
│   ├── encrypt.ts         # Hybrid encryption
│   ├── sign.ts            # Hybrid signatures
│   ├── keys.ts            # Key management, rotation, derivation
│   ├── migrate.ts         # Key upgrade utilities
│   ├── hash.ts            # Hashing utilities
│   ├── utils.ts           # Shared utilities, random bytes
│   └── types.ts           # TypeScript type definitions
├── tests/
│   ├── identity.test.ts
│   ├── encrypt.test.ts
│   ├── sign.test.ts
│   ├── keys.test.ts
│   ├── migrate.test.ts
│   └── integration.test.ts
├── package.json
├── tsconfig.json
├── vitest.config.ts
├── README.md
├── LICENSE                # AGPL-3.0
└── CLAUDE.md              # This file
```

### Build & Test

- **Runtime:** Node.js 20+ (LTS), also supports Deno, Bun, browsers
- **Build:** TypeScript → ESM + CJS dual output (tsup or unbuild)
- **Test:** Vitest
- **Lint:** Biome (fast, opinionated)
- **Package manager:** pnpm

### Quality Bar

- 100% test coverage on crypto operations (non-negotiable for a crypto library)
- Every function has JSDoc with examples
- README with "3 lines" quick start front and center
- Benchmarks vs @noble/post-quantum raw (show the DX improvement, not perf overhead)
- SECURITY.md with responsible disclosure process

## Non-Functional Requirements

- **Zero telemetry.** No analytics. No phone home. No error reporting.
- **No network calls.** Everything runs locally. Pure computation.
- **Deterministic.** Same inputs = same outputs (except key generation which uses CSPRNG).
- **Side-channel aware.** Use constant-time comparisons. Don't leak through timing.
- **Bundle size matters.** Tree-shakeable. Don't import ML-KEM if you only need signing.

## What NOT to Build

- Key server / key directory (that's @brivora/identity, comes later)
- Network transport (that's @brivora/sync, comes later)
- Governance integration (that's @brivora/verify, comes later)
- CLI tool (that's @brivora/cli, comes later)

Keep this package PURE crypto. Zero domain knowledge. Zero opinions about what the keys are used for.

## Naming & Branding

- Package name: `@brivora/crypto`
- License: AGPL-3.0-or-later
- Author: Brivora, LLC
- Repository: github.com/brivorai/crypto (when published)

## Ship Criteria (Week 3)

- [ ] All API surface implemented with tests
- [ ] README with 3-line quick start
- [ ] npm publish ready (package.json, tsconfig, build script)
- [ ] Benchmarks documented
- [ ] SECURITY.md written
- [ ] Show HN post drafted

## Context Links

- **Brivora vault:** `D:\brivora\`
- **Brivora memory:** `D:\brivora\Reference\CLAUDE_MEMORY.md`
- **Product spec:** `D:\brivora\Products\Crypto\Overview.md`
- **Existing substrate codebase:** `C:\Users\Oscar\Desktop\local_ai_os\` (reference only — don't modify)
- **Strategic workspace:** `D:\opus4.6\` (reference only)

---

*Builder context for @brivora/crypto | Updated 2026-02-13*
