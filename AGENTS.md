# Chatly SDK: Guide for AI Coding Agents (`AGENTS.md`)

Context and rules for AI coding agents (Cursor, GitHub Copilot, Codex, Windsurf, Antigravity) working in **chatly-sdk** (`bharath-arch/chatly-sdk`).

---

## 1. What this repo is

**Chatly** is a TypeScript chat SDK published to npm as [`chatly-sdk`](https://www.npmjs.com/package/chatly-sdk). It provides 1:1 and group messaging with client-side encryption, media attachments, a message queue with retry, WebSocket transport with reconnection, and pluggable storage adapters.

**Status: 3.x is current. 2.x is not safe.** 2.x has known security gaps (in released 2.x versions, group keys derived from the group ID and private keys persisted through the user store; in 2.x, no connection auth or server). They are tracked in the [roadmap issue #24](https://github.com/bharath-arch/chatly-sdk/issues/24) and the threat model in [`SECURITY.md`](SECURITY.md). 3.0 may be described as end-to-end encrypted, always together with the fact that no third party has audited it. Never call it "production-ready" or "audited" until [#22](https://github.com/bharath-arch/chatly-sdk/issues/22) is done.

### Tech stack
- **Language**: TypeScript 5.9, `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes` ([`tsconfig.json`](tsconfig.json))
- **Module format**: the source is ESM (`"type": "module"`, `module: nodenext`), and is built as ESM, CommonJS and one browser file ([`tsup.config.ts`](tsup.config.ts)). Relative imports use the `.js` extension.
- **Runtime**: Node.js 22 or newer, Chrome and Firefox. Everything reachable from [`src/index.ts`](src/index.ts) must run in browsers: use `crypto.subtle` and `Uint8Array`, not Node's `crypto` or `Buffer` (lint checks this). Node-only code belongs in [`src/node.ts`](src/node.ts), AWS code in [`src/s3.ts`](src/s3.ts), and the server in [`src/server/`](src/server/).
- **Crypto**: Olm (1:1) and Megolm (groups) via vodozemac; AES-256-GCM for media; ECDH P-256 only to read 2.x messages (`legacy.ts`) ([`src/crypto/`](src/crypto/))
- **Build**: `tsup` → `dist/` (ESM + `.d.ts`)
- **Tests**: Jest + `ts-jest` ([`jest.config.cjs`](jest.config.cjs), [`tsconfig.test.json`](tsconfig.test.json)), 70% coverage threshold
- **Runtime dependencies**: `@aws-sdk/client-s3` (media storage), `buffer`, `events`

---

## 2. Repository structure

```text
chatly-sdk/
├── src/
│   ├── index.ts              # ChatSDK class: the public entry point
│   ├── node.ts, s3.ts        # Entry points for Node-only and AWS code
│   ├── constants.ts          # Enums and defaults
│   ├── calls/                # Audio and video calls, in development (docs/adr/0002-calls.md)
│   ├── chat/                 # ChatSession (1:1), GroupSession, outbox, receipts, group members
│   ├── crypto/               # Messengers, keys, safety numbers, media; legacy.ts reads 2.x messages
│   │   └── vodozemac/        # Internal boundary around Olm/Megolm (index.ts); generated/ is build output
│   ├── features/             # groups.ts, imageSharing.ts, readReceipts.ts (empty placeholders)
│   ├── keystore/             # KeyStore interface + memory, encrypted file, IndexedDB (private keys)
│   ├── models/               # UserProfile, LocalIdentity, Message, Group, MediaAttachment, ImageMessage, ReadReceipt
│   ├── server/               # chatly-sdk/server: the WebSocket relay server (Node only), and redis.ts
│   ├── storage/              # Media storage providers: S3, local
│   ├── stores/               # Store adapter interfaces (adapters.ts) + in-memory implementations
│   ├── transport/            # Transport interface, WebSocket client, in-memory transport
│   └── utils/                # errors, logger, validation, mediaUtils
├── test/                     # Jest tests (*.test.ts)
├── examples/                 # Runnable examples (01-basic-chat … 08-customer-support)
├── docs/
│   ├── adr/                  # Architecture Decision Records
│   └── agents/               # Guides for AI agents (see section 7)
├── crates/chatly-crypto-wasm/ # Rust bindings to vodozemac, compiled to WebAssembly
├── crates/chatly-audio-wasm/  # Noise removal in Rust, for an audio worklet
├── crates/chatly-crypto-native/ # The same bindings for iOS and Android
├── packages/react-native/    # chatly-sdk-react-native, in progress; has its own tests and CI
├── scripts/                  # build-wasm.mjs, check-packages.mjs, check-browsers.mjs, check-release.mjs
├── dist/                     # Build output (not committed)
├── AGENTS.md                 # This file
├── SECURITY.md               # Vulnerability reporting + threat model
├── CHANGELOG.md              # Update it with every change that users notice
├── CONTRIBUTING.md           # Human contributor guide
└── IMPROVEMENTS.md           # 2.x feature notes
```

---

## 3. Commands

Run from the repo root.

| Command | Purpose |
| :--- | :--- |
| `npm ci` | Install exact dependencies from `package-lock.json` |
| `npm run typecheck` | Type-check |
| `npm run lint` | Lint with ESLint ([`eslint.config.js`](eslint.config.js)) |
| `npm test` | Run the Jest suite. Needs `redis-server`, or `REDIS_URL` |
| `npm run test:coverage` | Run tests with coverage (70% threshold on all metrics) |
| `npm run docs` | Regenerate [`docs/api`](docs/api/README.md) after changing anything public |
| `npm run docs:check` | Check that examples in the docs compile, links work and `docs/api` is current. Build first. |
| `npm run build` | Build `dist/` with tsup |
| `npm run build:wasm` | Rebuild the vodozemac bindings. Only after changing [`crates/chatly-crypto-wasm`](crates/chatly-crypto-wasm/); needs Rust (see its README). `npm run build:wasm audio` does the same for [`crates/chatly-audio-wasm`](crates/chatly-audio-wasm/), whose tests run with `cargo test --release` |

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs these on every pull request (except `build:wasm`), installs the packed package (`node scripts/check-packages.mjs`, after building), chats and calls in Chrome and Firefox (`node scripts/check-browsers.mjs`, `node scripts/check-calls.mjs`, `node scripts/check-effects.mjs`, `node scripts/check-recording.mjs`, `node scripts/check-group-calls.mjs` with a LiveKit server), and checks for known vulnerabilities. [`react-native.yml`](.github/workflows/react-native.yml) runs all tests on the native encryption, and tests it on an Android emulator and an iOS simulator. Actions are pinned to commits; keep it that way.

---

## 4. Security and crypto guardrails

This is a security library. Read [`docs/agents/crypto-security-guide.md`](docs/agents/crypto-security-guide.md) before touching `src/crypto/`, `src/chat/`, `src/models/user.ts`, `src/stores/`, `src/storage/`, `src/transport/`, or anything that handles keys, ciphertext, or message content.

The short version:

1. **Never hand-roll new crypto primitives.** Use the WebCrypto primitives or [`vodozemac`](docs/adr/0001-crypto-foundation.md) (Olm/Megolm, decided in [#3](https://github.com/bharath-arch/chatly-sdk/issues/3)).
2. **Private keys never leave the device.** They live only in a `KeyStore` ([`src/keystore/`](src/keystore/)). Never pass a `LocalIdentity` to a store adapter or transport, and never log one.
3. **Keys come from randomness or a proper key agreement**, never from identifiers, usernames, or other public values ([#4](https://github.com/bharath-arch/chatly-sdk/issues/4)).
4. **Use HKDF for key derivation from shared secrets**, not PBKDF2, and never use a raw shared secret as a key ([#6](https://github.com/bharath-arch/chatly-sdk/issues/6), [#7](https://github.com/bharath-arch/chatly-sdk/issues/7)).
5. **Fresh random IV for every AES-GCM encryption.** Never reuse an IV with the same key.
6. **Fail closed.** Decryption or verification failures throw; never fall back to plaintext or a weaker scheme.
7. **Never log** keys, shared secrets, plaintext, decrypted captions, or media data. Log IDs and booleans only.
8. **Never commit secrets** (`.env`, AWS credentials, real keys) or real user data.
9. **Keep docs honest.** If a change affects what is or is not protected, update the threat model in [`SECURITY.md`](SECURITY.md) in the same PR.

---

## 5. Engineering rules

### A. Public API and versioning
- The public API is everything exported from [`src/index.ts`](src/index.ts) plus the store, transport and storage adapter interfaces that integrators implement.
- Any change to an exported type, method signature, event name/payload, adapter interface, or stored data shape is a **breaking change**. Breaking changes go into the next major version (v3.0 is in progress), use a `!` in the commit type, and need a migration note.
- Follow semver: patch = fix, minor = backwards-compatible feature, major = breaking.

### B. Code style
- Strict TypeScript; no `any` in new code unless it is unavoidable and commented.
- Relative imports end in `.js` (ESM + `nodenext`).
- Throw the error classes from [`src/utils/errors.ts`](src/utils/errors.ts); validate input with [`src/utils/validation.ts`](src/utils/validation.ts).
- Log through [`src/utils/logger.ts`](src/utils/logger.ts), never `console.*` in `src/`.
- Keep `README.md` and the examples in step with API changes.

### C. Testing policy
- Every new feature and every bug fix ships with tests in [`test/`](test/).
- A bug fix includes a regression test that fails before the fix and passes after it.
- Crypto changes need tests for: round-trip, tampered ciphertext / IV / tag is rejected, wrong key is rejected, and (when relevant) that two encryptions of the same plaintext differ.
- Tests must prove behaviour, not shape: a test that would still pass if the feature were deleted does not count.

### D. Pre-push checks (mandatory before `git push`)
Run from the repo root and get zero errors:

```bash
npm run typecheck
npm run lint
npm test
npm run build
```

If a check cannot run (for example, dependencies not installed), say so; do not report it as passed.

### E. Pre-push self-review (mandatory before `git push`)
CI runs the checks, but nobody reviews the code there. The agent that did the work reviews its own branch before every push, after 5.D passes:

1. Diff against the base branch (`git fetch origin && git diff origin/<base>...HEAD`) and read the **full current contents** of every changed file, not just the hunks.
2. Work through every applicable item in [`docs/agents/review-checklist.md`](docs/agents/review-checklist.md).
3. Report findings ranked P0–P3 with `file:line` and the failing scenario. **Any P0/P1 blocks the push** until fixed.
4. Tell the user the verdict (`READY TO PUSH` / `BLOCKED`) with the check results, and confirm with the user before running `git push`.

### F. Security tests
These protect what the SDK promises. Do not weaken them to make a change pass:

| Test | What it shows |
| :--- | :--- |
| [`test/interop.test.ts`](test/interop.test.ts) | Our encryption and libolm, written by others, understand each other |
| [`test/vectors.test.ts`](test/vectors.test.ts) | Messages and device state recorded earlier stay readable. If the format changes on purpose, add a second recording. |
| [`test/fuzz.test.ts`](test/fuzz.test.ts) | Broken input fails cleanly. `FUZZ_RUNS=5000 npx jest fuzz` tries more; CI does so weekly. |
| [`test/server/secrecy.test.ts`](test/server/secrecy.test.ts) | No text, file detail or private key leaves a device |

---

## 6. Git workflow

- **Default branch**: `main` (the branch PRs target). Until December 2026 it was called `2.0.0`.
- **Issues**: work is tracked in [GitHub issues](https://github.com/bharath-arch/chatly-sdk/issues); the roadmap is [#24](https://github.com/bharath-arch/chatly-sdk/issues/24), and [#78](https://github.com/bharath-arch/chatly-sdk/issues/78) for calls.
- **Branch naming**: `<type>/<issue-number>-<short-kebab-description>`, e.g. `fix/4-random-group-keys`, `docs/2-security-policy`.
- **Commits**: [Conventional Commits](https://www.conventionalcommits.org/), `<type>(<scope>): <imperative summary>`, e.g. `fix(crypto): derive 1:1 keys with HKDF`. Scopes: `crypto`, `chat`, `transport`, `stores`, `storage`, `models`, `server`, `sdk`, `examples`, `docs`. Use `Closes #<n>` in the body when a commit finishes an issue.
- **PR size**: keep PRs under about 25 changed files and focused on one issue.
- **PR body**: follow [`docs/agents/pr-body-guide.md`](docs/agents/pr-body-guide.md).
- Never push, force-push, publish to npm, or change repo settings without the user's confirmation.

---

## 7. Key documentation

- **Crypto foundation ADR (`vodozemac`)**: [`docs/adr/0001-crypto-foundation.md`](docs/adr/0001-crypto-foundation.md)
- **Calls ADR**: [`docs/adr/0002-calls.md`](docs/adr/0002-calls.md)
- **Crypto and security guide for agents**: [`docs/agents/crypto-security-guide.md`](docs/agents/crypto-security-guide.md)
- **Pre-push review checklist**: [`docs/agents/review-checklist.md`](docs/agents/review-checklist.md)
- **PR body standard**: [`docs/agents/pr-body-guide.md`](docs/agents/pr-body-guide.md)
- **Security policy and threat model**: [`SECURITY.md`](SECURITY.md)
- **Contributor guide**: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **Roadmap**: [issue #24](https://github.com/bharath-arch/chatly-sdk/issues/24)
