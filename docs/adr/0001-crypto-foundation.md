# ADR 0001: Adopt `vodozemac` (Olm / Megolm) as the v3.0 Crypto Foundation

- **Status:** Accepted (target: v3.0 / Phase 1)
- **Date:** 2026-12-05
- **Issue:** [#3](https://github.com/bharath-arch/chatly-sdk/issues/3) (Roadmap: [#24](https://github.com/bharath-arch/chatly-sdk/issues/24))
- **Affects:** Issues [#4](https://github.com/bharath-arch/chatly-sdk/issues/4), [#5](https://github.com/bharath-arch/chatly-sdk/issues/5), [#6](https://github.com/bharath-arch/chatly-sdk/issues/6), [#7](https://github.com/bharath-arch/chatly-sdk/issues/7), [#8](https://github.com/bharath-arch/chatly-sdk/issues/8), [#9](https://github.com/bharath-arch/chatly-sdk/issues/9), [#10](https://github.com/bharath-arch/chatly-sdk/issues/10), [#11](https://github.com/bharath-arch/chatly-sdk/issues/11), [#17](https://github.com/bharath-arch/chatly-sdk/issues/17), [#22](https://github.com/bharath-arch/chatly-sdk/issues/22)

---

## Context

In Chatly 2.x (beta), the cryptography layer in `src/crypto/` has fundamental design and portability gaps documented in [`SECURITY.md`](../../SECURITY.md):

1. **No forward secrecy or post-compromise security:** [`src/crypto/e2e.ts`](https://github.com/bharath-arch/chatly-sdk/blob/d93ab943459378d40e9ed7d9f740df62c0d39019/src/crypto/e2e.ts) derives a single static AES-256-GCM key per user pair using ECDH P-256 + PBKDF2 (with a deterministic salt computed from the two public keys), and keeps a legacy path (`deriveLegacySharedSecret`) that uses the raw ECDH output directly.
2. **Broken group confidentiality:** [`src/crypto/group.ts`](https://github.com/bharath-arch/chatly-sdk/blob/d93ab943459378d40e9ed7d9f740df62c0d39019/src/crypto/group.ts) derives the group key deterministically from `groupId` using PBKDF2, allowing anyone who knows the group ID (including the server) to decrypt group messages.
3. **Private keys exposed to stores:** [`src/models/user.ts`](../../src/models/user.ts) includes `privateKey` on `User` and persists it through `UserStoreAdapter`.
4. **No message context binding or key verification:** Ciphertexts do not bind sender, recipient/group, or message ID as AAD, and there is no contact verification flow.
5. **Node-only runtime:** `src/crypto/` imports Node's built-in `crypto` module (`createECDH`, `createCipheriv`, `pbkdf2Sync`), preventing execution in browsers and mobile JS runtimes.

All of Phase 1 ([#4](https://github.com/bharath-arch/chatly-sdk/issues/4)–[#10](https://github.com/bharath-arch/chatly-sdk/issues/10)) depends on deciding whether to build v3.0 on an audited cryptographic protocol implementation or continue extending custom primitives.

---

## Decision

Adopt **[`vodozemac`](https://github.com/matrix-org/vodozemac)** (Matrix's pure-Rust implementation of the **Olm** and **Megolm** cryptographic ratchets, licensed under **Apache-2.0**) as Chatly v3.0's cryptographic foundation.

### Scope and packaging strategy

1. **1:1 and Group Messaging (Olm + Megolm):**
   - **1:1 sessions (`ChatSession`):** Use Olm (Double Ratchet over Curve25519/Ed25519 + prekeys) for asynchronous session setup, per-message forward secrecy, and post-compromise security across DH ratchet steps.
   - **Group sessions (`GroupSession`):** Use Megolm outbound/inbound group sessions. Session keys are shared over encrypted 1:1 Olm channels only with current group members. Because Megolm provides forward secrecy within a session (via its hash ratchet) **but not post-compromise security**, a compromised session key exposes future messages until a new session starts. Outbound Megolm sessions must therefore rotate on **both** membership changes (join/leave/device removal) **and** periodic thresholds (maximum message count or session age, plus immediate rotation on suspected compromise).
   - **Message context binding:** Olm and Megolm authenticate the ratchet ciphertext, not arbitrary unencrypted envelope headers. Every v3.0 encrypted payload must embed sender ID, recipient/group ID, message ID, timestamp, and protocol version inside the encrypted payload, and recipients must reject messages whose decrypted context does not match the outer transport envelope.
   - **Key verification:** Use `vodozemac`'s SAS (Short Authentication String) implementation alongside Ed25519 identity key fingerprints.

2. **Target runtimes (WASM + native Rust bindings):**
   - **Node.js and Browsers:** Run `vodozemac` compiled to WebAssembly. Note that `matrix-org/vodozemac` is published on crates.io as a Rust crate rather than a standalone official npm package (Matrix's official npm WASM package is `@matrix-org/matrix-sdk-crypto-wasm`, which wraps the broader `OlmMachine`). During Phase 1 implementation, keep `vodozemac` behind an internal Chatly crypto module boundary using either a minimal `wasm-bindgen` wrapper over the `vodozemac` crate (preferred to avoid coupling Chatly to Matrix homeserver concepts) or `@matrix-org/matrix-sdk-crypto-wasm` if its `OlmMachine` lifecycle fits cleanly. Browser portability also requires decoupling Node-only exports (`src/storage/localStorage.ts` using `node:fs`/`node:path`) from the root package entry point (`src/index.ts`) and updating browser-only/Node-only utility assumptions (such as `src/utils/mediaUtils.ts`).
   - **Mobile (React Native / native iOS & Android):** Because Hermes/JSC does not run browser WASM out of the box, mobile support will bind the same Rust `vodozemac` crate natively (e.g., via UniFFI / React Native TurboModules) or run the WASM binary through a mobile Wasm runtime, preserving identical keys and wire format across Node, Web, and Mobile.

3. **Media attachments ([#10](https://github.com/bharath-arch/chatly-sdk/issues/10)):**
   - Encrypt attachment bytes with a fresh CSPRNG 256-bit key and 96-bit IV using WebCrypto (`crypto.subtle` AES-256-GCM) so large files do not pass through Olm/Megolm ratchet buffers, binding sender ID, recipient/group ID, attachment/message ID, and protocol version as AES-GCM AAD.
   - Send the attachment decryption key, IV, SHA-256 ciphertext hash, original filename, and MIME type inside the Olm/Megolm-encrypted message payload, and upload only opaque random storage keys.

4. **License compatibility:**
   - `vodozemac` is Apache-2.0, which is compatible with `chatly-sdk`'s MIT license (unlike AGPL-3.0).

---

## Alternatives Considered

1. **`libsignal` (`@signalapp/libsignal-client`)**
   - *Rejected:* Licensed under AGPL-3.0, which is incompatible with distributing `chatly-sdk` as an MIT-licensed SDK.

2. **MLS (RFC 9420)**
   - *Rejected for v3.0:* Better suited to very large groups, but the TypeScript/JS ecosystem is still immature and requires tighter server-side delivery-service/tree-ordering state than Chatly's pluggable transport model currently provides.

3. **Hand-written protocol over WebCrypto / `@noble/curves` + `@noble/ciphers`**
   - *Rejected as the primary E2EE foundation:* Pure JS/WebCrypto runs everywhere (including React Native) without WASM or native bridges, and fixes basic issues like HKDF and random group keys. However, designing and maintaining a custom Double Ratchet, prekey protocol, group re-keying, and SAS verification without a dedicated external audit carries high cryptographic risk and blocks credible E2EE claims.

---

## Consequences

### Impact on Roadmap Issues

| Issue | Effect of adopting `vodozemac` |
|---|---|
| [#5](https://github.com/bharath-arch/chatly-sdk/issues/5) Private keys on device | `vodozemac` account state (identity keys + one-time keys + sessions) is pickled/stored strictly on-device via a client keystore; `UserStoreAdapter` and server schemas must hold public keys only. |
| [#4](https://github.com/bharath-arch/chatly-sdk/issues/4) Group key derivation | `deriveGroupKey(groupId)` in `src/crypto/group.ts` is removed and replaced with Megolm outbound/inbound group sessions + rotation on member join/leave and periodic age/message-count thresholds. |
| [#6](https://github.com/bharath-arch/chatly-sdk/issues/6) HKDF instead of PBKDF2 | `deriveSharedSecret` PBKDF2 key derivation in `src/crypto/e2e.ts` is replaced by Olm (which handles its own HKDF/HMAC-SHA256 ratchet internally). Any non-Olm KDF needs use WebCrypto HKDF. |
| [#7](https://github.com/bharath-arch/chatly-sdk/issues/7) Remove `deriveLegacySharedSecret` | Removed in v3.0 with no downgrade path. |
| [#8](https://github.com/bharath-arch/chatly-sdk/issues/8) 1:1 sessions & AAD | `ChatSession` moves to Olm sessions with prekey endpoints ([#17](https://github.com/bharath-arch/chatly-sdk/issues/17)); sender, recipient/group, message ID, and version are authenticated inside the encrypted payload and verified against the envelope on decryption. |
| [#9](https://github.com/bharath-arch/chatly-sdk/issues/9) Key verification | Implemented via `vodozemac` SAS verification and identity key fingerprints. |
| [#10](https://github.com/bharath-arch/chatly-sdk/issues/10) Client-side media encryption | WebCrypto AES-256-GCM per-file CSPRNG key + AAD + encrypted metadata inside Olm/Megolm payloads. |
| [#11](https://github.com/bharath-arch/chatly-sdk/issues/11) Remove Node `crypto` | Node `crypto` imports in `src/crypto/` are replaced by WASM `vodozemac` + WebCrypto (`crypto.subtle` / `crypto.getRandomValues`), and Node-only `localStorage.ts` (`node:fs`/`node:path`) is decoupled from the browser entry point. |
| [#22](https://github.com/bharath-arch/chatly-sdk/issues/22) External security review | Using an independently audited crypto primitive (`vodozemac`) shrinks the custom security surface, though Chatly's key-management, storage, and transport glue must still undergo external review before dropping the beta warning. |

### Trade-offs & Risks
- **Breaking change:** v3.0 wire format and client state are incompatible with v2.x static keys; requires a v2 → v3 migration note ([#23](https://github.com/bharath-arch/chatly-sdk/issues/23)).
- **Build & bundler complexity:** Shipping WASM cleanly across Node ESM/CJS and browser bundlers ([#12](https://github.com/bharath-arch/chatly-sdk/issues/12)) requires explicit async initialization and careful bundler configuration.
- **Mobile overhead:** React Native support will require a native Rust bridge or Wasm runtime rather than pure JS execution.

---

## Implementation notes

- **2026-12-22:** Node's `crypto` is gone from everything but the Node-only key store. The 2.x reader ([`src/crypto/legacy.ts`](../../src/crypto/legacy.ts)) uses WebCrypto, and is tested with messages recorded from the 2.x code. The WebAssembly module is embedded as base64, so that no bundler needs configuring. React Native is still open.

- **2026-12-31:** For React Native, [`crates/chatly-crypto-native`](../../crates/chatly-crypto-native/) binds the same version of `vodozemac` with UniFFI, and [`packages/react-native`](../../packages/react-native/) passes it to the SDK through `setNativeCrypto()`. Hermes announced WebAssembly in February 2026 as a preview, so it is not used.

- **2026-12-22:** The `wasm-bindgen` wrapper is in [`crates/chatly-crypto-wasm`](../../crates/chatly-crypto-wasm/), behind [`src/crypto/vodozemac/index.ts`](../../src/crypto/vodozemac/index.ts).
  - **Protocol version 1** for Olm and Megolm. It truncates message MACs to 8 bytes; version 2 does not, but vodozemac still marks it experimental.
  - **vodozemac's encrypted pickles are not used.** They derive the IV from the pickle key, so saving twice under one key repeats it, and they truncate the MAC. State is exported unencrypted for the on-device key store to encrypt with AES-256-GCM and a fresh IV.
  - **Published keys are signed** by the account's Ed25519 key, each over its kind, user ID and identity key. Private halves are saved before upload, and a key is never uploaded twice. The fallback key rotates weekly.
  - **The binary is embedded as base64** and committed, so bundlers need no configuration and contributors need no Rust toolchain. It adds about 220 KB gzipped once sessions import it.
  - **1:1 messages** carry the format marker `chatly3.<type>.` inside `ciphertext`, because custom message stores may drop new fields. The payload repeats the envelope, and a mismatch is rejected.
  - **Decrypted messages are kept in the key store**, because Olm deletes each message key after use.
  - **Contacts are trusted on first use**, and a changed identity is an error until the user accepts it. Verification is [#9](https://github.com/bharath-arch/chatly-sdk/issues/9).
  - **Group keys travel inside group messages**, encrypted for each member with Olm, so no extra channel is needed. They are repeated until a message is known to be sent; after that, messages name the one that has them. The first message is therefore large, at roughly 1.5 KB per member.
  - **Sending to a group stops** if a member has no keys or an identity nobody accepted. Leaving that member out silently would mislead the sender.
