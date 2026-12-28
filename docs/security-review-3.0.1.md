# AI-Assisted Static Security Review — `chatly-sdk` v3.0.1

- **Commit:** `323e926051e22336dc8a5272956aafed958c3ecf` (`v3.0.1`, PR #53)
- **Date:** December 2026
- **Reviewer:** Gemini (AI-assisted static source inspection)
- **Important Notice:** This is **not** an independent third-party human cryptographic audit and does not resolve issue #22. Do not rely on it as formal security certification.

## Scope Reviewed
Static review of `README.md`, `SECURITY.md`, `CHANGELOG.md`, PR #53 (`v3.0.1`) diff, and core modules under `src/crypto/`, `src/keystore/`, `src/chat/`, `src/storage/`, `src/transport/websocketClient.ts`, and `src/server/server.ts`. Compiled WASM binaries, `src/crypto/safetyNumber.ts`, `src/server/{redis,queue,cluster}.ts`, `package-lock.json` diff, and CI workflows were not audited line-by-line.

## Summary
Message contents and media payloads in v3.x use standard E2EE primitives (`vodozemac` Olm/Megolm and AES-256-GCM) with domain-separated key signatures, AAD binding, and envelope replay checks. `v3.0.1` adds important defenses against untrusted inputs from contacts and servers: path traversal guards in `LocalStorageProvider`, runtime validation of decrypted payloads/receipts, MIME downgrading and filename sanitization, `isMember` verification before accepting new Megolm group keys, and removal of `media.url` leakage.

## Known Limitations & Hardening Recommendations
- **Metadata is not encrypted:** Relay servers see routing IDs, timestamps, sizes, receipts, presence, and client IPs.
- **Trust model:** Contacts use TOFU until manually verified via safety numbers; group membership is server-controlled (#33).
- **Storage adapters:** Add key/prefix validation and server-side encryption (SSE) when using `S3StorageProvider`, and resolve symlinks (`fs.realpath`) in `LocalStorageProvider`.
- **Transport & proxy setup:** Terminate TLS (`wss://`), configure `clientAddress` behind reverse proxies, and supply `canSend` / `getGroupMembers` authorization hooks.
- **Legacy v2.x & XSS:** Keep `readLegacyMessages` disabled outside temporary migrations, and note that `IndexedDBKeyStore` does not protect against same-origin XSS.
