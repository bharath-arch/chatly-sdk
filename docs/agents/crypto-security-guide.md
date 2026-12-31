# Crypto and Security Guide for AI Agents (`docs/agents/crypto-security-guide.md`)

How AI coding agents should change anything in **chatly-sdk** that touches keys, ciphertext, message content, storage, or transport. Read this together with the threat model in [`SECURITY.md`](../../SECURITY.md).

---

## 1. Where things live

| Area | Files | Notes |
| :--- | :--- | :--- |
| 1:1 messages | [`src/crypto/olmMessenger.ts`](../../src/crypto/olmMessenger.ts) | Olm sessions, envelope binding, contact identities and the on-device copy of messages. |
| Call signals | [`src/calls/signals.ts`](../../src/calls/signals.ts), [`src/crypto/olmMessenger.ts`](../../src/crypto/olmMessenger.ts) | One Olm session per call, apart from the chat. Never put signals in the session of the chat: messages that wait would become unreadable ([ADR 0002](../adr/0002-calls.md)). |
| Group call keys | [`src/calls/groupKeys.ts`](../../src/calls/groupKeys.ts), [`src/calls/groupCall.ts`](../../src/calls/groupCall.ts) | One random key per person, replaced whenever someone comes or goes. Only `callMembers()` and, for guests, `CallPeople` decide who gets it, never the media server. |
| Guests in group calls | [`src/calls/callPeople.ts`](../../src/calls/callPeople.ts) | Only a member of the group can introduce a guest, over Olm and with their identity key. A key is sent to, and accepted from, that identity only. |
| Group call messages | [`src/calls/groupData.ts`](../../src/calls/groupData.ts) | AES-256-GCM with a key derived from the call key with HKDF. The sender and the group are authenticated, and numbers stop replays. |
| Group call media | [`src/calls/livekit/`](../../src/calls/livekit/) | LiveKit encrypts frames in a worker. [`alwaysEncrypted.ts`](../../src/calls/livekit/alwaysEncrypted.ts) stops the media server from declaring media unencrypted, and [`guardedPeerConnection.ts`](../../src/calls/livekit/guardedPeerConnection.ts) lets nothing pass before the encryption is connected. After updating `livekit-client`, read its worker again, and run `node scripts/build-notices.mjs`. |
| Media | [`src/crypto/mediaCipher.ts`](../../src/crypto/mediaCipher.ts) | A new AES-256-GCM key per file, sent inside the message. |
| 2.x messages | [`src/crypto/legacy.ts`](../../src/crypto/legacy.ts) | Static keys. Only to read 2.x messages when `readLegacyMessages` is set; never encrypt with them. |
| Group messages | [`src/crypto/groupMessenger.ts`](../../src/crypto/groupMessenger.ts) | Megolm: a random key per sender, shared over Olm, replaced when members change. |
| Shared message format | [`src/crypto/messagePayload.ts`](../../src/crypto/messagePayload.ts) | The encrypted payload, and the check that it matches its envelope. |
| Olm / Megolm | [`src/crypto/vodozemac/index.ts`](../../src/crypto/vodozemac/index.ts) | The only file that may import `generated/`. |
| Published encryption keys | [`src/crypto/deviceKeyManager.ts`](../../src/crypto/deviceKeyManager.ts) | Uploads signed public keys to a `KeyDirectoryAdapter`; checks every key it claims. `ServerKeyDirectory` reaches the one in `src/server/keys.ts`. |
| Identity keys | [`src/crypto/keys.ts`](../../src/crypto/keys.ts) | |
| Sessions | [`src/chat/ChatSession.ts`](../../src/chat/ChatSession.ts), [`src/chat/GroupSession.ts`](../../src/chat/GroupSession.ts) | Encrypt/decrypt text and media. |
| User model | [`src/models/user.ts`](../../src/models/user.ts) | `UserProfile` is public; `LocalIdentity` holds the private key. |
| Private key storage | [`src/keystore/`](../../src/keystore/) | The only place private keys are stored; on the user's device. |
| Store interfaces | [`src/stores/adapters.ts`](../../src/stores/adapters.ts) | Implemented by integrators (e.g. Postgres example). |
| Media storage | [`src/storage/`](../../src/storage/) | S3 / local; receives ciphertext. |
| Transport | [`src/transport/`](../../src/transport/) | WebSocket client; signs in with a token in the first frame. |
| Server | [`src/server/`](../../src/server/) | Relays ciphertext. Checks the token, the sender and group membership. Its protocol and the client must change together. |

The `#n` references are GitHub issues; the roadmap is [#24](https://github.com/bharath-arch/chatly-sdk/issues/24).

---

## 2. Rules

### A. Keys
- **Private keys never leave the device.** Do not send them over the transport, pass them to a store adapter, put them in an example schema, or log them. They belong only in a `KeyStore`.
- **Keys come from a CSPRNG or a key agreement.** Never derive a key from an ID, username, timestamp, or any value the server or other users can know.
- **Separate keys per purpose.** Encrypt each media file with a fresh CSPRNG 256-bit key and 96-bit IV (transmitted inside the encrypted message payload), and use HKDF with distinct `info` strings whenever deriving multiple keys from a shared secret or master key.
- **Group keys rotate proactively.** Megolm does not provide post-compromise security within a single session, so rotate group sessions on member join/leave **and** after configured message-count/age limits (or suspected compromise).

- **vodozemac state is secret and must stay current.** `exportSecretState()` returns unencrypted private keys: pass it only to something that encrypts it on the device. Save the new state after every encrypt or decrypt, before sending or displaying; restoring an old state reuses message keys.

- **`PeerRecord.verified` belongs to one identity.** Every place that saves a `PeerRecord` must keep it, and every place that replaces the identity must drop it.

### B. Key derivation
- Use **HKDF (RFC 5869)** to derive symmetric keys from an ECDH shared secret. PBKDF2/scrypt/Argon2 are only for passwords.
- Never use a raw ECDH output directly as an AES key.
- Include a protocol/version label in the HKDF `info` so keys from different versions cannot be confused.

### C. Encryption
- AES-256-GCM with a **fresh random 96-bit IV for every encryption**. Never reuse an IV with the same key, and never derive the IV from message content or a counter that can reset.
- Bind context as **associated data (AAD)**: sender ID, recipient or group ID, message ID, and protocol version, so a ciphertext cannot be replayed into another conversation (#8).
- Encrypt media and its sensitive metadata (filename, caption). Storage paths must not contain plaintext filenames (#10).

### D. Failure handling
- **Fail closed.** If decryption, tag verification, or key lookup fails, throw a typed error from [`src/utils/errors.ts`](../../src/utils/errors.ts). Never return the ciphertext, an empty string, or plaintext as a fallback.
- **No downgrade paths.** Do not add "try the new scheme, then fall back to the old one" logic. Version the message format and reject unknown or deprecated versions explicitly.
- Error messages must not include key material, plaintext, or full ciphertext.

### E. Logging
- Log IDs, lengths, booleans, and error types only.
- Never log: private or shared keys, derived keys, plaintext, decrypted captions, media data, auth tokens.
- Use [`src/utils/logger.ts`](../../src/utils/logger.ts); no `console.*` in `src/`.
- The logger only writes numbers, booleans, and text under names it knows to be harmless (`SAFE_TEXT`, or ending in `Id` or `Ids`); the rest becomes `[redacted]`. Do not add a name there, or put a value under such a name, unless it can never hold user data. The text of a log call is fixed; lint checks this.
- Names of users and groups are user data too.

### F. Transport and server
- Auth tokens go in the first frame or the WebSocket subprotocol header, **never in the URL** (URLs end up in logs).
- The server must check that a user is a member of a group before relaying its messages.
- Validate and size-limit every incoming frame before parsing it further.

### G. Dependencies
- Use [`vodozemac`](../adr/0001-crypto-foundation.md) (Olm/Megolm, Apache-2.0; decided in [#3](https://github.com/bharath-arch/chatly-sdk/issues/3)) for 1:1 and group ratcheting. Check any new dependency's license is compatible with MIT before adding it (AGPL is not).
- Do not add a dependency for something the platform already provides (`crypto.subtle`, `crypto.randomUUID`).

---

## 3. Tests required for crypto changes

- Round trip: encrypt → decrypt returns the original plaintext (text, empty string, unicode, large input).
- Tampering: a modified ciphertext, IV, tag, or AAD is rejected.
- Wrong key: decrypting with a different user's or group's key is rejected.
- Uniqueness: encrypting the same plaintext twice gives different ciphertexts and IVs.
- Derivation: two different groups (or user pairs) never get the same key; a key cannot be computed from public values alone.
- Known-answer vectors where a standard defines them (HKDF: RFC 5869 Appendix A).

---

## 4. Pre-PR security checklist

- [ ] No private key, shared secret, or plaintext is stored, sent, or logged by new code
- [ ] Every new key comes from a CSPRNG or key agreement + HKDF
- [ ] Fresh random IV per encryption; AAD binds sender, recipient/group and message ID where the format allows it
- [ ] Failures throw typed errors; no fallback to plaintext or an older scheme
- [ ] Breaking changes to message format or stored data are versioned and noted for migration
- [ ] [`SECURITY.md`](../../SECURITY.md) threat model updated if what is protected changed
- [ ] Crypto tests from section 3 added and passing (`npm test`)
