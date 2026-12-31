# Changelog

Changes that matter to people who use the package. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Add an entry under "Unreleased" in the pull request that makes the change.

## Unreleased

### Added

- `setNativeCrypto()` in `chatly-sdk/native`: encryption as native code instead of WebAssembly, for platforms such as React Native. The package for React Native, which also stores keys in the iOS Keychain and with Android Keystore, is in progress ([#11](https://github.com/bharath-arch/chatly-sdk/issues/11)). Nothing changes for browsers and Node.js.

## chatly-sdk 3.1.0

Audio and video calls, for two people and for groups. **Calls are experimental**, and no independent third party has audited them ([#22](https://github.com/bharath-arch/chatly-sdk/issues/22)). Nothing changes for apps that do not use them.

### Added

- **1:1 audio and video calls with screen sharing, as `chatly-sdk/calls`.** Experimental: the API can change in a minor version, and no independent third party has audited it. Runs in Chrome and Firefox. Setting up a call is end-to-end encrypted, and the media goes directly between the two browsers, or through a TURN server that cannot read it. See the [guide](docs/calls.md).
- **Effects for calls, with `chatly-sdk/calls/effects`.** Remove noise from the microphone, with code in Rust, and blur or replace the background of the camera. They run on the device. Apps can bring their own with `LocalMedia.useProcessor()`.
- **Group calls, with `chatly-sdk/calls/livekit`.** Experimental, like 1:1 calls. They go through a [LiveKit](https://livekit.io) server, which you can run yourself and which cannot see or hear them: everyone has a random key, sent to the other members over Olm and replaced whenever someone comes or goes. With active speaker, pinning, screen sharing, raised hands, reactions, polls, questions, controls for hosts, links and a waiting room for guests, live captions, breakout rooms with keys of their own, recording on a participant's device with a notice to everyone, and events when a call is in progress. LiveKit's client is part of the file, changed so that a dishonest media server cannot play unencrypted media into a call.
- A [security review of calls](docs/security-review-calls.md) by their authors. It is not an independent audit, and calls stay experimental
- `groupCalls`, `LiveKitRooms` and `checkGroupCall()` in `chatly-sdk/server`, and `serverGroupCalls()`: only the members of a group may join its call
- `getIceServers` and `createTurnServer()` in `chatly-sdk/server`, and `serverIceServers()`: STUN and TURN servers with passwords that expire

## chatly-sdk 3.0.1

Security fixes. **Update as soon as you can**, above all if a Node.js app that receives messages uses `LocalStorageProvider`. A test of 3.0.0 against dishonest contacts and servers found these. The encryption itself held, but still no independent third party has audited it ([#22](https://github.com/bharath-arch/chatly-sdk/issues/22)).

### Security

- `LocalStorageProvider` refuses keys that lead outside its folder. The sender of a message chooses the key, and could make the receiving app open any file on the computer. The content was not sent back, but opening a device such as `/dev/zero` could crash the app.
- The content of a decrypted message is checked. A contact with changed software could send something other than text, or details of a file that are not what their types promise. Such a message now fails with an `EncryptionError`.
- A file whose MIME type does not match its media type, or is not in `SUPPORTED_MIME_TYPES`, is delivered as a `document` of type `application/octet-stream`. Before, a "picture" could be a web page, which runs scripts if an app opens it on its own origin. Slashes in file names become `_`.
- A group message from someone who is not a member is refused. A dishonest server could deliver one. `SECURITY.md` says what this does not cover.
- Malformed receipts are dropped. Before, the server delivered them again on every connection, and message IDs in them that were not text reached the message store.
- `media.url` is no longer sent or returned. It told recipients and the server where `LocalStorageProvider` keeps files on the sender's disk, and the server could replace it.

## chatly-sdk 3.0.0

The same code as 3.0.0-beta.1, whose changes are listed below. Update from 2.x as soon as you can: 2.x has serious security problems.

- Messages and files are end-to-end encrypted, but no independent third party has audited this yet ([#22](https://github.com/bharath-arch/chatly-sdk/issues/22)). Do not rely on it where a leak could seriously harm someone.
- From this version on, later 3.x versions can read the messages and keys that it saves.

## chatly-sdk 3.0.0-beta.1

The first version of 3.0 to try out. Messages and files are end-to-end encrypted, but no independent third party has audited this yet, so do not rely on it where a leak could seriously harm someone. Expect changes before 3.0.0. Messages and keys saved with it may not be readable by later versions.

3.0 clients cannot exchange messages with 2.x clients. See the [migration guide](docs/migration-v2-to-v3.md).

### Security

- Group keys are random. 2.x derived them from the group ID, so anyone who knew the ID could read the group. ([#4](https://github.com/bharath-arch/chatly-sdk/issues/4))
- Private keys stay on the device. 2.x saved them through the user store. ([#5](https://github.com/bharath-arch/chatly-sdk/issues/5))
- The raw ECDH secret is no longer accepted as a message key. ([#7](https://github.com/bharath-arch/chatly-sdk/issues/7))
- Every 1:1 message has its own key, and is bound to its ID, sender, recipient, time and type. ([#8](https://github.com/bharath-arch/chatly-sdk/issues/8))
- Files have their own keys, and the server no longer sees their name, MIME type or thumbnail. ([#10](https://github.com/bharath-arch/chatly-sdk/issues/10))
- The WebSocket client signs in with a token instead of a user ID in the URL. ([#14](https://github.com/bharath-arch/chatly-sdk/issues/14))
- Malformed messages from a server are dropped, and fail with a `ValidationError` when decrypted. ([#19](https://github.com/bharath-arch/chatly-sdk/issues/19))
- Logs no longer contain usernames, group names or the text of errors from adapters. ([#21](https://github.com/bharath-arch/chatly-sdk/issues/21))
- `@aws-sdk/client-s3` no longer brings in a vulnerable XML parser.

### Added

- A relay server, `chatly-sdk/server`: signs users in, relays 1:1 and group messages, keeps them for users who are offline, exchanges encryption keys, reports presence, and limits rates. With `chatly-sdk/server/redis`, it runs on several servers. ([#13](https://github.com/bharath-arch/chatly-sdk/issues/13), [#16](https://github.com/bharath-arch/chatly-sdk/issues/16))
- Runs in Chrome and Firefox, and from CommonJS. `chatly-sdk/browser` is one file for pages without a bundler. ([#11](https://github.com/bharath-arch/chatly-sdk/issues/11), [#12](https://github.com/bharath-arch/chatly-sdk/issues/12))
- `KeyStore`, with `EncryptedFileKeyStore`, `IndexedDBKeyStore` and `InMemoryKeyStore`
- `KeyDirectoryAdapter`, with `ServerKeyDirectory` and `InMemoryKeyDirectory`, and `publishKeys()`
- `trustNewIdentity()` and `IdentityChangedError`
- Encrypted delivery and read receipts: `message:delivered`, `message:read` and `markAsRead()`. Turn delivery receipts off with `deliveryReceipts: false`. ([#18](https://github.com/bharath-arch/chatly-sdk/issues/18))
- `getSafetyNumber()`, `verifyContact()`, `isContactVerified()` and `clearVerification()`, to check that no server is in between. ([#9](https://github.com/bharath-arch/chatly-sdk/issues/9))
- `confirmNewMembers` and the `group:members-changed` event, to notice or refuse people whom the server adds to a group. ([#33](https://github.com/bharath-arch/chatly-sdk/issues/33))
- `addGroupMember()`, `removeGroupMember()` and the `group:updated` event
- `readLegacyMessages`, to show 2.x history

### Changed

- **Breaking:** `ChatSDK` needs a `keyStore` and a `keyDirectory`, and `WebSocketClient` needs `getToken`.
- **Breaking:** `User` is split into `UserProfile` and `LocalIdentity`, and `createUser()` no longer returns a private key.
- **Breaking:** `GroupStoreAdapter` needs `save()`.
- **Breaking:** the constructors of `ChatSession` and `GroupSession` take an options object.
- **Breaking:** `LocalStorageProvider` is in `chatly-sdk/node`, and `S3StorageProvider` in `chatly-sdk/s3`, which needs `@aws-sdk/client-s3` to be installed separately.
- **Breaking:** Node.js 22 or newer is required.
- Unsent messages survive a restart, are sent in order, and are tried until they arrive. 2.x dropped a message after three failures, and the oldest one when 1000 were waiting. `message:failed` says whether the SDK will try again.
- `WebSocketClient` no longer stops reconnecting after five attempts.
- `message:received` is emitted once per message, also if it arrives twice.
- `Message.timestamp` is later than that of every message seen in the conversation.
- **Breaking:** the constants `MESSAGE_RETRY_ATTEMPTS`, `RECONNECT_MAX_ATTEMPTS` and `MessageStatus` are gone.
- The default log level is `WARN` instead of `INFO`, and `Logger` replaces values that are not known to be harmless with `[redacted]`.
- `WebSocketClient.send()` waits until the server has the message.

### Documentation

- An [API reference](docs/api/README.md) that is generated from the code, and a [migration guide](docs/migration-v2-to-v3.md) that is tested with 2.0.0 data. ([#23](https://github.com/bharath-arch/chatly-sdk/issues/23))
- **If you copied the PostgreSQL or MongoDB adapters from an earlier README or example 06:** they did not save the `type` and `media` of messages, so files were lost. Add both fields.
