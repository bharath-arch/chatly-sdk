# Migrating from 2.x to 3.0

3.0 is in development. This guide grows as breaking changes land ([#23](https://github.com/bharath-arch/chatly-sdk/issues/23)).

## Some imports move ([#11](https://github.com/bharath-arch/chatly-sdk/issues/11), [#12](https://github.com/bharath-arch/chatly-sdk/issues/12))

The main package now also runs in browsers, so the parts that need files or the AWS SDK are separate:

| 2.x | 3.0 |
|---|---|
| `import { LocalStorageProvider } from 'chatly-sdk'` | `import { LocalStorageProvider } from 'chatly-sdk/node'` |
| `import { S3StorageProvider } from 'chatly-sdk'` | `import { S3StorageProvider } from 'chatly-sdk/s3'`, after `npm install @aws-sdk/client-s3` |

Node.js 22 or newer is required. `require('chatly-sdk')` works too.

A custom `StorageProvider` now gets `string | Uint8Array` instead of `string | Buffer`.

## Private keys move to the device ([#5](https://github.com/bharath-arch/chatly-sdk/issues/5))

In 2.x a `User` held both public data and the private key, and all of it went to your user store. In 3.0 the private key is kept in a `KeyStore` on the user's device.

> [!WARNING]
> Private keys that were stored on your server must be treated as exposed. Migrating stops new exposure, but anyone who copied the old keys (including from backups) can still read messages encrypted with them, past and future. 3.0 has no key rotation for an existing user yet; the only way to get a fresh key today is to create a new user, who cannot read the old messages.

### Code changes

| 2.x | 3.0 |
|---|---|
| `new ChatSDK({ userStore, ... })` | `keyStore` and `keyDirectory` are also required |
| `User` | `UserProfile` (public) and `LocalIdentity` (private) |
| `createUser()` returned `privateKey` | Returns the public profile only |
| `importUser(user)` | `importUser(profile, identity?)`; rejects objects that contain `privateKey` |
| `new ChatSession(id, a, b, storageProvider)` | `new ChatSession(id, a, b, { keyStore, keyDirectory, storageProvider })` |
| `new GroupSession(group, storageProvider)` | `new GroupSession(group, { keyStore, keyDirectory, storageProvider })` |
| `startSession(a, b)` worked for any two users | One of them must have an identity in this device's `keyStore` |

Custom `UserStoreAdapter`s now receive and return `UserProfile`. Remove `privateKey` from them.

### Moving existing keys

Do these in order. **Dropping the column before devices have their keys makes old messages permanently unreadable.**

1. Let 3.0 clients register while old rows still have a key:

   ```sql
   ALTER TABLE users ALTER COLUMN private_key DROP NOT NULL; -- PostgreSQL
   ```

2. On each user's device, after they sign in, fetch **their own** 2.x record over an authenticated TLS connection and import it:

   ```typescript
   import { splitLegacyUser } from 'chatly-sdk';

   const { profile, identity } = splitLegacyUser(legacyUser);
   await sdk.importUser({ ...profile, createdAt: legacyUser.createdAt }, identity);
   ```

   `importUser()` also calls `userStore.save()`, so that adapter must accept an existing user.

3. Once a device confirms the import, clear that user's key on the server. When every user has migrated:

   ```sql
   ALTER TABLE users DROP COLUMN private_key;
   ```

4. Remove the other copies: caches (for example, a Redis user cache), backups, and group records. 2.x put full `User` objects, private keys included, in `Group.members`, so custom group stores that saved them as JSON hold keys too.

## Legacy 1:1 messages are rejected ([#7](https://github.com/bharath-arch/chatly-sdk/issues/7))

Early versions encrypted 1:1 messages with the raw ECDH secret, and 2.x still decrypted them as a fallback. 3.0 does not: `decryptMessage()` and `decryptMediaMessage()` throw an `EncryptionError` for them. Messages carry no version, so the error cannot tell a legacy message from an altered one.

If you still have such messages and need them, decrypt them with 2.x before upgrading. 1:1 decryption failures were plain `Error`s from Node.js before; they are now always `EncryptionError`.

## 1:1 messages use Olm ([#8](https://github.com/bharath-arch/chatly-sdk/issues/8))

3.0 clients cannot exchange 1:1 messages with 2.x clients, so upgrade everyone together.

1. **Give clients a `keyDirectory`.** With `@chatly/server`, pass `new ServerKeyDirectory(transport)` and set the server's `keyDirectory` option. With your own server, implement `KeyDirectoryAdapter`. The [PostgreSQL example](../examples/06-postgresql-integration) has a schema and an adapter that works for both.
2. **Publish keys.** `createUser()` does it for new users. Existing users have none, so call `publishKeys()` after `setCurrentUser()`, on every start. Nobody can write to a user who has not published keys.
3. **Handle `IdentityChangedError`** from `startSession()`, `sendMessage()` and `decryptMessage()`. Ask the user before calling `trustNewIdentity()`, or let them [compare safety numbers](../README.md#verify-contacts-and-group-members-v30).
4. **Decide about old messages.** 3.0 refuses 2.x messages by default, because 2.x kept private keys on the server and whoever has one can forge such a message. To show existing history, set `readLegacyMessages: true`, and turn it off when you no longer need it. New messages never use the old format.

What changes for your data and your app:

- `Message.ciphertext` starts with `chatly3.`, and `iv` is empty. No new database columns are needed, but `ciphertext` is longer.
- A message can be read only on the device that sent or received it. The key store keeps an encrypted copy of each one, so it now holds the chat history and grows with it.
- `Message.media.metadata` holds placeholders until the message is decrypted. The real filename, MIME type and thumbnail come from `decryptMediaMessage()`.
- Messages are now bound to their `id`, `senderId`, `receiverId`, `timestamp` and `type`. A store or server that changes one of these makes the message unreadable.
- `ChatSession.initializeForUser()` is gone.

## Groups use Megolm ([#4](https://github.com/bharath-arch/chatly-sdk/issues/4))

2.x derived a group's key from its ID, so **treat every 2.x group message as readable by anyone who knows the ID**. 3.0 cannot undo that for messages already sent. 3.0 and 2.x clients cannot share a group.

1. **Add `save(group)` to your `GroupStoreAdapter`**, and make `findById()` return the current members as `UserProfile`s, not IDs. New messages are encrypted for exactly those members.
2. **Implement `MessageStoreAdapter.findById()`** if you left it out. It is used to find the message that holds a group key.
3. **Allow larger `ciphertext` values.** The first message under a new key carries it for every member, at roughly 1.5 KB each, so almost 400 KB in a group of 256. MySQL's `TEXT` holds 64 KB; use `MEDIUMTEXT`.
4. **Make sure every member has published keys.** Sending to a group fails if one has not; the error names them.
5. **Change members with `addGroupMember()` and `removeGroupMember()`**, and check on your server who may do so.
6. **Old group messages** need `readLegacyMessages: true`, like 1:1 messages. They are not authenticated at all: anyone who knows the group ID could have written them.

`GroupSession` now takes an options object, `decrypt()` and `decryptMedia()` take the reading user, and `initialize()` is gone. If your group table has a `shared_secret` column from the old Postgres example, drop it.

## The WebSocket client signs in ([#13](https://github.com/bharath-arch/chatly-sdk/issues/13), [#14](https://github.com/bharath-arch/chatly-sdk/issues/14))

The 2.x client sent `?userId=` in the URL and nothing else, so anyone could connect as anyone. The 3.0 client speaks a new protocol and does not work with servers written for 2.x, including the sample that used to be in the README.

1. **Run [`@chatly/server`](../packages/server/README.md)**, or implement the frames in its `protocol.ts` in your own server.
2. **Pass `getToken`:** `new WebSocketClient(url, { getToken })`. It runs for every connection, so return a fresh, short-lived token.

What changes in behaviour:

- `connect()` resolves once the server accepts the token. If it refuses it, `connect()` rejects with an `AuthError`, the state becomes `FAILED`, and there are no more attempts.
- `send()` resolves once the server has queued the message for every recipient. It used to resolve as soon as the message left.
- A received message is confirmed only after your `messageStore` saved it, and delivered again otherwise. `message:received` is now emitted after saving. It is emitted again only if saving failed, or after a restart.
- `messageStore.findById()` is called for every received message.

Unsent messages are now kept in the `keyStore`, survive a restart, and are tried until they arrive, so do not send a message again when you get `message:failed` with `willRetry: true`.

Custom transports keep working, but your server must also relay 1:1 messages with the `type` `system`. They carry receipts, and are not stored in the `messageStore`. If it cannot, set `deliveryReceipts: false` and do not call `markAsRead()`. A rejection of `send()` counts as temporary unless it is an `SDKError` with `retryable: false`. `onMessage()` handlers may now return a promise, which resolves to `false` if the message was not stored.
