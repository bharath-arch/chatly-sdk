# Migrating from 2.x to 3.0

3.0 is in development. This guide grows as breaking changes land ([#23](https://github.com/bharath-arch/chatly-sdk/issues/23)).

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

1. **Implement `KeyDirectoryAdapter` on your server** and pass it as `keyDirectory`. The [PostgreSQL example](../examples/06-postgresql-integration) has a schema and an adapter.
2. **Publish keys.** `createUser()` does it for new users. Existing users have none, so call `publishKeys()` after `setCurrentUser()`, on every start. Nobody can write to a user who has not published keys.
3. **Handle `IdentityChangedError`** from `startSession()`, `sendMessage()` and `decryptMessage()`. Ask the user before calling `trustNewIdentity()`.
4. **Decide about old messages.** 3.0 refuses 2.x messages by default, because 2.x kept private keys on the server and whoever has one can forge such a message. To show existing history, set `readLegacyMessages: true`, and turn it off when you no longer need it. New messages never use the old format.

What changes for your data and your app:

- `Message.ciphertext` starts with `chatly3.`, and `iv` is empty. No new database columns are needed, but `ciphertext` is longer.
- A message can be read only on the device that sent or received it. The key store keeps an encrypted copy of each one, so it now holds the chat history and grows with it.
- `Message.media.metadata` holds placeholders until the message is decrypted. The real filename, MIME type and thumbnail come from `decryptMediaMessage()`.
- Messages are now bound to their `id`, `senderId`, `receiverId`, `timestamp` and `type`. A store or server that changes one of these makes the message unreadable.
- `ChatSession.initializeForUser()` is gone.
