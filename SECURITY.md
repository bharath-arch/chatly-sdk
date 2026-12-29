# Security Policy

## Reporting a vulnerability

Please **do not open a public issue** for a security vulnerability.

Report it privately through GitHub instead:

1. Go to the [Security tab](https://github.com/bharath-arch/chatly-sdk/security) of this repository.
2. Click **Report a vulnerability**.
3. Describe the issue, the affected version, and steps to reproduce it. A proof of concept helps.

What to expect:

- An acknowledgement within **7 days**.
- An assessment and a plan (fix, mitigation, or reasons it is not a vulnerability) within **30 days**.
- Credit in the release notes once a fix ships, unless you prefer to stay anonymous.

Issues that are already public are tracked on the [roadmap](https://github.com/bharath-arch/chatly-sdk/issues/24) and do not need to be reported again.

## Supported versions

| Version | Status | Security fixes |
|---|---|---|
| 3.x | Current; not independently audited yet | Yes |
| 2.x | Not safe, see [below](#current-state-of-2x) | No; update to 3.0 |
| < 2.0 | Unsupported | No |

## Threat model

This section says what Chatly is meant to protect, from whom, and where it currently falls short. It describes the **target** for v3.0 and the **current state** of 2.x side by side, so you can judge whether 2.x is suitable for your use.

### What we protect

| Asset | Goal |
|---|---|
| Message content (text and captions) | Only the sender and the intended recipients can read it. |
| Media files | Only the sender and the intended recipients can read the file contents. |
| Users' private keys | Never leave the user's device. |
| Message integrity | Recipients can detect a message that was altered, replayed, or redirected. |

### Who we protect against

| Adversary | Capabilities we assume |
|---|---|
| **The network** | Can read, drop, delay, replay, and modify traffic between clients and the server. |
| **The server operator** (or anyone who compromises the server or its database) | Can read everything stored and relayed by the server, and can run modified server code. |
| **Media storage** (S3, local disk) | Can read every stored file and its path. |
| **Other users** | Can join conversations they are invited to, send crafted messages, and try to impersonate others. |

### Out of scope

- A compromised user device (malware, a stolen unlocked phone, a malicious browser extension).
- Metadata: who talks to whom, when, how often, group membership, and message sizes are visible to the server. It also sees when a device sends a receipt back, though not what kind or for which message.
- Denial of service against the server.
- Applications built on Chatly that log or store decrypted content themselves.

### Calls (experimental)

Calls are new. Their authors have [reviewed them](docs/security-review-calls.md) against the goals below, and no independent third party has. This is what they are designed to protect, see the [design record](docs/adr/0002-calls.md):

| Asset | Goal |
|---|---|
| Audio, video and shared screens | Only the participants can hear and see them, not the chat server, a TURN server or a media server. |
| Call signals | End-to-end encrypted, like messages. Nobody else can change them or start a call in someone's name. |

What stays visible:

- **The chat server** sees who exchanges system messages with whom, and when. It can guess from this that they are calling.
- **A TURN or media server** sees the IP addresses of the participants, when they are in a call, and how much they send. That can reveal who is speaking.
- **The other person in a 1:1 call** sees the user's IP address, unless all media goes through TURN (`relayOnly`).
- **Participants** can record a call. Nothing can prevent that. Chatly tells everyone when its own recording runs, and a host can forbid it, but changed software or a screen recorder ignores both.

Group calls go through a media server, which gets no keys. What it can still do:

- Leave media out, delay it, or send again what someone said earlier in the same call. LiveKit's encryption does not notice that.
- Hold back what participants tell each other, such as that a recording runs, or that they are gone.
- Say wrongly that someone is muted, or that a camera is a screen. It cannot make one person look like another, because everyone has a key of their own.
- See who is in a call, when, and how much they send.

Everyone in a call has the keys of everyone else in it. So someone in the call who works together with the media server could send something in another participant's name, such as sound, a raised hand or a vote in a poll. Do not use polls for decisions that matter. Messages in the chat do not have this problem.

[Breakout rooms](./docs/calls.md#breakout-rooms) have keys of their own, which only those in the room get. The server decides who goes where. A dishonest one could put someone from the main call into another room, where everyone sees them.

[Captions](./docs/calls.md#captions) are recognised on the device of the one who speaks, if they turned them on. With a service that the app chose instead, that service hears them.

What a [host](./docs/calls.md#hosts) does is enforced by the chat server and the media server, not by encryption. If the two are dishonest, someone whom a host removed can stay in the call, as long as they are a member of the group. Nobody can turn on someone else's microphone or camera, not even a dishonest server.

[Guests](./docs/calls.md#guests-and-the-waiting-room) join with a link and are not in the group:

- A link only lets someone ask. A host's device decides, and tells the others who the guest is, end-to-end encrypted and with the guest's identity key. The servers cannot bring anyone in, or later put someone else in a guest's place.
- The name of a guest is not verified. The server also says which keys belong to a guest who is waiting, so a dishonest one could ask to come in under the name of an expected guest. Only comparing safety numbers reveals that.
- A guest believes the server at first about who let them in. A dishonest server could connect them with a call that is not the one they expect.
- Any member of the group can bring a guest in with changed software and the help of the server, as they could also pass on what they hear.
- When a guest is removed, no device gives them keys anymore, even if the servers do not put them out. Someone who has the link can ask again as another guest, so revoke the link too, or lock the call.

Someone who is removed from a group hears the others for up to 30 seconds longer if their devices are not told of it.

As with messages, a server that hands out false keys could take part in a call with a contact who was not verified. Comparing safety numbers reveals it.

### Current state of 2.x

2.x **does not yet meet the goals above.** The known gaps:

| Gap | Effect | Tracked in |
|---|---|---|
| On 2.x, group keys are derived from the group ID. The v3.0 code uses a random Megolm key per sender, and replaces it when members change. | Anyone who knows a group ID, including the server, can read that group's 2.x messages. | [#4](https://github.com/bharath-arch/chatly-sdk/issues/4) |
| In released 2.x versions, `createUser()` saves the private key through the user store, and the Postgres example stored it in a `private_key` column. The v3.0 code keeps it in a `KeyStore` on the device. | On 2.x, the server operator can read every 1:1 message. Keys already stored on a server stay exposed after upgrading. | [#5](https://github.com/bharath-arch/chatly-sdk/issues/5), [migration](docs/migration-v2-to-v3.md) |
| On 2.x, WebSocket connections send only `?userId=` with no authentication. The v3.0 client signs in with a token, and `chatly-sdk/server` checks it. | On 2.x, anyone can connect as any user. | [#14](https://github.com/bharath-arch/chatly-sdk/issues/14) |
| `chatly-sdk/server` does not manage users and groups. | Authorisation for those is left to each integrator. | By design |
| The 1:1 key is derived with PBKDF2. Released 2.x versions also accept messages encrypted with the raw ECDH secret (removed in the v3.0 code). | A weaker key schedule and, on 2.x, a possible downgrade. | [#6](https://github.com/bharath-arch/chatly-sdk/issues/6), [#7](https://github.com/bharath-arch/chatly-sdk/issues/7) |
| On 2.x, each 1:1 conversation uses one static key with no ratchet. The v3.0 code uses Olm sessions, with a new key for every message. | No forward secrecy: a leaked key exposes past and future messages. | [#8](https://github.com/bharath-arch/chatly-sdk/issues/8) |
| Sender, recipient and message ID are not bound to the ciphertext. Fixed in the v3.0 code. | A message can be replayed or redirected without detection. | [#8](https://github.com/bharath-arch/chatly-sdk/issues/8), [#4](https://github.com/bharath-arch/chatly-sdk/issues/4) |
| Media filename, MIME type and thumbnail are not encrypted, and the filename is part of the storage path. Fixed in the v3.0 code. | Storage and the server can see what kind of file was sent, its name and a preview. | [#10](https://github.com/bharath-arch/chatly-sdk/issues/10) |
| On 2.x, there is no way to verify a contact's key. The v3.0 code trusts the first one it sees, reports a change, and lets users compare safety numbers. | A server that substitutes keys can read messages without users noticing. On 3.0, this holds for contacts who were not verified. | [#9](https://github.com/bharath-arch/chatly-sdk/issues/9) |
| The server decides who is in a group. The v3.0 code reports changes, and `confirmNewMembers` can refuse new members, but clients cannot check who made a change. | A dishonest server can add someone, who then gets the key for new messages, unless the user refuses. | [#33](https://github.com/bharath-arch/chatly-sdk/issues/33) |

**Do not use 2.x where message confidentiality matters.** In 3.0, messages and files are end-to-end encrypted, but [no independent third party has audited it](https://github.com/bharath-arch/chatly-sdk/issues/22). Until then, do not rely on it where a leak could seriously harm someone.
An AI-assisted static source review of `3.0.1` (`323e926`) using Gemini is documented in [docs/security-review-3.0.1.md](./docs/security-review-3.0.1.md); it does not substitute for an independent human cryptographic audit.

## Guidance for integrators

- Use `wss://` (TLS) for every connection.
- Run the SDK, and its `keyStore`, on the user's device. On 2.x, do not persist the `privateKey` that `createUser()` returns on your server.
- `IndexedDBKeyStore` does not protect against script running on your own origin (XSS), which can use the stored keys.
- Use `chatly-sdk/server`, or check in your own server that a connection has a valid token, that users only send as themselves, and that a sender is a member of the group. Never accept a user ID or token from the URL.
- Set `clientAddress` when `chatly-sdk/server` runs behind a proxy; without it, connections are not limited per address.
- Put rate limits and authorisation on your user and group endpoints.
- Exchange keys through `chatly-sdk/server`, or let users publish only their own keys to your `KeyDirectoryAdapter`, and rate-limit `claimKeys()`. Signatures stop a server from mixing keys of different users, but not from publishing a whole false identity. Only comparing safety numbers reveals that, so offer it in your app, and show which contacts are verified.
- The `keyStore` also holds a copy of every 1:1 message, because Olm can decrypt each only once, and the keys of every group message. Forward secrecy protects messages captured on the way, not a device whose key store is opened.
- Treat what a contact sends as untrusted, even though it is encrypted. The SDK checks its form, not its meaning: never insert text into a page as HTML, also not names, captions, polls and questions in calls, and offer files of type `application/octet-stream` as downloads.
- A custom `StorageProvider` receives keys that the sender of a message chose. Refuse those that lead outside the place for chat files. With `S3StorageProvider`, give the app a bucket, or permissions, that cover only those.
- Leave `readLegacyMessages` off unless you have 2.x history. Whoever obtained a 2.x private key, or knows a group ID, can forge messages in that format.
- Set `confirmNewMembers`, or at least show `group:members-changed`, so that users notice when the server adds someone to a group.
- The SDK refuses group messages from people who were never members, as far as this device knows. Together with a dishonest server, someone who was removed can still write with a key that members received earlier.
- Check on your server who may add and remove group members, and that a sender is a member before relaying a group message.
- Do not log decrypted message content or key material. The SDK's own log leaves both out, but the errors it throws and emits can contain text from your adapters.
