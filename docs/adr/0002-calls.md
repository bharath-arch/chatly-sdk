# ADR 0002: Audio and video calls

- **Status:** Accepted (target: 3.1 for 1:1 calls, 3.2 for group calls)
- **Date:** 2026-12-28
- **Issue:** [#54](https://github.com/bharath-arch/chatly-sdk/issues/54) (Roadmap: [#78](https://github.com/bharath-arch/chatly-sdk/issues/78))

---

## Context

Apps built on Chatly want calls, screen sharing and meetings. Chatly protects messages from the server operator, so calls must do the same: neither the chat server nor a media server may see or hear a call.

What exists today was made for messages, and does not fit calls as it is:

- **The server keeps messages for users who are offline.** A phone would ring hours after the caller gave up.
- **The outbox sends in order and tries again after a restart.** One message that cannot be sent would block a call, and an old signal could be sent much later.
- **A user may send 10 messages per second.** WebRTC finds network addresses (ICE candidates) one at a time, and can find dozens.
- **Olm keeps the keys of skipped messages only for a while.** A chat message that waits while signals overtake it can no longer be decrypted after six changes of direction. We measured this with the vodozemac build in this repository. Setting up a call can take that many.

## Decision

### 1. 1:1 calls connect two browsers directly, with WebRTC

A TURN server relays the media where a direct connection is not possible. It sees encrypted packets only.

WebRTC encrypts media with keys that the two browsers agree on (DTLS-SRTP). Each side recognises the other by a certificate fingerprint in the session description. Chatly sends that description end-to-end encrypted, so whoever is in between cannot replace the fingerprint. No second layer of encryption is needed for 1:1 calls. The protection is therefore as good as the contact's identity: comparing safety numbers also protects calls.

### 2. Call signals are system messages with an Olm session of their own

- Signals are Olm-encrypted 1:1 messages of type `system`, like receipts. The server needs no change, and does not learn that they are about a call. It can guess it from the pattern.
- **Every call has its own Olm session**, started by the caller's first signal. Signals and chat messages therefore never overtake each other in one ratchet, and no chat message is lost. The cost is one of the contact's one-time keys per call.
- The identity of the contact is checked in the same way as for messages. A changed identity stops the call until the user accepts it.
- Signals go to the transport directly, not through the outbox. If one cannot be sent, the call fails or tries again; nothing is sent after a restart.
- ICE candidates are collected and sent in batches.

- Every call has the same four lines from the start: microphone, camera, screen and the sound of the screen. Turning something on or off only changes the track of a line, so nothing is negotiated during a call. Only the caller makes offers, so two offers never cross.
- What is turned on, and hanging up, also go through a data channel between the two browsers. A call goes on while the chat server cannot be reached.

### 3. A phone rings only after the caller confirmed the call

The invite can be old, and the clocks of two devices can differ. So the recipient's device does not decide by time:

```text
caller                         recipient
  ├─ invite ──────────────────────▶│  does not ring yet
  │◀───────────────────── received ─┤
  ├─ ring (if still calling) ─────▶│  rings
  │◀─────────────── accept / decline ┤
  ├─ description, candidates ◀────▶│
  ├─ end ◀────────────────────────▶│
```

With several tabs, the one that decrypts a signal passes it on to the others through a `BroadcastChannel`, because Olm decrypts each message only once. All tabs ring, and stop when one answers. If one is in a call, it answers "busy" for all.

Without a `ring` soon after `received`, the recipient sees a missed call. The caller also learns that the other device was reached.

### 4. Group calls go through a media server: LiveKit

Without a media server, everyone would send their video to everyone, which stops working beyond a few people. We use [LiveKit](https://github.com/livekit/livekit) (Apache-2.0), which can be self-hosted.

- It is behind a small interface, `MediaServer`, so that another one can be used. The adapter is a separate import, `chatly-sdk/calls/livekit`. 1:1 calls do not load it.
- LiveKit's client is part of that file, in one exact version. The first plan was an optional peer dependency. But its client accepts unencrypted media if the media server calls it that, so a dishonest server could put its own sound into a call. We change what its worker is told, which is only safe with a version that was checked. Its client also connects the encryption some time after a track exists, and browsers pass media on until then. So our build makes it use a connection that throws all media away from the start, until the encryption takes over. `scripts/check-group-calls.mjs` shows both attacks, and that they do not work here.
- `ChatServer` issues the tokens to join a room, after it asked `getGroupMembers`.
- The media server forwards media that it cannot decrypt. Every participant has a random key, and sends it to the others over Olm. The keys change when someone joins or leaves.
- A new key is random, and not derived from the old one. Those who come cannot decrypt what was said before, and those who leave cannot decrypt what is said afterwards. People who come within 0.3 seconds share one change. A new key is used when everyone has it, or after 3 seconds.
- Who gets a key is decided by the group on this device and by `confirmNewMembers`, never by the media server. It only says who is connected.
- Every participant sends each new key to everyone else, so the messages grow with the square of the number of people. That limits how many can be in a call, see #67.
- Small messages to everyone, such as raised hands, go through the data channel of the media server. Sent over Olm, one to each person, they would use up the limits of the chat server. Chatly encrypts them itself, with AES-256-GCM and a key that HKDF derives from the sender's call key. LiveKit encrypts them too, but reports a message that arrived without encryption in the same way as one that was encrypted.
- Guests come with a link. It is a random number that the server knows, and only lets them ask, so a leaked link shows nothing. We decided against a key inside the link: everyone who gets it would have it, and it could not be revoked. A host's device sends the guest's identity key to the others. Devices that see someone unknown ask a member who that is, so nothing depends on the host staying.
- What hosts do goes through the chat server, which asks the app who is a host, and then tells the media server. A signal from one participant to another would have been private, but a changed app could ignore it. Whether a call is locked is kept in the media server's room, so that all servers of a cluster know it, and it ends with the call. LiveKit's client obeys if its server turns a microphone on; ours does not.
- A breakout room is a group call of its own, with other keys, that asks the main call who may take part. Everyone stays connected to the main call without sending or receiving media there. So hosts reach everyone with an encrypted message, guests stay known, and the list of rooms does not get lost when the last one leaves the main call. It costs a second connection.
- Captions are made by the device of the one who speaks, not by those who read them. Nobody is turned into text without agreeing, it works for listeners whose browser cannot do it, and the sound is better there. The browser's own recognition is used only with `processLocally`, and not at all in browsers without it: before, Chrome sent the sound to Google.
- Recording happens on a participant's device. The browser encodes one video, drawn from everyone's pictures, and each second of it is written away at once. The notice is an encrypted message to everyone, sent before the recording starts; if it cannot be sent, nothing is recorded. Whether others than hosts may record is saved with the room, like the lock.
- Who starts a call tells the members, with an encrypted signal. It can be old, so their devices ask the server who is in the call, and ask again every 15 seconds while it goes on. A call also ends that way if the last person crashes.
- If a browser cannot do this, joining fails. There is no fallback to media that the server could read.

### 5. Calls are a separate import, and experimental

`chatly-sdk/calls` runs in browsers only. Apps that only chat do not load it. It stays experimental until it was reviewed ([#77](https://github.com/bharath-arch/chatly-sdk/issues/77)). Chatly provides the logic, not the user interface.

### 6. Rust where measurements show that it helps

Encryption of messages and signals already runs in Rust (vodozemac, as WebAssembly). For the rest, we compared Rust compiled to WebAssembly with what the browser offers, in Node.js 22, which has the same JavaScript engine as Chrome. Absolute numbers differ between machines; the proportions matter.

| Work | Rust (WebAssembly) | Built in | Decision |
|---|---|---|---|
| Encrypt a frame of 120 bytes (audio) | 4 µs | 56 µs | WebCrypto. About 50 frames per second, so the difference is under 0.3% of one core |
| Encrypt a frame of 10 KB (video) | 235 µs | 70 µs | WebCrypto |
| Encrypt a frame of 100 KB (screen, key frame) | 2,535 µs | 91 µs | WebCrypto, which uses the processor's AES instructions. WebAssembly cannot |
| Remove noise from 10 ms of audio | 87 µs | - | **Rust**, in an audio worklet ([#71](https://github.com/bharath-arch/chatly-sdk/issues/71)). JavaScript was not measured |
| Check a signal with 10 candidates | - | 3 µs | TypeScript. Encrypting and decrypting it takes about 0.6 ms, most of it in Rust already |

Noise removal is [`crates/chatly-audio-wasm`](../../crates/chatly-audio-wasm/). It adds 384 KB of WebAssembly, so it is only in `chatly-sdk/calls/effects`. Finding a person for the background effect is left to a library that the app chooses: such models use the graphics processor, and are several megabytes large with their code.

Video and audio are encoded by the browser itself, often in hardware. Every part in Rust gets tests in Rust and tests through its TypeScript interface, and a new one needs a measurement like these.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Signals in the Olm session of the chat | Simpler, but loses chat messages, see above |
| Wait until all chat messages are sent | One message that keeps failing would make calls impossible |
| A new, unencrypted frame for signals | The server could replace the fingerprints and listen in |
| A frame that the server does not queue | Useful later. It needs changes in the server and in the Redis cluster, and an invite that is kept is what shows a missed call |
| Everyone connected to everyone in group calls | Upload grows with every participant |
| mediasoup instead of LiveKit | A library to build a media server with, so we would have to write and operate much more ourselves |
| Our own media server | Not our field, and years of work |

## Not planned

Recording on a server, live streaming, joining by phone, and transcripts or AI notes made on a server. Each needs a server that has the unencrypted call. Recording and captions on a participant's device are possible.

## Consequences

- Integrators need a TURN server for 1:1 calls, and LiveKit for group calls.
- In a direct call, both people learn each other's IP address. An option sends all media through TURN instead.
- One user has one set of encryption keys, so calls reach one device, or several tabs that share its key store.
- Calls in React Native wait for [#11](https://github.com/bharath-arch/chatly-sdk/issues/11).
- The scope of the external review ([#22](https://github.com/bharath-arch/chatly-sdk/issues/22)) grows.
