# 🔐 Chatly SDK

End-to-end encrypted chat SDK with WhatsApp-style features, event-driven architecture, and automatic reconnection.

> [!IMPORTANT]
> **Messages and files are end-to-end encrypted, but no independent third party has audited this yet** ([#22](https://github.com/bharath-arch/chatly-sdk/issues/22)).
> - They are encrypted on the sender's device, and only the recipients' devices have the keys. The server relays what it cannot read.
> - The encryption is Olm and Megolm, from the open source library [vodozemac](https://github.com/matrix-org/vodozemac). How Chatly uses it is our own work, and that is what needs the audit.
> - An AI-assisted static source review of `3.0.1` (`323e926`) was completed with Gemini — see [docs/security-review-3.0.1.md](./docs/security-review-3.0.1.md). This does not replace an independent third-party audit.
> - The server still sees who writes to whom and when. It also hands out keys and group members, so [verify contacts and confirm new members](#verify-contacts-and-group-members-v30).
> - Until it is audited, do not rely on it where a leak could seriously harm someone.
>
> **This is about 3.0. Versions 2.x and older are not safe:** anyone who knows a group's ID can read it, and private keys are stored on your server. See the [migration guide](./docs/migration-v2-to-v3.md), the [threat model](./SECURITY.md#threat-model) and the [roadmap](https://github.com/bharath-arch/chatly-sdk/issues/24). To report a vulnerability, see [SECURITY.md](./SECURITY.md).

**See it in a real app:** the [demo project](https://github.com/bharath-arch/chatly-sdk-demo) is a chat with a React client and a Node.js server, built with 3.x.

[![npm version](https://img.shields.io/npm/v/chatly-sdk.svg)](https://www.npmjs.com/package/chatly-sdk)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## ✨ Features

### 🔐 Security
- **End-to-End Encryption** - Olm for 1:1 chats, Megolm for groups, AES-256-GCM for media (not audited yet, see above)
- **Per-User Identity Keys** - Unique cryptographic identity
- **Session-Based Encryption** - Encrypted 1:1 and group messaging
- **Contact Verification** - Safety numbers that two people can compare
- **Configurable Media Storage** - Offload encrypted files to S3 or Local storage

### 💬 Messaging
- **1:1 Chat** - Encrypted direct messaging
- **Group Chat** - Multi-user encrypted groups (2-256 members)
- **Outbox** - Unsent messages are kept, encrypted, and sent in order once possible
- **Receipts** - Encrypted delivery and read receipts

### 📹 Calls (experimental)
- **1:1 Audio and Video** - Directly between two browsers, or through a TURN server
- **Group Calls** - Through a LiveKit server that cannot see or hear them, with active speaker and pinning
- **Screen Sharing** - Next to the camera, by both people at once
- **Ringing** - In every open tab, with missed calls. See the [guide](./docs/calls.md)

### 🌐 Connectivity
- **Auto-Reconnection** - Exponential backoff (up to 30 seconds), until it works
- **Heartbeat Monitoring** - Connection health checks
- **Connection States** - Disconnected, connecting, connected, reconnecting, failed
- **Event-Driven** - Real-time events for all state changes

### 🛠️ Developer Experience
- **TypeScript First** - Full type safety
- **Event Emitter** - React to SDK events
- **Adapter Pattern** - Flexible storage and transport
- **Tested** - Against libolm, broken input, and in Chrome and Firefox
- **Structured Logging** - Configurable log levels

---

## 🎯 Design Highlights

### 1. **Outbox with Automatic Retry**
- Unsent messages are kept in the `keyStore`, so they survive a restart
- Tried until they arrive or are refused for good, 2 seconds to 1 minute apart
- One conversation's messages never overtake each other
- At most 1000 wait; after that, `sendMessage()` throws instead of dropping old ones

### 2. **Event-Driven Architecture**
- Real-time event emissions for all state changes
- Extends Node.js `EventEmitter` for familiar API
- Events for messages, connections, users, groups, and errors
- Easy integration with React, Vue, or any framework

### 3. **Robust Connection Management**
- WebSocket support with automatic reconnection
- Exponential backoff strategy (up to 30 seconds), until it works
- Heartbeat/ping-pong for connection health monitoring
- Connection state tracking (disconnected, connecting, connected, reconnecting, failed)
- Graceful degradation and error recovery

### 4. **Flexible Storage Adapters**
- Adapter pattern for any database (PostgreSQL, MySQL, MongoDB, Redis, etc.)
- In-memory stores for development and testing
- Easy migration from in-memory to production database
- Support for caching layers

### 5. **Encryption**
- Olm for 1:1 chats, Megolm for groups and AES-256-GCM for media, with known issues tracked in the [roadmap](https://github.com/bharath-arch/chatly-sdk/issues/24)
- Per-user cryptographic identity keys
- Session-based encryption for 1:1 and group chats
- Input validation to prevent injection attacks

### 6. **Developer Experience**
- Full TypeScript support with comprehensive types
- Detailed error classes for better error handling
- Structured logging with configurable levels
- Extensive documentation and examples
- React hooks and context providers included


---

## 📦 Installation

```bash
npm install chatly-sdk
```

| Import | Contents | Runs in |
|---|---|---|
| `chatly-sdk` | Everything for the app, except the parts below | Node.js 22+, Chrome, Firefox |
| `chatly-sdk/calls` | [Audio and video calls](./docs/calls.md) with screen sharing (experimental) | Chrome, Firefox |
| `chatly-sdk/calls/livekit` | [Group calls](./docs/calls.md#group-calls) through LiveKit (experimental) | Chrome, Firefox |
| `chatly-sdk/calls/effects` | [Noise removal and background blur](./docs/calls.md#effects) (experimental) | Chrome, Firefox |
| `chatly-sdk/native` | `setNativeCrypto()`, for packages that replace WebAssembly with native code | Anywhere |
| `chatly-sdk/node` | `EncryptedFileKeyStore`, `LocalStorageProvider` | Node.js 22+ |
| `chatly-sdk/server` | [`ChatServer`](./docs/server.md), the relay server | Node.js 22+ |
| `chatly-sdk/server/redis` | Connects several servers; also run `npm install redis` | Node.js 22+ |
| `chatly-sdk/s3` | `S3StorageProvider`; also run `npm install @aws-sdk/client-s3` | Wherever the AWS SDK does |
| `chatly-sdk/browser` | The same as `chatly-sdk`, as one file for pages without a bundler | Chrome, Firefox |

ES modules and CommonJS (`require`) both work. In browsers:

- Use `IndexedDBKeyStore`. Several tabs can share it.
- The page must be served over HTTPS, or from `localhost`, because browsers offer their cryptography only there.
- A Content Security Policy must allow `script-src 'wasm-unsafe-eval'`, because the encryption is compiled to WebAssembly. This does not allow `eval()`.

**React Native is not supported yet.** The SDK needs WebAssembly, `crypto.subtle` and `crypto.getRandomValues`, which it does not have. A [package with the encryption and key storage as native code](./packages/react-native/README.md) is in progress. See [#11](https://github.com/bharath-arch/chatly-sdk/issues/11).

---

## 🏗️ Architecture

### System Overview

```
┌─────────────────────────────────────────────────────────────┐
│                        ChatSDK                              │
│                   (EventEmitter)                            │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │ ChatSession  │  │ GroupSession │  │ Message Queue│     │
│  └──────────────┘  └──────────────┘  └──────────────┘     │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │ Crypto (E2E) │  │  Validation  │  │    Logger    │     │
│  └──────────────┘  └──────────────┘  └──────────────┘     │
└─────────────────────────────────────────────────────────────┘
                          │
        ┌─────────────────┼─────────────────┐
        │                 │                 │
   ┌────▼────┐      ┌─────▼─────┐    ┌─────▼─────┐
   │  User   │      │  Message  │    │   Group   │
   │  Store  │      │   Store   │    │   Store   │
   └─────────┘      └───────────┘    └───────────┘
                          │
                    ┌─────▼─────┐
                    │ Transport │
                    │ (WebSocket│
                    │ /Memory)  │
                    └───────────┘
```

### Message Flow (1:1 Chat)

```
Alice                    SDK                     Bob
  │                       │                       │
  ├─ sendMessage() ──────▶│                       │
  │                       ├─ encrypt (Olm) ──────▶│
  │                       ├─ store message ──────▶│
  │                       ├─ queue if offline ───▶│
  │                       ├─ send via transport ─▶│──────▶ WebSocket
  │                       │                       │
  │                       │◀──── receive ─────────┤◀────── WebSocket
  │                       ├─ emit MESSAGE_RECEIVED│
  │                       ├─ store message ──────▶│
  │                       │                       │
  │                       │                       ├─ decryptMessage()
  │                       │◀─ decrypt (Olm) ──────┤
  │                       │                       │
  │                       ├─ "Hello Bob!" ───────▶│
```

### Connection Lifecycle

```
┌──────────────┐
│ DISCONNECTED │
└──────┬───────┘
       │ connect()
       ▼
┌──────────────┐     timeout/error     ┌──────────────┐
│  CONNECTING  │─────────────────────▶│    FAILED    │
└──────┬───────┘                       └──────────────┘
       │ onopen
       ▼
┌──────────────┐     onclose           ┌──────────────┐
│  CONNECTED   │─────────────────────▶│ RECONNECTING │
└──────┬───────┘                       └──────┬───────┘
       │                                      │
       │ heartbeat (30s)                     │ exponential
       │ ping/pong                           │ backoff
       │                                      │
       └──────────────────────────────────────┘
```

---

## 🚀 Quick Start

### Basic Setup

```typescript
import { 
  ChatSDK, 
  InMemoryUserStore, 
  InMemoryKeyStore,
  InMemoryKeyDirectory,
  InMemoryMessageStore, 
  InMemoryGroupStore,
  LogLevel 
} from 'chatly-sdk';
import { LocalStorageProvider } from 'chatly-sdk/node';

// Initialize SDK
const sdk = new ChatSDK({
  userStore: new InMemoryUserStore(),
  keyStore: new InMemoryKeyStore(), // Development only: keys are lost on exit
  keyDirectory: new InMemoryKeyDirectory(),
  messageStore: new InMemoryMessageStore(),
  groupStore: new InMemoryGroupStore(),
  storageProvider: new LocalStorageProvider('./uploads'), // Optional: S3 or Local
  logLevel: LogLevel.WARN, // Optional: DEBUG, INFO, WARN (default), ERROR, NONE
});

// Create a user
const alice = await sdk.createUser('alice');
await sdk.setCurrentUser(alice);
```

### 1:1 Chat Example

```typescript
// Create users
const alice = await sdk.createUser('alice');
const bob = await sdk.createUser('bob');

// Start a chat session
await sdk.setCurrentUser(alice);
const session = await sdk.startSession(alice, bob);

// Send a message
const message = await sdk.sendMessage(session, 'Hello Bob!');
console.log('Message sent:', message.id);

// Bob receives and decrypts
await sdk.setCurrentUser(bob);
const messages = await sdk.getMessagesForUser(bob.id);
for (const msg of messages) {
  const plaintext = await sdk.decryptMessage(msg, bob);
  console.log('Received:', plaintext); // "Hello Bob!"
}
```

### Group Chat Example

```typescript
// Create users
const alice = await sdk.createUser('alice');
const bob = await sdk.createUser('bob');
const charlie = await sdk.createUser('charlie');

// Create a group
const group = await sdk.createGroup('Team Chat', [alice, bob, charlie]);

// Alice sends a message
await sdk.setCurrentUser(alice);
await sdk.sendMessage(group, 'Hello team!');

// Bob and Charlie can decrypt
await sdk.setCurrentUser(bob);
const messages = await sdk.getMessagesForGroup(group.group.id);
for (const msg of messages) {
  const plaintext = await sdk.decryptMessage(msg, bob);
  console.log('Bob received:', plaintext);
}
```

### Media Sharing Example

```typescript
import { createMediaAttachment, decodeBase64ToBlob } from 'chatly-sdk';

// Create users and session
const alice = await sdk.createUser('alice');
const bob = await sdk.createUser('bob');
const session = await sdk.startSession(alice, bob);

// Send an image
await sdk.setCurrentUser(alice);
const imageFile = new File([imageBlob], 'photo.jpg', { type: 'image/jpeg' });
const imageMedia = await createMediaAttachment(imageFile);
await sdk.sendMediaMessage(session, 'Check out this photo!', imageMedia);

// Bob receives and decrypts
await sdk.setCurrentUser(bob);
const messages = await sdk.getMessagesForUser(bob.id);
for (const msg of messages) {
  if (msg.type === 'media' && msg.media) {
    const { text, media } = await sdk.decryptMediaMessage(msg, bob);
    console.log('Caption:', text);
    console.log('Media type:', media.type);
    console.log('Filename:', media.metadata.filename);
    console.log('Size:', media.metadata.size);
    
    // Convert back to file
    const blob = decodeBase64ToBlob(media.data!, media.metadata.mimeType);
    // Use blob as needed (display, download, etc.)
  }
}
```

---

## 📁 Media Sharing

Send encrypted images, audio, video, and documents.

### Supported Media Types

| Type | Formats | Max Size |
|------|---------|----------|
| **Images** | JPEG, PNG, GIF, WebP | 10 MB |
| **Audio** | MP3, MP4, OGG, WAV, WebM | 16 MB |
| **Video** | MP4, WebM, OGG | 100 MB |
| **Documents** | PDF, DOC, DOCX, XLS, XLSX, TXT | 100 MB |

Recipients get any other type as a `document` of type `application/octet-stream`, because a web page or an SVG could run a script in your app.

### Sending Media

```typescript
import { createMediaAttachment, MediaType } from 'chatly-sdk';

// From a File object
const file = new File([blob], 'document.pdf', { type: 'application/pdf' });
const media = await createMediaAttachment(file);

// Send in 1:1 chat
await sdk.sendMediaMessage(session, 'Here is the document', media);

// Send in group chat
await sdk.sendMediaMessage(groupSession, 'Team photo!', media);
```

### Receiving Media

```typescript
// Get messages
const messages = await sdk.getMessagesForUser(userId);

// Check for media messages
for (const msg of messages) {
  if (msg.type === 'media' && msg.media) {
    // Decrypt media message
    const { text, media } = await sdk.decryptMediaMessage(msg, currentUser);
    
    // Access media data
    console.log('Caption:', text);
    console.log('Type:', media.type); // 'image', 'audio', 'video', 'document'
    console.log('Filename:', media.metadata.filename);
    console.log('Size:', media.metadata.size);
    console.log('MIME type:', media.metadata.mimeType);
    
    // For images/videos
    if (media.metadata.width) {
      console.log('Dimensions:', media.metadata.width, 'x', media.metadata.height);
    }
    
    // Thumbnail (for images/videos)
    if (media.metadata.thumbnail) {
      const thumbnailBlob = decodeBase64ToBlob(
        media.metadata.thumbnail,
        'image/jpeg'
      );
    }
    
    // Convert to Blob for use
    const blob = decodeBase64ToBlob(media.data!, media.metadata.mimeType);
    const url = URL.createObjectURL(blob);
    // Use URL for display, download, etc.
  }
}
```

### Media Utilities

```typescript
import {
  createMediaAttachment,
  encodeFileToBase64,
  decodeBase64ToBlob,
  validateMediaFile,
  formatFileSize,
  MediaType,
  ValidationError,
  SUPPORTED_MIME_TYPES,
  FILE_SIZE_LIMITS
} from 'chatly-sdk';

// Validate before sending
try {
  validateMediaFile(file);
  console.log('File is valid');
} catch (error) {
  if (error instanceof ValidationError) console.error('Invalid file:', error.message);
}

// Manual encoding/decoding
const base64 = await encodeFileToBase64(file);
const blob = decodeBase64ToBlob(base64, 'image/jpeg');

// Format file size
const sizeStr = formatFileSize(1024 * 1024); // "1.0 MB"

// Check supported types
console.log('Supported image types:', SUPPORTED_MIME_TYPES.image);
console.log('Max video size:', FILE_SIZE_LIMITS.video); // 100 MB
```

### 📦 Media Storage & Offloading

To prevent database bloat, large media files are automatically offloaded to a storage provider. The SDK encrypts the file locally, then uploads the ciphertext.

#### Local Storage
Store files on the server's local filesystem:

```typescript
import { LocalStorageProvider } from 'chatly-sdk/node';

const storage = new LocalStorageProvider('./uploads');
const sdk = new ChatSDK({ ...options, storageProvider: storage });
```

#### AWS S3 Storage
Store files in an S3 bucket:

```typescript
import { S3StorageProvider } from 'chatly-sdk/s3'; // npm install @aws-sdk/client-s3

const storage = new S3StorageProvider({
  region: 'us-east-1',
  bucket: 'my-chat-app-media',
  credentials: {
    accessKeyId: '...',
    secretAccessKey: '...'
  }
});
const sdk = new ChatSDK({ ...options, storageProvider: storage });
```

### Media Encryption

All media files are **encrypted before upload**:

1. **Separate Encryption**: Each file has its own random key, sent inside the encrypted message with its name, type and thumbnail.
2. **Offloading**: Encrypted data is sent to the `StorageProvider`, leaving only a small reference in the database.
3. **Automatic Management**: The SDK automatically downloads and decrypts media when needed.
4. **Cleanup**: Deleting a message automatically triggers deletion of the remote file.

```jsonc
// Message in database now looks like this:
{
  "id": "msg_123",
  "type": "media",
  "media": {
    "storage": "s3",
    "storageKey": "session_id/random-id",
    "data": undefined, // Raw data is removed from DB
    "metadata": { ... } // Placeholders until decrypted
  }
}
```

### Example: Sending an Image

```typescript
// Browser environment
const input = document.querySelector<HTMLInputElement>('input[type="file"]')!;
const file = input.files![0]!;

// Create media attachment (validates, encodes, generates thumbnail)
const media = await createMediaAttachment(file);

// Send with caption
await sdk.sendMediaMessage(session, 'Check this out!', media);
```

### Example: Displaying Received Images

```typescript
// Get and decrypt media message
const { text, media } = await sdk.decryptMediaMessage(message, currentUser);

// Create blob and display
const blob = decodeBase64ToBlob(media.data!, media.metadata.mimeType);
const url = URL.createObjectURL(blob);

// Show image
const img = document.createElement('img');
img.src = url;
document.body.appendChild(img);

// Show thumbnail first (faster)
if (media.metadata.thumbnail) {
  const thumbBlob = decodeBase64ToBlob(media.metadata.thumbnail, 'image/jpeg');
  const thumbUrl = URL.createObjectURL(thumbBlob);
  img.src = thumbUrl; // Show thumbnail
  
  // Load full image
  img.onload = () => {
    URL.revokeObjectURL(thumbUrl);
    img.src = url; // Replace with full image
  };
}
```

---

## 🎯 Event-Driven Architecture


The SDK extends `EventEmitter` and emits events for all state changes:

```typescript
import { EVENTS, ConnectionState } from 'chatly-sdk';

// Message events
sdk.on(EVENTS.MESSAGE_SENT, (message) => {
  console.log('✅ Message sent:', message.id);
  updateUI('sent', message);
});

sdk.on(EVENTS.MESSAGE_RECEIVED, (message) => {
  console.log('📨 Message received:', message.id);
  notifyUser(message);
});

sdk.on(EVENTS.MESSAGE_FAILED, (message, error, { willRetry }) => {
  // The SDK tries again by itself, unless the server refused the message for good
  updateUI(willRetry ? 'waiting' : 'failed', message);
});

// Receipts: { messageId, userId, timestamp }, one per recipient
sdk.on(EVENTS.MESSAGE_DELIVERED, (receipt) => saveReceipt('delivered', receipt));
sdk.on(EVENTS.MESSAGE_READ, (receipt) => saveReceipt('read', receipt));

// When the user has seen messages. Leave it out to not send read receipts.
sdk.markAsRead(visibleMessages);

// Connection events
sdk.on(EVENTS.CONNECTION_STATE_CHANGED, (state) => {
  switch (state) {
    case ConnectionState.CONNECTED:
      console.log('🟢 Connected');
      break;
    case ConnectionState.RECONNECTING:
      console.log('🟡 Reconnecting...');
      break;
    case ConnectionState.DISCONNECTED:
      console.log('🔴 Disconnected');
      break;
    case ConnectionState.FAILED:
      console.log('💥 Connection failed');
      break;
  }
});

// User and group events
sdk.on(EVENTS.USER_CREATED, (user) => {
  console.log('👤 User created:', user.username);
});

sdk.on(EVENTS.SESSION_CREATED, (session) => {
  console.log('💬 Session created:', session.id);
});

sdk.on(EVENTS.GROUP_CREATED, (group) => {
  console.log('👥 Group created:', group.group.name);
});

// Error handling
sdk.on(EVENTS.ERROR, (error) => {
  console.error('⚠️ SDK error:', error);
  if (error.retryable) {
    // Retry the operation
  }
});
```

---

## 🔌 WebSocket Integration

### Client-Side Setup

```typescript
import { ChatSDK, ServerKeyDirectory, WebSocketClient } from 'chatly-sdk';

// Create WebSocket transport
const transport = new WebSocketClient('wss://your-server.com/ws', {
  // Runs for every connection. Return a short-lived token from your backend.
  getToken: async () => (await fetch('/api/chat-token', { method: 'POST' })).text(),
});

const sdk = new ChatSDK({
  userStore: new InMemoryUserStore(),
  keyStore: new InMemoryKeyStore(), // Development only: keys are lost on exit
  keyDirectory: new ServerKeyDirectory(transport), // Same connection
  messageStore: new InMemoryMessageStore(),
  groupStore: new InMemoryGroupStore(),
  transport, // Add transport
});

// Set current user (automatically connects WebSocket)
await sdk.setCurrentUser(user);
await sdk.publishKeys(); // So that others can start a chat with this user

// Listen for connection state
sdk.on(EVENTS.CONNECTION_STATE_CHANGED, (state) => {
  console.log('Connection:', state);
});

// Receive messages in real-time
sdk.on(EVENTS.MESSAGE_RECEIVED, async (message) => {
  const plaintext = await sdk.decryptMessage(message, currentUser);
  displayMessage(plaintext);
});
```

### Server-Side Setup (Node.js)

[`chatly-sdk/server`](./docs/server.md) is a relay server for this client. It signs users in, delivers messages, and keeps them for users who are offline.

```typescript
import { ChatServer } from 'chatly-sdk/server';
import { createRemoteJWKSet, jwtVerify } from 'jose'; // Or any other way to check a token

const jwks = createRemoteJWKSet(new URL('https://auth.example.com/.well-known/jwks.json'));

const server = await ChatServer.start({
  port: 8080,

  // Required: who does this token belong to?
  authenticate: async (token) => {
    const { payload } = await jwtVerify(token, jwks, {
      issuer: 'https://auth.example.com',
      audience: 'chat',
    });
    return { userId: payload.sub!, expiresAt: payload.exp! * 1000 };
  },

  // Required for groups: who is a member right now?
  getGroupMembers: async (groupId) => {
    const group = await groupStore.findById(groupId);
    return group?.members.map((member) => member.id);
  },
});
```

It has [rate limits](./docs/server.md#rate-limits), can [run on several servers](./docs/server.md#several-servers), and keeps waiting messages in memory unless you give it a queue. Behind a reverse proxy, set `clientAddress`. [Example 04](./examples/04-live-chat) runs it with two users.

---

## 📹 Calls

Audio and video calls with screen sharing, 1:1 and in groups, are a separate import. They are **experimental**, and like the rest, no independent third party has audited them ([#22](https://github.com/bharath-arch/chatly-sdk/issues/22)).

```typescript
import { serverIceServers } from 'chatly-sdk';
import { CallManager } from 'chatly-sdk/calls';

const calls = new CallManager(sdk, { iceServers: serverIceServers(transport) });

calls.on('incoming', async (call) => {
  await call.accept();
  await call.local.turnOnMicrophone();
});

const call = await calls.call(contact.id, { video: true });
await call.local.turnOnCamera();
```

The [guide](./docs/calls.md) shows how to display videos, share a screen, choose devices, make group calls and set up the servers. [Example 09](./examples/09-video-call) is a small app to try.

---

## 🗄️ Database Integration

Your database is connected through adapters: small classes that save and load. There are four, and all of them hold data that your server may see: [`UserStoreAdapter`](./docs/api/chatly-sdk.md#userstoreadapter), [`MessageStoreAdapter`](./docs/api/chatly-sdk.md#messagestoreadapter), [`GroupStoreAdapter`](./docs/api/chatly-sdk.md#groupstoreadapter) and [`KeyDirectoryAdapter`](./docs/api/chatly-sdk.md#keydirectoryadapter). Private keys go into a [`KeyStore`](#1-secure-key-storage) on the device instead.

### What adapters must do

- **Save every field of a message**, including `type` and `media`. Without `media`, files are lost.
- **Leave room.** The `ciphertext` of a group message can be 400 KB. In MySQL, use `MEDIUMTEXT`.
- **Do not change a message.** Its ID, sender, recipient, time and type are part of the encryption, so it cannot be read afterwards. A time that comes back as text is fine.
- **Return the current members** from `GroupStoreAdapter.findById()`, with their profiles. They decide who gets the key for new messages. Do not cache them.
- **Sort by `timestamp`** in `listByUser()` and `listByGroup()`, and index them by recipient or group and time.
- **Check on your server who is asking.** A client must not read other people's messages, or add itself to a group.
- **Hand out each one-time key once** from `KeyDirectoryAdapter.claimKeys()`, also when two requests come at the same time.

### PostgreSQL

[Example 06](./examples/06-postgresql-integration) has a complete [schema](./examples/06-postgresql-integration/schema.sql) and all [four adapters](./examples/06-postgresql-integration/adapters). Other SQL databases need the same tables, with their own types in place of `JSONB` and `text[]`.

### MongoDB

A message can be saved as it is, which also keeps fields that later versions add:

```typescript
import type { Collection } from 'mongodb';
import type { Message, MessageStoreAdapter } from 'chatly-sdk';

type Stored = Omit<Message, 'id'> & { _id: string };

const toMessage = ({ _id, ...message }: Stored): Message => ({ id: _id, ...message });

export class MongoDBMessageStore implements MessageStoreAdapter {
  constructor(private readonly messages: Collection<Stored>) {}

  async create(message: Message): Promise<Message> {
    const { id, ...rest } = message;
    await this.messages.insertOne({ _id: id, ...rest });
    return message;
  }

  async findById(id: string): Promise<Message | undefined> {
    const found = await this.messages.findOne({ _id: id });
    return found ? toMessage(found) : undefined;
  }

  async listByUser(userId: string): Promise<Message[]> {
    const found = this.messages.find({ $or: [{ senderId: userId }, { receiverId: userId }] });
    return (await found.sort({ timestamp: 1 }).toArray()).map(toMessage);
  }

  async listByGroup(groupId: string): Promise<Message[]> {
    return (await this.messages.find({ groupId }).sort({ timestamp: 1 }).toArray()).map(toMessage);
  }

  async delete(id: string): Promise<void> {
    await this.messages.deleteOne({ _id: id });
  }
}
```

---

## ⚛️ React Integration

### Context Provider

```typescript
// contexts/SDKContext.tsx
import React, { createContext, useContext, useState, useEffect } from 'react';
import {
  ChatSDK, ConnectionState, EVENTS, IndexedDBKeyStore, InMemoryGroupStore, InMemoryMessageStore, InMemoryUserStore,
  ServerKeyDirectory, WebSocketClient,
} from 'chatly-sdk';
import type { UserProfile } from 'chatly-sdk';

// Returns a short-lived token from your backend
const getToken = async () => (await fetch('/api/chat-token', { method: 'POST' })).text();

function createSDK() {
  const transport = new WebSocketClient('wss://your-server.com/ws', { getToken });
  return new ChatSDK({
    keyStore: new IndexedDBKeyStore(),
    keyDirectory: new ServerKeyDirectory(transport),
    transport,
    // Replace these with adapters that call your backend
    userStore: new InMemoryUserStore(),
    messageStore: new InMemoryMessageStore(),
    groupStore: new InMemoryGroupStore(),
  });
}

interface SDKContextType {
  sdk: ChatSDK;
  currentUser: UserProfile | null;
  connectionState: ConnectionState;
  setCurrentUser: (user: UserProfile) => Promise<void>;
}

const SDKContext = createContext<SDKContextType | undefined>(undefined);

export function SDKProvider({ children }: { children: React.ReactNode }) {
  const [sdk] = useState(createSDK);
  
  const [currentUser, setCurrentUserState] = useState<UserProfile | null>(null);
  const [connectionState, setConnectionState] = useState<ConnectionState>(
    ConnectionState.DISCONNECTED
  );
  
  useEffect(() => {
    // Listen for connection state changes
    sdk.on(EVENTS.CONNECTION_STATE_CHANGED, setConnectionState);
    
    return () => {
      sdk.off(EVENTS.CONNECTION_STATE_CHANGED, setConnectionState);
    };
  }, [sdk]);
  
  const setCurrentUser = async (user: UserProfile) => {
    await sdk.setCurrentUser(user);
    await sdk.publishKeys();
    setCurrentUserState(user);
  };
  
  return (
    <SDKContext.Provider value={{ sdk, currentUser, connectionState, setCurrentUser }}>
      {children}
    </SDKContext.Provider>
  );
}

export function useSDK() {
  const context = useContext(SDKContext);
  if (!context) throw new Error('useSDK must be used within SDKProvider');
  return context;
}
```

### Custom Hook

```typescript
// hooks/useMessages.ts
import { useState, useEffect } from 'react';
import { EVENTS } from 'chatly-sdk';
import type { ChatSession, Message } from 'chatly-sdk';
import { useSDK } from '../contexts/SDKContext';

export interface ReadableMessage {
  id: string;
  /** Undefined if this device cannot read the message */
  text: string | undefined;
}

export function useMessages(session: ChatSession | null) {
  const { sdk, currentUser } = useSDK();
  const [messages, setMessages] = useState<ReadableMessage[]>([]);

  useEffect(() => {
    if (!session || !currentUser) return;
    let active = true;
    const participants = [session.userA.id, session.userB.id];
    const belongs = ({ senderId, receiverId }: Message) =>
      participants.includes(senderId) && participants.includes(receiverId ?? '');

    const show = async (message: Message) => {
      if (!belongs(message)) return;
      // One unreadable message must not hide the others
      const text = await sdk.decryptMessage(message, currentUser).catch(() => undefined);
      if (active) {
        setMessages((shown) => (shown.some(({ id }) => id === message.id) ? shown : [...shown, { id: message.id, text }]));
      }
    };

    setMessages([]);
    sdk.on(EVENTS.MESSAGE_RECEIVED, show);
    void (async () => {
      for (const message of await sdk.getMessagesForUser(currentUser.id)) await show(message);
    })();
    return () => {
      active = false;
      sdk.off(EVENTS.MESSAGE_RECEIVED, show);
    };
  }, [session, currentUser, sdk]);

  const sendMessage = async (text: string) => {
    if (!session) return;
    const { id } = await sdk.sendMessage(session, text);
    setMessages((shown) => [...shown, { id, text }]);
  };

  return { messages, sendMessage };
}
```

### Component Usage

```typescript
// components/ChatView.tsx
import React, { useState } from 'react';
import { ConnectionState } from 'chatly-sdk';
import type { ChatSession } from 'chatly-sdk';
import { useSDK } from '../contexts/SDKContext';
import { useMessages } from '../hooks/useMessages';

export function ChatView({ session }: { session: ChatSession }) {
  const { connectionState } = useSDK();
  const { messages, sendMessage } = useMessages(session);
  const [input, setInput] = useState('');

  const handleSend = async () => {
    setInput('');
    await sendMessage(input);
  };

  return (
    <div>
      <div>{connectionState === ConnectionState.CONNECTED ? '🟢' : '🔴'} {connectionState}</div>
      {messages.map(({ id, text }) => (
        <div key={id}>{text ?? 'This message cannot be read on this device'}</div>
      ))}
      <input
        value={input}
        onChange={(event) => setInput(event.target.value)}
        onKeyDown={(event) => event.key === 'Enter' && void handleSend()}
      />
    </div>
  );
}
```

---

## 🛡️ Error Handling

The SDK uses typed errors for better error handling:

```typescript
import { 
  ValidationError, 
  NetworkError, 
  SessionError,
  EncryptionError,
  StorageError 
} from 'chatly-sdk';

try {
  await sdk.sendMessage(session, 'Hello');
} catch (error) {
  if (error instanceof ValidationError) {
    // Show validation error to user
    alert(`Invalid input: ${error.message}`);
  } else if (error instanceof NetworkError) {
    // Network error - check if retryable
    if (error.retryable) {
      console.log('Will retry automatically');
    } else {
      alert('Network error - please check your connection');
    }
  } else if (error instanceof SessionError) {
    // Session error - user not logged in
    redirectToLogin();
  } else if (error instanceof EncryptionError) {
    // Encryption failed - keys may be corrupted
    console.error('Encryption error:', error.details);
  } else if (error instanceof StorageError) {
    // Database error
    console.error('Storage error:', error.details);
  }
}
```

---

## 📊 API Reference

The complete reference is generated from the code: **[docs/api](./docs/api/README.md)**. Start with [`ChatSDK`](./docs/api/chatly-sdk.md#chatsdk) and its [options](./docs/api/chatly-sdk.md#chatsdkconfig).

### Events

| Event | Payload | Description |
|-------|---------|-------------|
| `message:sent` | `Message` | Message sent successfully |
| `message:received` | `Message` | Message received |
| `message:failed` | `Message, Error, { willRetry }` | Sending failed; `willRetry` is false if it was refused for good |
| `message:delivered` | `MessageReceipt` | A recipient's device decrypted a message |
| `message:read` | `MessageReceipt` | A recipient read a message |
| `connection:state` | `ConnectionState` | Connection state changed |
| `session:created` | `ChatSession` | Chat session created |
| `group:created` | `GroupSession` | Group created |
| `group:updated` | `GroupSession` | Member added or removed on this device |
| `group:members-changed` | `GroupMembersChange` | Someone else changed the members; noticed on the next message |
| `user:created` | `UserProfile` | User created |
| `error` | `Error` | SDK error occurred |

---

## 🔒 Security Best Practices

### 1. Secure Key Storage

`createUser()` saves the private key in the `keyStore` and returns only the public profile. Run the SDK on the user's device: if it runs on your server, the key store is on your server too.

| Key store | Use it for | Protection |
|---|---|---|
| `IndexedDBKeyStore` | Browsers | AES-256-GCM under a non-extractable WebCrypto key |
| `EncryptedFileKeyStore` | Node.js | AES-256-GCM under a key derived from a passphrase with scrypt |
| `InMemoryKeyStore` | Tests and demos | None; keys are lost on exit |

```typescript
import { EncryptedFileKeyStore } from 'chatly-sdk/node';

const keyStore = new EncryptedFileKeyStore({
  directory: '/path/on/this/device',
  passphrase, // From the user or a secret manager. It cannot be recovered.
});
```

For anything else, implement the `KeyStore` interface.

#### Message encryption (v3.0)

1:1 messages use Olm sessions from [vodozemac](./docs/adr/0001-crypto-foundation.md), and group messages use Megolm. Every message has its own key and is bound to its ID, sender, recipient or group, and time.

```typescript
const sdk = new ChatSDK({ /* ... */ keyStore, keyDirectory });

await sdk.setCurrentUser(user);
await sdk.publishKeys(); // On every start, and from time to time while running

try {
  const session = await sdk.startSession(user, contact);
  await sdk.sendMessage(session, 'Hello!');
} catch (error) {
  if (error instanceof IdentityChangedError) {
    // The contact reinstalled, or someone is impersonating them. Ask the user first:
    // await sdk.trustNewIdentity(contact.id);
  }
}
```

- **Keys are exchanged through a `keyDirectory`.** With [`chatly-sdk/server`](./docs/server.md#encryption-keys), pass `new ServerKeyDirectory(transport)`. With your own server, implement `KeyDirectoryAdapter`: it must check that users only publish their own keys, hand out each one-time key once, and rate-limit `claimKeys()`. See the [PostgreSQL adapter](./examples/06-postgresql-integration/adapters/keyDirectory.js). `InMemoryKeyDirectory` is for tests.
- **Messages are readable only on the device that sent or received them.** Olm can decrypt each one only once, so the SDK keeps an encrypted copy in the `keyStore`; for groups it keeps the keys. If the key store is lost, so is the history.
- **One installation per user.** If another one already published keys, `publishKeys()` throws. `publishKeys({ replaceIdentity: true })` replaces them, for example after a reinstall. Messages sent to the old keys cannot be read on the new installation, and contacts get an `IdentityChangedError`.
- **Groups:** each sender has a random key per group, and gives it to every member over 1:1 encryption. It is replaced when members change (`addGroupMember()`, `removeGroupMember()`), after 100 messages, and after 7 days. New members cannot read earlier messages, and removed ones cannot read later ones.
- **Your server decides who is in a group.** `GroupStoreAdapter.findById()` must return the current members, and a dishonest server could add someone, who would then get the key for new messages. Use [`confirmNewMembers`](#verify-contacts-and-group-members-v30), check who may change members, and that a sender is a member before relaying a message.
- **Every group member needs published keys.** Sending fails with an error that names a member who has none, or whose identity changed.
- **A contact's identity is trusted on first use.** A dishonest server can impersonate someone from the first message, unless you [verify the contact](#verify-contacts-and-group-members-v30).
- **Receipts are encrypted messages too.** The server sees that something was sent back, but not what. Events are not repeated, so save them in your handler. A read receipt can arrive without a delivery receipt, and implies it.
- **Sort a conversation by `timestamp`.** It is later than that of every message the sender had seen, so replies follow what they answer.
- **Do not run two processes on the same key store.** They can overwrite each other's state, which breaks sessions and can reuse message keys. Browser tabs are fine with `IndexedDBKeyStore`; your own `KeyStore` needs a `lockName` for that.
- **2.x messages** are refused unless you set `readLegacyMessages: true`. See the [migration guide](./docs/migration-v2-to-v3.md).

#### Verify contacts and group members (v3.0)

Two people who compare safety numbers know that no server is in between. The number has 60 digits and is the same on both devices. Show it as text to read out loud, or as a QR code to scan.

```typescript
const number = await sdk.getSafetyNumber(contact.id); // "12345 67890 ..."

// Pass the number scanned from the contact's device
await sdk.verifyContact(contact.id, scannedNumber); // Throws if it does not match
await sdk.isContactVerified(contact.id); // true, until the contact's identity changes
```

- Compare in person or on a call, not in the chat itself: whoever is in between could change it there.
- After an `IdentityChangedError`, `getSafetyNumber()` returns the number for the new identity, and a successful `verifyContact()` accepts it. `error.wasVerified` says whether the user had verified the old one, which deserves a stronger warning.
- If the user compares by eye instead of scanning, pass the number you showed them, once they confirm that both are the same.

The server also decides who is in a group. Tell your users when that changes:

```typescript
const sdk = new ChatSDK({
  /* ... */
  // Asked before new members get a key. Return false to not send the message.
  confirmNewMembers: ({ groupId, added }) => askUser(groupId, added),
});

// Without confirmNewMembers, the message is sent, and this reports the change
sdk.on('group:members-changed', ({ groupId, added, removed }) => { /* "X was added" */ });
```

Changes are noticed when the user sends a message, compared with their previous one. The user's own `addGroupMember()` and `removeGroupMember()` are not reported. Members a group had before the user's first message cannot be checked.

### 2. Use HTTPS/WSS

```typescript
// ❌ DON'T: Use unencrypted connections
const insecure = new WebSocketClient('ws://server.com', { getToken });

// ✅ DO: Use secure WebSocket
const transport = new WebSocketClient('wss://server.com', { getToken });
```

### 3. Validate All Input

```typescript
// ✅ SDK automatically validates
await sdk.createUser('alice'); // ✅ Valid
await sdk.createUser('ab'); // ❌ Throws ValidationError
await sdk.sendMessage(session, ''); // ❌ Throws ValidationError
```

### 4. Handle Errors Properly

```typescript
// ✅ Use typed errors
sdk.on(EVENTS.ERROR, (error) => {
  if (error instanceof NetworkError && error.retryable) {
    // Will retry automatically
  } else {
    // Log to error tracking service
    Sentry.captureException(error);
  }
});
```

---

## 🧪 Testing

```bash
# Run tests
npm test

# Watch mode
npm run test:watch

# Coverage
npm run test:coverage
```

### Example Test

```typescript
import {
  ChatSDK, InMemoryGroupStore, InMemoryKeyDirectory, InMemoryKeyStore, InMemoryMessageStore, InMemoryUserStore,
} from 'chatly-sdk';

describe('ChatSDK', () => {
  it('should create and decrypt messages', async () => {
    const sdk = new ChatSDK({
      userStore: new InMemoryUserStore(),
      keyStore: new InMemoryKeyStore(),
      keyDirectory: new InMemoryKeyDirectory(),
      messageStore: new InMemoryMessageStore(),
      groupStore: new InMemoryGroupStore(),
    });

    const alice = await sdk.createUser('alice');
    const bob = await sdk.createUser('bob');
    const session = await sdk.startSession(alice, bob);
    
    await sdk.setCurrentUser(alice);
    const message = await sdk.sendMessage(session, 'Hello!');
    
    const decrypted = await sdk.decryptMessage(message, bob);
    expect(decrypted).toBe('Hello!');
  });
});
```

---

## 📚 Examples

Check out the [examples](./examples) directory for complete implementations:

- **Basic Chat** - Simple 1:1 messaging
- **Group Chat** - Multi-user groups
- **Offline Messaging** - Reading messages that arrived earlier
- **Live Chat** - Two users connected through `chatly-sdk/server`
- **Hybrid Messaging** - Watching the connection and the outbox
- **Video Call** - 1:1 calls with screen sharing in the browser (experimental)
- **PostgreSQL** - Schema and adapters
- **Customer Support** - A chat between customers and agents

---

## 🤝 Contributing

Contributions are welcome! Please read our [Contributing Guide](CONTRIBUTING.md) for details.

---

## 📄 License

MIT © [Bharath](https://github.com/bharath-arch)

---

## 🔗 Links

- [NPM Package](https://www.npmjs.com/package/chatly-sdk)
- [GitHub Repository](https://github.com/bharath-arch/chatly-sdk)
- [API reference](./docs/api/README.md) and [migration guide](./docs/migration-v2-to-v3.md)
- [Issue Tracker](https://github.com/bharath-arch/chatly-sdk/issues)

---

## 📞 Support

- **Issues**: [GitHub Issues](https://github.com/bharath-arch/chatly-sdk/issues)
- **Discussions**: [GitHub Discussions](https://github.com/bharath-arch/chatly-sdk/discussions)

---

**Built with ❤️ for secure, private messaging**
