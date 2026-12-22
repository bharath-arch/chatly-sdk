# 🔐 Chatly SDK

Encrypted chat SDK (beta) with WhatsApp-style features, event-driven architecture, and automatic reconnection.

> [!WARNING]
> **Beta: not yet safe for sensitive data.** Chatly 2.x is under active development and has known security issues that are being fixed for v3.0:
> group keys are derived from the group ID ([#4](https://github.com/bharath-arch/chatly-sdk/issues/4)),
> private keys are persisted through the user store (fixed in the v3.0 code on this branch, see the [migration guide](./docs/migration-v2-to-v3.md)),
> and there is no reference server or connection authentication yet ([#13](https://github.com/bharath-arch/chatly-sdk/issues/13), [#14](https://github.com/bharath-arch/chatly-sdk/issues/14)).
> Until these are fixed and the crypto has had an external review, do not treat messages as end-to-end encrypted.
> See the [roadmap](https://github.com/bharath-arch/chatly-sdk/issues/24) and the [threat model](./SECURITY.md#threat-model). To report a vulnerability, see [SECURITY.md](./SECURITY.md).

You can find the sample project repository here: [Chatly SDK Sample Project](https://github.com/bharath-arch/chatly-sdk-demo.git)


[![npm version](https://img.shields.io/npm/v/chatly-sdk.svg)](https://www.npmjs.com/package/chatly-sdk)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## ✨ Features

### 🔐 Security
- **Message Encryption** - Olm for 1:1 chats, Megolm for groups, AES-256-GCM for media (beta, see warning above)
- **Per-User Identity Keys** - Unique cryptographic identity
- **Session-Based Encryption** - Encrypted 1:1 and group messaging
- **Input Validation** - Protection against injection attacks
- **Configurable Media Storage** - Offload encrypted files to S3 or Local storage

### 💬 Messaging
- **1:1 Chat** - Encrypted direct messaging
- **Group Chat** - Multi-user encrypted groups (2-256 members)
- **Outbox** - Unsent messages are kept, encrypted, and sent in order once possible
- **Receipts** - Encrypted delivery and read receipts

### 🌐 Connectivity
- **Auto-Reconnection** - Exponential backoff (up to 30 seconds), until it works
- **Heartbeat Monitoring** - Connection health checks
- **Connection States** - Disconnected, connecting, connected, reconnecting, failed
- **Event-Driven** - Real-time events for all state changes

### 🛠️ Developer Experience
- **TypeScript First** - Full type safety
- **Event Emitter** - React to SDK events
- **Adapter Pattern** - Flexible storage and transport
- **Comprehensive Tests** - 40+ test cases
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

### 5. **Encryption (Beta)**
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
| `chatly-sdk` | Everything except the two below | Node.js 22+, Chrome, Firefox |
| `chatly-sdk/node` | `EncryptedFileKeyStore`, `LocalStorageProvider` | Node.js 22+ |
| `chatly-sdk/s3` | `S3StorageProvider`; also run `npm install @aws-sdk/client-s3` | Wherever the AWS SDK does |
| `chatly-sdk/browser` | The same as `chatly-sdk`, as one file for pages without a bundler | Chrome, Firefox |

ES modules and CommonJS (`require`) both work. In browsers:

- Use `IndexedDBKeyStore`. Several tabs can share it.
- The page must be served over HTTPS, or from `localhost`, because browsers offer their cryptography only there.
- A Content Security Policy must allow `script-src 'wasm-unsafe-eval'`, because the encryption is compiled to WebAssembly. This does not allow `eval()`.

**React Native is not supported yet.** The SDK needs WebAssembly, `crypto.subtle` and `crypto.getRandomValues`, and has not been tested there. See [#11](https://github.com/bharath-arch/chatly-sdk/issues/11).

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
sdk.setCurrentUser(alice);
```

### 1:1 Chat Example

```typescript
// Create users
const alice = await sdk.createUser('alice');
const bob = await sdk.createUser('bob');

// Start a chat session
sdk.setCurrentUser(alice);
const session = await sdk.startSession(alice, bob);

// Send a message
const message = await sdk.sendMessage(session, 'Hello Bob!');
console.log('Message sent:', message.id);

// Bob receives and decrypts
sdk.setCurrentUser(bob);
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
sdk.setCurrentUser(alice);
await sdk.sendMessage(group, 'Hello team!');

// Bob and Charlie can decrypt
sdk.setCurrentUser(bob);
const messages = await sdk.getMessagesForGroup(group.group.id);
for (const msg of messages) {
  const plaintext = await sdk.decryptMessage(msg, bob);
  console.log('Bob received:', plaintext);
}
```

### Media Sharing Example

```typescript
import { createMediaAttachment } from 'chatly-sdk';

// Create users and session
const alice = await sdk.createUser('alice');
const bob = await sdk.createUser('bob');
const session = await sdk.startSession(alice, bob);

// Send an image
sdk.setCurrentUser(alice);
const imageFile = new File([imageBlob], 'photo.jpg', { type: 'image/jpeg' });
const imageMedia = await createMediaAttachment(imageFile);
await sdk.sendMediaMessage(session, 'Check out this photo!', imageMedia);

// Bob receives and decrypts
sdk.setCurrentUser(bob);
const messages = await sdk.getMessagesForUser(bob.id);
for (const msg of messages) {
  if (msg.type === 'media' && msg.media) {
    const { text, media } = await sdk.decryptMediaMessage(msg, bob);
    console.log('Caption:', text);
    console.log('Media type:', media.type);
    console.log('Filename:', media.metadata.filename);
    console.log('Size:', media.metadata.size);
    
    // Convert back to file
    const blob = decodeBase64ToBlob(media.data, media.metadata.mimeType);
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
    const blob = decodeBase64ToBlob(media.data, media.metadata.mimeType);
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
  SUPPORTED_MIME_TYPES,
  FILE_SIZE_LIMITS
} from 'chatly-sdk';

// Validate before sending
try {
  validateMediaFile(file);
  console.log('File is valid');
} catch (error) {
  console.error('Invalid file:', error.message);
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
const sdk = new ChatSDK({ storageProvider: storage, ... });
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
const sdk = new ChatSDK({ storageProvider: storage, ... });
```

### Media Encryption

All media files are **encrypted before upload**:

1. **Separate Encryption**: Each file has its own random key, sent inside the encrypted message with its name, type and thumbnail.
2. **Offloading**: Encrypted data is sent to the `StorageProvider`, leaving only a small reference in the database.
3. **Automatic Management**: The SDK automatically downloads and decrypts media when needed.
4. **Cleanup**: Deleting a message automatically triggers deletion of the remote file.

```typescript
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
const input = document.querySelector('input[type="file"]');
const file = input.files[0];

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
const blob = decodeBase64ToBlob(media.data, media.metadata.mimeType);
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

[`@chatly/server`](./packages/server/README.md) is a relay server for this client. It signs users in, delivers messages, and keeps them for users who are offline.

```typescript
import { ChatServer } from '@chatly/server';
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

It has [rate limits](./packages/server/README.md#rate-limits), and keeps waiting messages in memory unless you give it a queue. Behind a reverse proxy, set `clientAddress`. [Example 04](./examples/04-live-chat) runs it with two users.

---

## 🗄️ Database Integration

The SDK uses the **Adapter Pattern** to support any database. You can implement custom storage adapters for your preferred database.

### Storage Adapter Interfaces

The SDK defines three adapter interfaces:

```typescript
// User storage (public profiles only, never private keys)
interface UserStoreAdapter {
  create(user: UserProfile): Promise<UserProfile>;
  findById(id: string): Promise<UserProfile | undefined>;
  save(user: StoredUser): Promise<void>;
  list(): Promise<UserProfile[]>;
}

// Message storage
interface MessageStoreAdapter {
  create(message: Message): Promise<Message>;
  findById(id: string): Promise<Message | undefined>; // Also used to find group keys
  listByUser(userId: string): Promise<Message[]>;
  listByGroup(groupId: string): Promise<Message[]>;
}

// Group storage
interface GroupStoreAdapter {
  create(group: Group): Promise<Group>;
  findById(id: string): Promise<Group | undefined>; // Must return the current members
  save(group: Group): Promise<void>;
  list(): Promise<Group[]>;
}
```

---

### PostgreSQL Implementation

#### Database Schema

```sql
-- Users table
CREATE TABLE users (
  id VARCHAR(255) PRIMARY KEY,
  username VARCHAR(50) NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Messages table
CREATE TABLE messages (
  id VARCHAR(255) PRIMARY KEY,
  sender_id VARCHAR(255) NOT NULL REFERENCES users(id),
  receiver_id VARCHAR(255) REFERENCES users(id),
  group_id VARCHAR(255),
  ciphertext TEXT NOT NULL,
  iv VARCHAR(255) NOT NULL,
  timestamp BIGINT NOT NULL,
  status VARCHAR(20) DEFAULT 'pending',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_receiver (receiver_id),
  INDEX idx_group (group_id),
  INDEX idx_timestamp (timestamp)
);

-- Groups table
CREATE TABLE groups (
  id VARCHAR(255) PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Group members table
CREATE TABLE group_members (
  group_id VARCHAR(255) NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  user_id VARCHAR(255) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (group_id, user_id)
);
```

#### Adapter Implementation

```typescript
import { Pool, PoolClient } from 'pg';
import { UserStoreAdapter, MessageStoreAdapter, GroupStoreAdapter } from 'chatly-sdk';
import type { UserProfile, StoredUser, Message, Group } from 'chatly-sdk';

// PostgreSQL User Store
export class PostgreSQLUserStore implements UserStoreAdapter {
  constructor(private pool: Pool) {}

  async create(user: UserProfile): Promise<UserProfile> {
    await this.pool.query(
      `INSERT INTO users (id, username, public_key) 
       VALUES ($1, $2, $3)`,
      [user.id, user.username, user.publicKey]
    );
    return user;
  }

  async findById(id: string): Promise<UserProfile | undefined> {
    const result = await this.pool.query(
      'SELECT id, username, public_key as "publicKey" FROM users WHERE id = $1',
      [id]
    );
    return result.rows[0];
  }

  async save(user: StoredUser): Promise<void> {
    await this.pool.query(
      `UPDATE users 
       SET username = $1, public_key = $2, updated_at = CURRENT_TIMESTAMP 
       WHERE id = $3`,
      [user.username, user.publicKey, user.id]
    );
  }

  async list(): Promise<UserProfile[]> {
    const result = await this.pool.query(
      'SELECT id, username, public_key as "publicKey" FROM users'
    );
    return result.rows;
  }
}

// PostgreSQL Message Store
export class PostgreSQLMessageStore implements MessageStoreAdapter {
  constructor(private pool: Pool) {}

  async create(message: Message): Promise<Message> {
    await this.pool.query(
      `INSERT INTO messages (id, sender_id, receiver_id, group_id, ciphertext, iv, timestamp, status) 
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        message.id,
        message.senderId,
        message.receiverId || null,
        message.groupId || null,
        message.ciphertext,
        message.iv,
        message.timestamp,
        message.status || 'pending'
      ]
    );
    return message;
  }

  async findById(id: string): Promise<Message | undefined> {
    const result = await this.pool.query(
      `SELECT id, sender_id as "senderId", receiver_id as "receiverId", 
              group_id as "groupId", ciphertext, iv, timestamp, status
       FROM messages WHERE id = $1`,
      [id]
    );
    return result.rows[0];
  }

  async delete(id: string): Promise<void> {
    await this.pool.query('DELETE FROM messages WHERE id = $1', [id]);
  }

  async listByUser(userId: string): Promise<Message[]> {
    const result = await this.pool.query(
      `SELECT id, sender_id as "senderId", receiver_id as "receiverId", 
              group_id as "groupId", ciphertext, iv, timestamp, status
       FROM messages 
       WHERE receiver_id = $1 OR sender_id = $1 
       ORDER BY timestamp ASC`,
      [userId]
    );
    return result.rows;
  }

  async listByGroup(groupId: string): Promise<Message[]> {
    const result = await this.pool.query(
      `SELECT id, sender_id as "senderId", receiver_id as "receiverId", 
              group_id as "groupId", ciphertext, iv, timestamp, status
       FROM messages 
       WHERE group_id = $1 
       ORDER BY timestamp ASC`,
      [groupId]
    );
    return result.rows;
  }
}

// PostgreSQL Group Store
const SELECT_GROUPS = `
  SELECT g.id, g.name, g.created_at, json_agg(json_build_object(
    'id', u.id, 'username', u.username, 'publicKey', u.public_key, 'identityKey', u.public_key
  )) AS members
  FROM groups g
  JOIN group_members m ON m.group_id = g.id
  JOIN users u ON u.id = m.user_id`;

export class PostgreSQLGroupStore implements GroupStoreAdapter {
  constructor(private pool: Pool) {}

  async create(group: Group): Promise<Group> {
    await this.inTransaction(async (client) => {
      await client.query('INSERT INTO groups (id, name, created_at) VALUES ($1, $2, $3)', [
        group.id,
        group.name,
        new Date(group.createdAt),
      ]);
      await insertMembers(client, group);
    });
    return group;
  }

  async save(group: Group): Promise<void> {
    await this.inTransaction(async (client) => {
      await client.query('UPDATE groups SET name = $2 WHERE id = $1', [group.id, group.name]);
      await client.query('DELETE FROM group_members WHERE group_id = $1', [group.id]);
      await insertMembers(client, group);
    });
  }

  // Always reads the current members: they decide who gets the key for new messages
  async findById(id: string): Promise<Group | undefined> {
    const result = await this.pool.query(`${SELECT_GROUPS} WHERE g.id = $1 GROUP BY g.id`, [id]);
    return result.rows[0] && toGroup(result.rows[0]);
  }

  async list(): Promise<Group[]> {
    const result = await this.pool.query(`${SELECT_GROUPS} GROUP BY g.id`);
    return result.rows.map(toGroup);
  }

  private async inTransaction(work: (client: PoolClient) => Promise<void>): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await work(client);
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }
}

async function insertMembers(client: PoolClient, group: Group): Promise<void> {
  await client.query(
    'INSERT INTO group_members (group_id, user_id) SELECT $1, unnest($2::text[])',
    [group.id, group.members.map((member) => member.id)]
  );
}

function toGroup(row: { id: string; name: string; members: UserProfile[]; created_at: Date }): Group {
  return { id: row.id, name: row.name, members: row.members, createdAt: row.created_at.getTime() };
}

// Usage
import { Pool } from 'pg';
import { ChatSDK } from 'chatly-sdk';

const pool = new Pool({
  host: 'localhost',
  port: 5432,
  database: 'chatly',
  user: 'your_user',
  password: 'your_password',
});

const sdk = new ChatSDK({
  userStore: new PostgreSQLUserStore(pool),
  keyStore, // Private keys stay on the device; see "Secure Key Storage"
  keyDirectory, // Signed public keys
  messageStore: new PostgreSQLMessageStore(pool),
  groupStore: new PostgreSQLGroupStore(pool),
});
```

---

### MongoDB Implementation

#### Adapter Implementation

```typescript
import { Collection, MongoClient } from 'mongodb';
import { UserStoreAdapter, MessageStoreAdapter, GroupStoreAdapter } from 'chatly-sdk';
import type { UserProfile, StoredUser, Message, Group } from 'chatly-sdk';

// MongoDB User Store
export class MongoDBUserStore implements UserStoreAdapter {
  constructor(private collection: Collection) {}

  async create(user: UserProfile): Promise<UserProfile> {
    await this.collection.insertOne({
      _id: user.id,
      username: user.username,
      publicKey: user.publicKey,
      createdAt: new Date(),
    });
    return user;
  }

  async findById(id: string): Promise<UserProfile | undefined> {
    const doc = await this.collection.findOne({ _id: id });
    if (!doc) return undefined;
    
    return {
      id: doc._id,
      username: doc.username,
      publicKey: doc.publicKey,
    };
  }

  async save(user: StoredUser): Promise<void> {
    await this.collection.updateOne(
      { _id: user.id },
      { 
        $set: { 
          username: user.username, 
          publicKey: user.publicKey,
          updatedAt: new Date()
        } 
      }
    );
  }

  async list(): Promise<UserProfile[]> {
    const docs = await this.collection.find({}).toArray();
    return docs.map(doc => ({
      id: doc._id,
      username: doc.username,
      publicKey: doc.publicKey,
    }));
  }
}

// MongoDB Message Store
export class MongoDBMessageStore implements MessageStoreAdapter {
  constructor(private collection: Collection) {}

  async create(message: Message): Promise<Message> {
    await this.collection.insertOne({
      _id: message.id,
      senderId: message.senderId,
      receiverId: message.receiverId,
      groupId: message.groupId,
      ciphertext: message.ciphertext,
      iv: message.iv,
      timestamp: message.timestamp,
      status: message.status || 'pending',
      createdAt: new Date(),
    });
    return message;
  }

  async findById(id: string): Promise<Message | undefined> {
    const doc = await this.collection.findOne({ _id: id });
    if (!doc) return undefined;
    const { _id, ...message } = doc;
    return { id: _id, ...message } as Message;
  }

  async listByUser(userId: string): Promise<Message[]> {
    const docs = await this.collection
      .find({ 
        $or: [{ receiverId: userId }, { senderId: userId }] 
      })
      .sort({ timestamp: 1 })
      .toArray();
    
    return docs.map(doc => ({
      id: doc._id,
      senderId: doc.senderId,
      receiverId: doc.receiverId,
      groupId: doc.groupId,
      ciphertext: doc.ciphertext,
      iv: doc.iv,
      timestamp: doc.timestamp,
      status: doc.status,
    }));
  }

  async listByGroup(groupId: string): Promise<Message[]> {
    const docs = await this.collection
      .find({ groupId })
      .sort({ timestamp: 1 })
      .toArray();
    
    return docs.map(doc => ({
      id: doc._id,
      senderId: doc.senderId,
      receiverId: doc.receiverId,
      groupId: doc.groupId,
      ciphertext: doc.ciphertext,
      iv: doc.iv,
      timestamp: doc.timestamp,
      status: doc.status,
    }));
  }
}

// MongoDB Group Store
export class MongoDBGroupStore implements GroupStoreAdapter {
  constructor(private collection: Collection) {}

  async create(group: Group): Promise<Group> {
    await this.collection.insertOne({
      _id: group.id,
      name: group.name,
      members: group.members,
      createdAt: group.createdAt,
    });
    return group;
  }

  async save(group: Group): Promise<void> {
    await this.collection.updateOne(
      { _id: group.id },
      { $set: { name: group.name, members: group.members } }
    );
  }

  async findById(id: string): Promise<Group | undefined> {
    const doc = await this.collection.findOne({ _id: id });
    if (!doc) return undefined;
    
    return {
      id: doc._id,
      name: doc.name,
      members: doc.members,
      createdAt: doc.createdAt,
    };
  }

  async list(): Promise<Group[]> {
    const docs = await this.collection.find({}).toArray();
    return docs.map(doc => ({
      id: doc._id,
      name: doc.name,
      members: doc.members,
      createdAt: doc.createdAt,
    }));
  }
}

// Usage
import { MongoClient } from 'mongodb';
import { ChatSDK } from 'chatly-sdk';

const client = new MongoClient('mongodb://localhost:27017');
await client.connect();
const db = client.db('chatly');

// Create indexes for better performance
await db.collection('messages').createIndex({ receiverId: 1, timestamp: 1 });
await db.collection('messages').createIndex({ groupId: 1, timestamp: 1 });
await db.collection('users').createIndex({ username: 1 }, { unique: true });

const sdk = new ChatSDK({
  userStore: new MongoDBUserStore(db.collection('users')),
  keyStore, // Private keys stay on the device; see "Secure Key Storage"
  keyDirectory, // Signed public keys
  messageStore: new MongoDBMessageStore(db.collection('messages')),
  groupStore: new MongoDBGroupStore(db.collection('groups')),
});
```

---

### MySQL Implementation

#### Database Schema

```sql
CREATE DATABASE chatly CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE chatly;

CREATE TABLE users (
  id VARCHAR(255) PRIMARY KEY,
  username VARCHAR(50) NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_username (username)
) ENGINE=InnoDB;

CREATE TABLE messages (
  id VARCHAR(255) PRIMARY KEY,
  sender_id VARCHAR(255) NOT NULL,
  receiver_id VARCHAR(255),
  group_id VARCHAR(255),
  ciphertext MEDIUMTEXT NOT NULL,
  iv VARCHAR(255) NOT NULL,
  timestamp BIGINT NOT NULL,
  status VARCHAR(20) DEFAULT 'pending',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_receiver_time (receiver_id, timestamp),
  INDEX idx_group_time (group_id, timestamp),
  INDEX idx_sender (sender_id),
  FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE groups (
  id VARCHAR(255) PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE group_members (
  group_id VARCHAR(255) NOT NULL,
  user_id VARCHAR(255) NOT NULL,
  joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (group_id, user_id),
  FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
```

#### Adapter Implementation

```typescript
import mysql from 'mysql2/promise';
import { UserStoreAdapter, MessageStoreAdapter, GroupStoreAdapter } from 'chatly-sdk';
import type { UserProfile, StoredUser, Message, Group } from 'chatly-sdk';

// MySQL User Store (similar to PostgreSQL, with minor syntax differences)
export class MySQLUserStore implements UserStoreAdapter {
  constructor(private pool: mysql.Pool) {}

  async create(user: UserProfile): Promise<UserProfile> {
    await this.pool.execute(
      'INSERT INTO users (id, username, public_key) VALUES (?, ?, ?)',
      [user.id, user.username, user.publicKey]
    );
    return user;
  }

  async findById(id: string): Promise<UserProfile | undefined> {
    const [rows] = await this.pool.execute(
      'SELECT id, username, public_key as publicKey FROM users WHERE id = ?',
      [id]
    );
    return (rows as any[])[0];
  }

  async save(user: StoredUser): Promise<void> {
    await this.pool.execute(
      'UPDATE users SET username = ?, public_key = ? WHERE id = ?',
      [user.username, user.publicKey, user.id]
    );
  }

  async list(): Promise<UserProfile[]> {
    const [rows] = await this.pool.execute(
      'SELECT id, username, public_key as publicKey FROM users'
    );
    return rows as UserProfile[];
  }
}

// Usage
import mysql from 'mysql2/promise';
import { ChatSDK } from 'chatly-sdk';

const pool = mysql.createPool({
  host: 'localhost',
  user: 'your_user',
  password: 'your_password',
  database: 'chatly',
  waitForConnections: true,
  connectionLimit: 10,
});

const sdk = new ChatSDK({
  userStore: new MySQLUserStore(pool),
  keyStore, // Private keys stay on the device; see "Secure Key Storage"
  keyDirectory, // Signed public keys
  messageStore: new MySQLMessageStore(pool),
  groupStore: new MySQLGroupStore(pool),
});
```

---

### Redis (Caching Layer)

Use Redis as a caching layer on top of your primary database:

```typescript
import { createClient } from 'redis';
import { UserStoreAdapter } from 'chatly-sdk';
import type { UserProfile, StoredUser } from 'chatly-sdk';

export class CachedUserStore implements UserStoreAdapter {
  private redis: ReturnType<typeof createClient>;
  private primaryStore: UserStoreAdapter;
  private ttl: number = 3600; // 1 hour

  constructor(primaryStore: UserStoreAdapter, redisClient: ReturnType<typeof createClient>) {
    this.primaryStore = primaryStore;
    this.redis = redisClient;
  }

  async create(user: UserProfile): Promise<UserProfile> {
    const result = await this.primaryStore.create(user);
    // Cache the user
    await this.redis.setEx(
      `user:${user.id}`,
      this.ttl,
      JSON.stringify(result)
    );
    return result;
  }

  async findById(id: string): Promise<UserProfile | undefined> {
    // Try cache first
    const cached = await this.redis.get(`user:${id}`);
    if (cached) {
      return JSON.parse(cached);
    }

    // Fallback to primary store
    const user = await this.primaryStore.findById(id);
    if (user) {
      await this.redis.setEx(
        `user:${id}`,
        this.ttl,
        JSON.stringify(user)
      );
    }
    return user;
  }

  async save(user: StoredUser): Promise<void> {
    await this.primaryStore.save(user);
    // Invalidate cache
    await this.redis.del(`user:${user.id}`);
  }

  async list(): Promise<UserProfile[]> {
    return this.primaryStore.list();
  }
}

// Usage
import { createClient } from 'redis';

const redis = createClient({ url: 'redis://localhost:6379' });
await redis.connect();

const sdk = new ChatSDK({
  userStore: new CachedUserStore(new PostgreSQLUserStore(pool), redis),
  keyStore, // Private keys stay on the device; see "Secure Key Storage"
  keyDirectory, // Signed public keys
  messageStore: new PostgreSQLMessageStore(pool),
  groupStore: new PostgreSQLGroupStore(pool),
});
```

---

### Best Practices

#### 1. Connection Pooling

```typescript
// ✅ DO: Use connection pooling
const pool = new Pool({ max: 20, min: 5 });

// ❌ DON'T: Create new connections for each query
const client = new Client();
await client.connect();
```

#### 2. Error Handling

```typescript
export class PostgreSQLUserStore implements UserStoreAdapter {
  async create(user: UserProfile): Promise<UserProfile> {
    try {
      await this.pool.query(/* ... */);
      return user;
    } catch (error) {
      if (error.code === '23505') { // Unique violation
        throw new Error(`User ${user.username} already exists`);
      }
      throw error;
    }
  }
}
```

#### 3. Transactions

```typescript
// Use transactions for multi-step operations
async create(group: Group): Promise<Group> {
  const client = await this.pool.connect();
  try {
    await client.query('BEGIN');
    // Multiple operations...
    await client.query('COMMIT');
    return group;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}
```

#### 4. Indexing

```sql
-- Index frequently queried fields
CREATE INDEX idx_messages_receiver_time ON messages(receiver_id, timestamp);
CREATE INDEX idx_messages_group_time ON messages(group_id, timestamp);
CREATE INDEX idx_users_username ON users(username);
```

#### 5. Data Migration

When migrating from in-memory to database storage:

```typescript
// Export data from in-memory store
const users = await inMemoryStore.list();

// Import to database
for (const user of users) {
  await dbStore.create(user);
}
```

---

## ⚛️ React Integration

### Context Provider

```typescript
// contexts/SDKContext.tsx
import { createContext, useContext, useState, useEffect } from 'react';
import { ChatSDK, UserProfile, EVENTS, ConnectionState } from 'chatly-sdk';

interface SDKContextType {
  sdk: ChatSDK;
  currentUser: UserProfile | null;
  connectionState: ConnectionState;
  setCurrentUser: (user: UserProfile) => Promise<void>;
}

const SDKContext = createContext<SDKContextType | undefined>(undefined);

export function SDKProvider({ children }: { children: React.ReactNode }) {
  const [sdk] = useState(() => new ChatSDK({
    userStore: new InMemoryUserStore(),
    keyStore: new InMemoryKeyStore(), // Development only: keys are lost on exit
    keyDirectory: new InMemoryKeyDirectory(),
    messageStore: new InMemoryMessageStore(),
    groupStore: new InMemoryGroupStore(),
    transport: new WebSocketClient('wss://your-server.com/ws', { getToken }),
  }));
  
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
    setCurrentUserState(user);
    await sdk.setCurrentUser(user);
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

### Custom Hooks

```typescript
// hooks/useMessages.ts
import { useState, useEffect } from 'react';
import { Message, ChatSession, EVENTS } from 'chatly-sdk';
import { useSDK } from '../contexts/SDKContext';

export function useMessages(session: ChatSession | null) {
  const { sdk, currentUser } = useSDK();
  const [messages, setMessages] = useState<Message[]>([]);
  const [decrypted, setDecrypted] = useState<Map<string, string>>(new Map());
  
  useEffect(() => {
    if (!session || !currentUser) return;
    
    // Load existing messages
    const loadMessages = async () => {
      const msgs = await sdk.getMessagesForUser(currentUser.id);
      setMessages(msgs);
      
      // Decrypt messages
      const decryptedMap = new Map();
      for (const msg of msgs) {
        const plaintext = await sdk.decryptMessage(msg, currentUser);
        decryptedMap.set(msg.id, plaintext);
      }
      setDecrypted(decryptedMap);
    };
    
    loadMessages();
    
    // Listen for new messages
    const handleNewMessage = async (message: Message) => {
      setMessages(prev => [...prev, message]);
      const plaintext = await sdk.decryptMessage(message, currentUser);
      setDecrypted(prev => new Map(prev).set(message.id, plaintext));
    };
    
    sdk.on(EVENTS.MESSAGE_RECEIVED, handleNewMessage);
    
    return () => {
      sdk.off(EVENTS.MESSAGE_RECEIVED, handleNewMessage);
    };
  }, [session, currentUser, sdk]);
  
  const sendMessage = async (text: string) => {
    if (!session) return;
    const message = await sdk.sendMessage(session, text);
    setMessages(prev => [...prev, message]);
  };
  
  return { messages, decrypted, sendMessage };
}
```

### Component Usage

```typescript
// components/ChatView.tsx
import { useSDK } from '../contexts/SDKContext';
import { useMessages } from '../hooks/useMessages';

function ChatView() {
  const { sdk, currentUser, connectionState } = useSDK();
  const [session, setSession] = useState<ChatSession | null>(null);
  const { messages, decrypted, sendMessage } = useMessages(session);
  const [input, setInput] = useState('');
  
  const handleSend = async () => {
    await sendMessage(input);
    setInput('');
  };
  
  return (
    <div>
      <div className="connection-status">
        {connectionState === ConnectionState.CONNECTED ? '🟢' : '🔴'} {connectionState}
      </div>
      
      <div className="messages">
        {messages.map(msg => (
          <div key={msg.id}>
            {decrypted.get(msg.id) || 'Decrypting...'}
          </div>
        ))}
      </div>
      
      <input 
        value={input} 
        onChange={(e) => setInput(e.target.value)}
        onKeyPress={(e) => e.key === 'Enter' && handleSend()}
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
  await sdk.sendMessage(session, message);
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

### ChatSDK

#### Constructor

```typescript
new ChatSDK(config: ChatSDKConfig)
```

**Config Options:**
- `userStore: UserStoreAdapter` - Public user profile storage adapter
- `keyStore: KeyStore` - Private key storage on the user's device
- `keyDirectory: KeyDirectoryAdapter` - Signed public encryption keys
- `readLegacyMessages?: boolean` - Also decrypt messages from 2.x (default: false)
- `messageStore: MessageStoreAdapter` - Message storage adapter
- `groupStore: GroupStoreAdapter` - Group storage adapter
- `deliveryReceipts?: boolean` - Tell senders when their message was decrypted here (default: true)
- `confirmNewMembers?: (change) => boolean | Promise<boolean>` - Asked before new group members get a key
- `transport?: TransportAdapter` - Optional transport layer
- `logLevel?: LogLevel` - DEBUG, INFO, WARN (default), ERROR or NONE. Logs contain IDs, numbers and states, at every level. Messages, names, keys and the text of errors from your adapters are left out; use the `error` event for the full error.

#### Methods

| Method | Description | Returns |
|--------|-------------|---------|
| `createUser(username)` | Create a new user | `Promise<UserProfile>` |
| `importUser(profile, identity?)` | Import existing user, with their private identity if they belong to this device | `Promise<UserProfile>` |
| `publishKeys(options?)` | Publish the current user's public encryption keys and top up one-time keys | `Promise<number>` |
| `getSafetyNumber(contactId)` | 60 digits to compare with the contact's device | `Promise<string>` |
| `verifyContact(contactId, safetyNumber)` | Mark a contact as verified, if the number from their device matches | `Promise<void>` |
| `isContactVerified(contactId)` | Whether the contact's current identity was verified | `Promise<boolean>` |
| `clearVerification(contactId)` | Undo `verifyContact()` | `Promise<void>` |
| `trustNewIdentity(contactId)` | Accept a contact's new identity after an `IdentityChangedError` | `Promise<void>` |
| `setCurrentUser(user)` | Set active user | `Promise<void>` |
| `getCurrentUser()` | Get active user | `UserProfile \| null` |
| `startSession(userA, userB)` | Start 1:1 chat | `Promise<ChatSession>` |
| `createGroup(name, members)` | Create group | `Promise<GroupSession>` |
| `loadGroup(id)` | Load existing group | `Promise<GroupSession>` |
| `addGroupMember(groupId, user)` | Add a member, who can read messages from now on | `Promise<GroupSession>` |
| `removeGroupMember(groupId, userId)` | Remove a member, who cannot read messages from now on | `Promise<GroupSession>` |
| `sendMessage(session, text)` | Send message | `Promise<Message>` |
| `decryptMessage(message, user)` | Decrypt message | `Promise<string>` |
| `getMessagesForUser(userId)` | Get user messages | `Promise<Message[]>` |
| `getMessagesForGroup(groupId)` | Get group messages | `Promise<Message[]>` |
| `listUsers()` | Get all users | `Promise<UserProfile[]>` |
| `getUserById(id)` | Get user by ID | `Promise<UserProfile \| undefined>` |
| `listGroups()` | Get all groups | `Promise<Group[]>` |
| `getConnectionState()` | Get connection state | `ConnectionState` |
| `isConnected()` | Check if connected | `boolean` |
| `disconnect()` | Disconnect transport | `Promise<void>` |
| `reconnect()` | Reconnect transport | `Promise<void>` |
| `markAsRead(messages)` | Send read receipts to the senders | `void` |
| `getQueueStatus()` | How many messages and receipts wait to be sent | `{ size, pending, retryable }` |

#### Events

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

- **Keys are exchanged through a `keyDirectory`.** With [`@chatly/server`](./packages/server/README.md#encryption-keys), pass `new ServerKeyDirectory(transport)`. With your own server, implement `KeyDirectoryAdapter`: it must check that users only publish their own keys, hand out each one-time key once, and rate-limit `claimKeys()`. See the [PostgreSQL adapter](./examples/06-postgresql-integration/adapters/keyDirectory.js). `InMemoryKeyDirectory` is for tests.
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
const transport = new WebSocketClient('ws://server.com', { getToken });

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
import { ChatSDK, InMemoryUserStore, InMemoryKeyStore, InMemoryKeyDirectory } from 'chatly-sdk';

describe('ChatSDK', () => {
  it('should create and decrypt messages', async () => {
    const sdk = new ChatSDK({
      userStore: new InMemoryUserStore(),
      keyStore: new InMemoryKeyStore(), // Development only: keys are lost on exit
      keyDirectory: new InMemoryKeyDirectory(),
      messageStore: new InMemoryMessageStore(),
      groupStore: new InMemoryGroupStore(),
    });
    
    const alice = await sdk.createUser('alice');
    const bob = await sdk.createUser('bob');
    const session = await sdk.startSession(alice, bob);
    
    sdk.setCurrentUser(alice);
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
- **React App** - Full React integration
- **WebSocket Server** - Node.js WebSocket server
- **MongoDB Integration** - Database persistence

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
- [Documentation](https://github.com/bharath-arch/chatly-sdk#readme)
- [Issue Tracker](https://github.com/bharath-arch/chatly-sdk/issues)

---

## 📞 Support

- **Issues**: [GitHub Issues](https://github.com/bharath-arch/chatly-sdk/issues)
- **Discussions**: [GitHub Discussions](https://github.com/bharath-arch/chatly-sdk/discussions)

---

**Built with ❤️ for secure, private messaging**
