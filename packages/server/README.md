# @chatly/server

A WebSocket relay server for [`chatly-sdk`](../../README.md). It delivers encrypted messages between signed-in users and keeps them until each recipient confirms them. It never has the keys to read them.

> [!WARNING]
> Beta. It runs as a single process ([#16](https://github.com/bharath-arch/chatly-sdk/issues/16)), and has not had an external security review.

## Usage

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

On the client, `getToken` runs for every connection:

```typescript
const transport = new WebSocketClient('wss://chat.example.com', {
  getToken: async () => (await fetch('/api/chat-token', { method: 'POST' })).text(),
});
```

Use short-lived tokens, and always use `wss://`: put the server behind a proxy that handles TLS, or pass your own HTTPS server as `server`.

## Options

| Option | Purpose | Default |
|---|---|---|
| `port`, `host` or `server` | Where to listen, or an HTTP(S) server to attach to | One of `port` and `server` is required |
| `path` | Accept connections on this path only | Any path |
| `authenticate(token)` | Return `{ userId, expiresAt? }`, or `undefined` to refuse | Required |
| `getGroupMembers(groupId)` | Current member IDs, or `undefined` | Group messages are refused |
| `keyDirectory` | Where users' public encryption keys are stored | Key requests are refused |
| `canSend(from, to)` | Whether someone may write to someone, such as for block lists | Everyone may |
| `canSeePresence(viewer, user)` | Whether someone may see if someone is online | Nobody may |
| `queue` | Where waiting messages are kept | In memory |
| `cluster` | Connects several servers, see [below](#several-servers) | One server |
| `limits` | Rate limits, see below | See below |
| `clientAddress(request)` | The address a connection came from. **Set this behind a proxy.** | The address of the socket |
| `maxFrameSize` | Largest frame in bytes | 1 MiB |
| `authTimeout`, `heartbeatInterval` | In milliseconds | 10 s, 30 s |
| `onError(error)` | Called when one of your functions or the queue fails | `console.error` |

`server.disconnectUser(userId)` closes a user's connections, for example after they sign out. `server.isOnline(userId)` and `server.close()` do what they say.

## Encryption keys

To start a chat, a device needs the other person's public keys. Give the server a place to store them, and it handles the rest:

```typescript
const server = await ChatServer.start({
  // ...
  keyDirectory: new PostgreSQLKeyDirectory(pool),
});
```

[Example 06](../../examples/06-postgresql-integration/adapters/keyDirectory.js) has that PostgreSQL adapter and its schema. Any `KeyDirectoryAdapter` from chatly-sdk works, such as `InMemoryKeyDirectory` for tests. On the client, use the same connection for keys and messages:

```typescript
const transport = new WebSocketClient('wss://chat.example.com', { getToken });
const sdk = new ChatSDK({ transport, keyDirectory: new ServerKeyDirectory(transport), /* ... */ });
```

- Users can publish and count only their own keys.
- When a user has few one-time keys left, or none yet, the server tells their device, and the SDK uploads more.
- Someone who keeps claiming one person's keys gets the reusable fallback key instead, so they cannot use up the keys that others need.

The server stores public keys only. It could still hand out false ones: clients check that keys belong together, but only [comparing safety numbers](../../README.md#verify-contacts-and-group-members-v30) shows who owns them.

## Rate limits

Pass `limits` to change some of these. `Infinity` turns one off.

| Limit | Default | Going over it |
|---|---|---|
| `messagesPerSecond`, `messageBurst` | 10, at once 100, per user | The message is refused with a time to wait. `WebSocketClient` waits and tries again by itself. |
| `bytesPerSecond`, `byteBurst` | 512 KiB, at once 8 MiB, per user | The same |
| `requestsPerSecond`, `requestBurst` | 100, at once 600, per connection | The connection is slowed down |
| `claimsPerSecond`, `claimBurst` | 1, at once 300, per user | Starting chats with more new contacts is refused for a while |
| `connectionsPerUser` | 10 | The new connection is closed |
| `connectsPerSecond`, `connectBurst` | 1, at once 60, per address | The new connection gets HTTP 429 |

A group message counts once, however many members there are. Confirming a delivered message is free.

**Behind a reverse proxy**, every connection seems to come from the proxy. The server does not limit local addresses, so that a proxy on your network does not lock everyone out, which also means there is no limit per address until you say where to find the real one:

```typescript
const options: Partial<ChatServerOptions> = {
  clientAddress: (request) => request.headers['x-real-ip'] as string,
};
```

Only use a header that your proxy always overwrites; otherwise a client can invent addresses. If your proxy connects from a public address, such as a CDN, this setting is required, or its users share one limit.

These limits stop one user or address from overloading the server. They do not stop a distributed attack; use your hosting provider's protection for that. They count within one server.

## Several servers

Run as many servers as you need behind a load balancer, connected through Redis 7 or newer:

```bash
npm install redis
```

```typescript
import { createClient } from 'redis';
import { ChatServer } from '@chatly/server';
import { RedisCluster, RedisQueue } from '@chatly/server/redis';

const client = createClient({ url: process.env.REDIS_URL });
const subscriber = client.duplicate(); // Redis needs a second connection for listening
for (const connection of [client, subscriber]) {
  connection.on('error', reportError); // Without this, a lost connection ends the process
  await connection.connect();
}

const server = await ChatServer.start({
  ...options, // The same on every server
  queue: new RedisQueue(client),
  cluster: new RedisCluster({ client, subscriber }),
});
```

- Users can connect to any server. The load balancer does not have to send them to the same one each time.
- If a server stops, its users reconnect to another one, and find their waiting messages there. If it crashes, they look online for up to three heartbeats (90 seconds) longer, unless they reconnect.
- The `keyDirectory` must be shared as well, such as the PostgreSQL one.
- `RedisQueue` takes `maxPerUser`, `maxTotalSize` (default: 256 MiB) and `maxSizePerSender`.
- `prefix` separates several apps in one Redis. Give the queue and the cluster the same one.

**Set up Redis so that it does not forget messages:** `maxmemory-policy noeviction`, and `appendonly yes`. With the default `appendfsync everysec`, a crash of Redis itself can lose the last second.

**Protect Redis like your database.** It holds encrypted messages, but also who writes to whom. Whoever can write to it can disconnect users.

**Rate limits and `connectionsPerUser` count per server**, so someone who connects to all of them gets that many times as much. `server.isOnline()` is about one server; ask `cluster.isOnline(userId)` about all. Redis Cluster (sharding) is not supported; one Redis with replicas is.

## What the server guarantees

- **Nothing before sign-in.** The token is the first frame, never part of the URL. When it expires the connection closes, and the client signs in again.
- **Nobody sends as someone else**, and only current members send to a group.
- **Encrypted messages only.** Anything that is not in the 3.0 format is refused.
- **A message is confirmed to the sender only once it is queued for every recipient**, and removed from the queue only once the recipient's device has stored it. A message can therefore arrive twice, but is not lost on the way.

## Before production

**Waiting messages are kept in memory, so a restart loses them.** Use `RedisQueue` (see [Several servers](#several-servers); it works for one server too), or implement `MessageQueue` on your database, with a limit on how much may wait, as `InMemoryQueue` has per recipient, per sender and in total:

```typescript
interface MessageQueue {
  add(userId: string, message: RelayMessage): Promise<void>; // Adding it twice must change nothing
  list(userId: string): Promise<RelayMessage[]>; // Oldest first
  remove(userId: string, senderId: string, messageId: string): Promise<void>;
}
```

Files should go through a storage provider, because an inline file counts towards `maxFrameSize`.

The server does not manage user accounts or groups. Those belong to your backend, which also issues the tokens, so your `userStore` and `groupStore` need to talk to it, and it has to check who may change what.
