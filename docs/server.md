# The chat server

A WebSocket relay server for Node.js. It comes with [`chatly-sdk`](../README.md), as `chatly-sdk/server`. It delivers encrypted messages between signed-in users and keeps them until each recipient confirms them. It never has the keys to read them.

> [!WARNING]
> No independent third party has audited it yet.

## Usage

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
| `getIceServers(userId)` | STUN and TURN servers for calls, see [below](#calls) | None |
| `isCallHost(groupId, userId)` | Whether someone may mute and remove people in the group's call, lock it, and end it | Nobody is a host |
| `callLinks` | Where links for guests are kept, see [below](#guests) | In memory |
| `groupCalls` | The media server for group calls, see [below](#group-calls) | None: no group calls |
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

[Example 06](../examples/06-postgresql-integration/adapters/keyDirectory.js) has that PostgreSQL adapter and its schema. Any `KeyDirectoryAdapter` from chatly-sdk works, such as `InMemoryKeyDirectory` for tests. On the client, use the same connection for keys and messages:

```typescript
const transport = new WebSocketClient('wss://chat.example.com', { getToken });
const sdk = new ChatSDK({ transport, keyDirectory: new ServerKeyDirectory(transport), /* ... */ });
```

- Users can publish and count only their own keys.
- When a user has few one-time keys left, or none yet, the server tells their device, and the SDK uploads more.
- Someone who keeps claiming one person's keys gets the reusable fallback key instead, so they cannot use up the keys that others need.

The server stores public keys only. It could still hand out false ones: clients check that keys belong together, but only [comparing safety numbers](../README.md#verify-contacts-and-group-members-v30) shows who owns them.

## Calls

> [!NOTE]
> [Calls](./calls.md) are experimental, and not independently audited.

In a 1:1 call, two browsers connect directly. Many networks do not allow that, so calls need a TURN server, which passes the encrypted media on and cannot hear or see it. [coturn](https://github.com/coturn/coturn) is one that you can run yourself:

```ini
# /etc/turnserver.conf
listening-port=3478
tls-listening-port=5349
cert=/etc/letsencrypt/live/turn.example.com/fullchain.pem
pkey=/etc/letsencrypt/live/turn.example.com/privkey.pem
realm=turn.example.com
use-auth-secret
static-auth-secret=a-long-random-secret
# Nobody may use it to reach your own network
no-multicast-peers
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.168.0.0-192.168.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
```

Open ports 3478 (UDP and TCP), 5349 (TCP) and 49152 to 65535 (UDP). The server gives every signed-in user a password that expires:

```typescript
import { ChatServer, createTurnServer } from 'chatly-sdk/server';

const server = await ChatServer.start({
  ...options,
  getIceServers: () => [
    createTurnServer({
      urls: ['turn:turn.example.com:3478', 'turns:turn.example.com:5349?transport=tcp'],
      secret: process.env.TURN_SECRET!, // The static-auth-secret. It never leaves the server
    }),
  ],
});
```

- The password works for 12 hours. Set `lifetime`, in seconds, to change that; it must cover the longest call.
- The user name for the TURN server is random, so its logs do not show who called.
- A user can ask 20 times at once, and then every 10 seconds.
- A TURN server carries all media of the calls that need it. Plan for about 2 to 4 Mbit/s for each video call, in each direction.

### Group calls

> [!NOTE]
> [Group calls](./calls.md#group-calls) are experimental, and not independently audited.

Group calls go through a media server, because sending video directly to everyone does not work beyond a few people. Chatly supports [LiveKit](https://docs.livekit.io/home/self-hosting/deployment/), which you can run yourself. It passes the media on, but cannot decrypt it.

```typescript
import { ChatServer, LiveKitRooms } from 'chatly-sdk/server';

const server = await ChatServer.start({
  ...options,
  getGroupMembers: (groupId) => database.membersOf(groupId),
  groupCalls: new LiveKitRooms({
    url: 'wss://livekit.example.com',
    apiKey: process.env.LIVEKIT_API_KEY!,
    apiSecret: process.env.LIVEKIT_API_SECRET!, // Never leaves the server
  }),
  isCallHost: (groupId, userId) => database.isAdmin(groupId, userId),
});

// After removing someone from a group. It also happens by itself, every 30 seconds
await server.checkGroupCall(groupId);
```

- Only current members get a token. It is for one user and one room, and works for a minute, which is enough to connect.
- Someone who is not a member gets the same answer as for a group that does not exist.
- [Hosts](./calls.md#hosts) are asked about with `isCallHost` for every action, so a change counts at once. Whether a call is locked, and who was removed from it, is saved in LiveKit's metadata of the room until the call is over. Everyone in the call can read that.
- Someone who was removed can come back with a token that they got less than a minute before. They are put out again within 30 seconds.
- [Breakout rooms](./calls.md#breakout-rooms) are rooms of their own in LiveKit, with random names. Who belongs where is saved in the metadata of the main room. When someone is moved or the time is over, their app leaves by itself; if it does not, the server puts them out within 30 seconds.
- A user can ask 30 times at once, and then every 2 seconds.
- LiveKit sees who is in a call and when, how much they send, and their IP addresses. The name of a room contains the group ID.

#### Guests

[Links for guests](./calls.md#guests-and-the-waiting-room) need two things from your app:

- **A user for each guest.** Make a random user ID and a token for it when someone opens a link, and let `authenticate` accept it for a few hours. Limit how many one address can get.
- **A place for the links**, with the option `callLinks`. Without it they are kept in memory: a restart forgets them, and several servers do not share them. Implement `CallLinkStore` with a table: `id`, `groupId`, `createdBy`, `createdAt`, `expiresAt`.

A guest is an ordinary user to the server, so use `canSend` to decide whom they can write to. Even if it allows nobody, the server lets guests and the others in the same call exchange keys. If the connection moves to another server of a cluster during a call, that no longer works until they join again, so then let `canSend` allow it.

Who waits and who was let in is saved in LiveKit's metadata of the room, until the call is over. Everyone in the call can read that.

#### Run LiveKit

LiveKit's [guide](https://docs.livekit.io/home/self-hosting/deployment/) covers the installation. A minimal configuration:

```yaml
# livekit.yaml
port: 7880
rtc:
  tcp_port: 7881
  port_range_start: 50000
  port_range_end: 60000
  use_external_ip: true
keys:
  your-api-key: a-long-random-secret # The same as in LiveKitRooms
room:
  empty_timeout: 60 # Seconds until an empty room is closed
```

| Port | Purpose | Open to the internet |
|---|---|---|
| 7880 (TCP) | Signalling and API | Only through a proxy with HTTPS, as `wss://livekit.example.com` |
| 7881 (TCP) | Media where UDP is blocked | Yes |
| 50000 to 60000 (UDP) | Media | Yes |

Chatly is tested with LiveKit 1.13.11. LiveKit can record rooms and send them elsewhere, but gets only encrypted media from Chatly, so these features do not work.

For people behind strict firewalls, use the TURN server of `getIceServers`, or the one that is part of LiveKit.

#### Bandwidth

A camera sends up to 2.3 Mbit/s: one picture each with 720, 360 and 180 lines, which need 1.7, 0.45 and 0.16 Mbit/s. LiveKit passes on the one that fits. These are the limits that LiveKit's client sets, not measurements.

| Call | Each person downloads | LiveKit sends in all |
|---|---|---|
| 4 people, all videos large | 5 Mbit/s | 20 Mbit/s |
| 10 people, all videos large | 15 Mbit/s | 153 Mbit/s |
| 10 people, one large and the rest small | 3 Mbit/s | 30 Mbit/s |
| 25 people, one large and the rest small | 5 Mbit/s | 135 Mbit/s |

So let the app say which videos are small, with [`setQuality()`](./calls.md#large-calls).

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
import { ChatServer } from 'chatly-sdk/server';
import { RedisCluster, RedisQueue } from 'chatly-sdk/server/redis';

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
