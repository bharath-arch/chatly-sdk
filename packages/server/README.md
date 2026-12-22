# @chatly/server

A WebSocket relay server for [`chatly-sdk`](../../README.md). It delivers encrypted messages between signed-in users and keeps them until each recipient confirms them. It never has the keys to read them.

> [!WARNING]
> Beta. It has no rate limits yet ([#15](https://github.com/bharath-arch/chatly-sdk/issues/15)) and runs as a single process ([#16](https://github.com/bharath-arch/chatly-sdk/issues/16)). Do not expose it to the internet without limits in front of it.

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
| `canSend(from, to)` | Whether someone may write to someone, such as for block lists | Everyone may |
| `canSeePresence(viewer, user)` | Whether someone may see if someone is online | Nobody may |
| `queue` | Where waiting messages are kept | In memory |
| `maxFrameSize` | Largest frame in bytes | 1 MiB |
| `authTimeout`, `heartbeatInterval` | In milliseconds | 10 s, 30 s |
| `onError(error)` | Called when one of your functions or the queue fails | `console.error` |

`server.disconnectUser(userId)` closes a user's connections, for example after they sign out. `server.isOnline(userId)` and `server.close()` do what they say.

## What the server guarantees

- **Nothing before sign-in.** The token is the first frame, never part of the URL. When it expires the connection closes, and the client signs in again.
- **Nobody sends as someone else**, and only current members send to a group.
- **Encrypted messages only.** Anything that is not in the 3.0 format is refused.
- **A message is confirmed to the sender only once it is queued for every recipient**, and removed from the queue only once the recipient's device has stored it. A message can therefore arrive twice, but is not lost on the way.

## Before production

**Waiting messages are kept in memory, so a restart loses them.** Implement `MessageQueue` on your database or Redis:

```typescript
interface MessageQueue {
  add(userId: string, message: RelayMessage): Promise<void>; // Adding it twice must change nothing
  list(userId: string): Promise<RelayMessage[]>; // Oldest first
  remove(userId: string, senderId: string, messageId: string): Promise<void>;
}
```

Files should go through a storage provider, because an inline file counts towards `maxFrameSize`.

The server does not provide the user store, group store or key directory. Clients still need those from your backend ([#17](https://github.com/bharath-arch/chatly-sdk/issues/17)).
