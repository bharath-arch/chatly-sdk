# chatly-sdk/server

The relay server, for Node.js. Start with [ChatServer](#chatserver).

## Classes

<a id="inmemorycalllinks"></a>

### InMemoryCallLinks

For one server. Links are gone when it stops.

#### Implements

- [`CallLinkStore`](#calllinkstore)

#### Constructors

<a id="constructor"></a>

##### Constructor

```ts
new InMemoryCallLinks(): InMemoryCallLinks;
```

###### Returns

[`InMemoryCallLinks`](#inmemorycalllinks)

#### Methods

<a id="save-1"></a>

##### save()

```ts
save(link): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `link` | [`CallLink`](#calllink) |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`CallLinkStore`](#calllinkstore).[`save`](#save)

<a id="find-1"></a>

##### find()

```ts
find(id): Promise<CallLink | undefined>;
```

May return one that expired

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |

###### Returns

`Promise`\<[`CallLink`](#calllink) \| `undefined`\>

###### Implementation of

[`CallLinkStore`](#calllinkstore).[`find`](#find)

<a id="list-1"></a>

##### list()

```ts
list(groupId): Promise<CallLink[]>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |

###### Returns

`Promise`\<[`CallLink`](#calllink)[]\>

###### Implementation of

[`CallLinkStore`](#calllinkstore).[`list`](#list)

<a id="remove-1"></a>

##### remove()

```ts
remove(id): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`CallLinkStore`](#calllinkstore).[`remove`](#remove)

***

<a id="livekitrooms"></a>

### LiveKitRooms

Rooms on a LiveKit server, for the option `groupCalls` of `ChatServer`.

#### Implements

- [`CallRooms`](#callrooms)

#### Constructors

<a id="constructor-1"></a>

##### Constructor

```ts
new LiveKitRooms(options): LiveKitRooms;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options` | [`LiveKitRoomsOptions`](#livekitroomsoptions) |

###### Returns

[`LiveKitRooms`](#livekitrooms)

#### Methods

<a id="createaccess-1"></a>

##### createAccess()

```ts
createAccess(room, userId): RoomAccess;
```

Lets one user into one room, for a short time.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `room` | `string` |
| `userId` | `string` |

###### Returns

[`RoomAccess`](#roomaccess)

###### Implementation of

[`CallRooms`](#callrooms).[`createAccess`](#createaccess)

<a id="participants-1"></a>

##### participants()

```ts
participants(room): Promise<string[]>;
```

The user IDs of those in a room. Empty if there is no such room.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `room` | `string` |

###### Returns

`Promise`\<`string`[]\>

###### Implementation of

[`CallRooms`](#callrooms).[`participants`](#participants)

<a id="mute-1"></a>

##### mute()

```ts
mute(
   room, 
   userId, 
   source
): Promise<void>;
```

Stop what someone sends. They can turn it on again themselves, and nobody else can.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `room` | `string` |
| `userId` | `string` |
| `source` | [`CallSource`](#callsource) |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`CallRooms`](#callrooms).[`mute`](#mute)

<a id="close-1"></a>

##### close()

```ts
close(room): Promise<void>;
```

Close a room, with everyone in it.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `room` | `string` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`CallRooms`](#callrooms).[`close`](#close)

<a id="note-1"></a>

##### note()

```ts
note(room): Promise<string | undefined>;
```

What `setNote()` saved. `undefined` if there is no such room, or nothing was saved

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `room` | `string` |

###### Returns

`Promise`\<`string` \| `undefined`\>

###### Implementation of

[`CallRooms`](#callrooms).[`note`](#note)

<a id="setnote-1"></a>

##### setNote()

```ts
setNote(room, note): Promise<void>;
```

Save a short text with a room, until it closes. Everyone in the room can read it.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `room` | `string` |
| `note` | `string` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`CallRooms`](#callrooms).[`setNote`](#setnote)

<a id="remove-3"></a>

##### remove()

```ts
remove(room, userId): Promise<void>;
```

Put someone out of a room. Does nothing if they are not in it.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `room` | `string` |
| `userId` | `string` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`CallRooms`](#callrooms).[`remove`](#remove-2)

***

<a id="queuefullerror"></a>

### QueueFullError

#### Extends

- `Error`

#### Constructors

<a id="constructor-2"></a>

##### Constructor

```ts
new QueueFullError(): QueueFullError;
```

###### Returns

[`QueueFullError`](#queuefullerror)

###### Overrides

`Error.constructor`

***

<a id="inmemoryqueue"></a>

### InMemoryQueue

Keeps messages in memory. Waiting messages are lost when the process stops.

#### Implements

- [`MessageQueue`](#messagequeue)

#### Constructors

<a id="constructor-3"></a>

##### Constructor

```ts
new InMemoryQueue(options?): InMemoryQueue;
```

Sizes are in characters of message content. `maxSizePerSender` keeps one sender from
using up the space for everyone.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options?` | \{ `maxPerUser?`: `number`; `maxTotalSize?`: `number`; `maxSizePerSender?`: `number`; \} |
| `options.maxPerUser?` | `number` |
| `options.maxTotalSize?` | `number` |
| `options.maxSizePerSender?` | `number` |

###### Returns

[`InMemoryQueue`](#inmemoryqueue)

#### Methods

<a id="add-1"></a>

##### add()

```ts
add(userId, message): Promise<void>;
```

Add a message for a user. Must not resolve before it is stored as durably as you
need, because the sender is then told that it was sent. Adding a waiting message
again must change nothing. Throw `QueueFullError` to refuse it.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `message` | [`RelayMessage`](#relaymessage) |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`MessageQueue`](#messagequeue).[`add`](#add)

<a id="list-3"></a>

##### list()

```ts
list(userId): Promise<RelayMessage[]>;
```

A user's waiting messages, oldest first.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<[`RelayMessage`](#relaymessage)[]\>

###### Implementation of

[`MessageQueue`](#messagequeue).[`list`](#list-2)

<a id="remove-5"></a>

##### remove()

```ts
remove(
   userId, 
   senderId, 
   messageId
): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `senderId` | `string` |
| `messageId` | `string` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`MessageQueue`](#messagequeue).[`remove`](#remove-4)

***

<a id="chatserver"></a>

### ChatServer

Relays encrypted messages between signed-in users, and holds them until the recipients
confirm them. It never has the keys to read them.

#### Accessors

<a id="port"></a>

##### port

###### Get Signature

```ts
get port(): number;
```

The port in use, for example after starting on port 0.

###### Returns

`number`

#### Methods

<a id="start"></a>

##### start()

```ts
static start(options): Promise<ChatServer>;
```

Start a server. Rejects if it cannot listen.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options` | [`ChatServerOptions`](#chatserveroptions) |

###### Returns

`Promise`\<[`ChatServer`](#chatserver)\>

<a id="isonline-1"></a>

##### isOnline()

```ts
isOnline(userId): boolean;
```

Whether a user is connected to this server. In a cluster, ask `cluster.isOnline()`.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`boolean`

<a id="disconnectuser"></a>

##### disconnectUser()

```ts
disconnectUser(userId): void;
```

Close a user's connections, for example after they sign out or are blocked. In a
cluster, on every server.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`void`

<a id="checkgroupcall"></a>

##### checkGroupCall()

```ts
checkGroupCall(groupId): Promise<void>;
```

Put people out of the call of a group who are not members anymore. This happens every 30
seconds by itself; call it after removing a member, to do it at once.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |

###### Returns

`Promise`\<`void`\>

<a id="close-2"></a>

##### close()

```ts
close(): Promise<void>;
```

###### Returns

`Promise`\<`void`\>

## Interfaces

<a id="calllink"></a>

### CallLink

Lets people ask to join the call of a group that they are not in.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-id"></a> `id` | `string` | Random. Whoever knows it can ask to join |
| <a id="property-groupid"></a> `groupId` | `string` | - |
| <a id="property-createdby"></a> `createdBy` | `string` | The host who made it |
| <a id="property-createdat"></a> `createdAt` | `number` | - |
| <a id="property-expiresat"></a> `expiresAt` | `number` | - |

***

<a id="calllinkstore"></a>

### CallLinkStore

Where links are kept. Several servers need a shared one, such as a table in your database.

#### Methods

<a id="save"></a>

##### save()

```ts
save(link): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `link` | [`CallLink`](#calllink) |

###### Returns

`Promise`\<`void`\>

<a id="find"></a>

##### find()

```ts
find(id): Promise<CallLink | undefined>;
```

May return one that expired

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |

###### Returns

`Promise`\<[`CallLink`](#calllink) \| `undefined`\>

<a id="list"></a>

##### list()

```ts
list(groupId): Promise<CallLink[]>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |

###### Returns

`Promise`\<[`CallLink`](#calllink)[]\>

<a id="remove"></a>

##### remove()

```ts
remove(id): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |

###### Returns

`Promise`\<`void`\>

***

<a id="cluster"></a>

### Cluster

Connects several servers. `user:<id>` channels tell the servers that a user is connected
to that something happened, and `presence:<id>` channels carry "online" or "offline".

#### Methods

<a id="subscribe"></a>

##### subscribe()

```ts
subscribe(channel, listener): Promise<void>;
```

Resolves once everything that is published from now on arrives

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `channel` | `string` |
| `listener` | (`data`) => `void` |

###### Returns

`Promise`\<`void`\>

<a id="unsubscribe"></a>

##### unsubscribe()

```ts
unsubscribe(channel): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `channel` | `string` |

###### Returns

`Promise`\<`void`\>

<a id="publish"></a>

##### publish()

```ts
publish(channel, data): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `channel` | `string` |
| `data` | `string` |

###### Returns

`Promise`\<`void`\>

<a id="join"></a>

##### join()

```ts
join(userId, ttl): Promise<void>;
```

Say that a user is connected to this server, for the next `ttl` ms unless repeated.
Must publish "online" on the presence channel if they were not connected anywhere.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `ttl` | `number` |

###### Returns

`Promise`\<`void`\>

<a id="leave"></a>

##### leave()

```ts
leave(userId): Promise<void>;
```

The opposite. Must publish "offline" if they are not connected anywhere else.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<`void`\>

<a id="isonline"></a>

##### isOnline()

```ts
isOnline(userId): Promise<boolean>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<`boolean`\>

<a id="onresync"></a>

##### onResync()

```ts
onResync(listener): void;
```

Called when events may have been missed, such as after losing the connection

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `listener` | () => `void` |

###### Returns

`void`

***

<a id="roomaccess"></a>

### RoomAccess

What a client needs to join a room of a media server.

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-url"></a> `url` | `string` |
| <a id="property-token"></a> `token` | `string` |

***

<a id="callrooms"></a>

### CallRooms

The rooms of a media server. `LiveKitRooms` is one.

#### Methods

<a id="createaccess"></a>

##### createAccess()

```ts
createAccess(room, userId): RoomAccess | Promise<RoomAccess>;
```

Lets one user into one room, for a short time.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `room` | `string` |
| `userId` | `string` |

###### Returns

[`RoomAccess`](#roomaccess) \| `Promise`\<[`RoomAccess`](#roomaccess)\>

<a id="participants"></a>

##### participants()

```ts
participants(room): Promise<string[]>;
```

The user IDs of those in a room. Empty if there is no such room.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `room` | `string` |

###### Returns

`Promise`\<`string`[]\>

<a id="remove-2"></a>

##### remove()

```ts
remove(room, userId): Promise<void>;
```

Put someone out of a room. Does nothing if they are not in it.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `room` | `string` |
| `userId` | `string` |

###### Returns

`Promise`\<`void`\>

<a id="mute"></a>

##### mute()

```ts
mute(
   room, 
   userId, 
   source
): Promise<void>;
```

Stop what someone sends. They can turn it on again themselves, and nobody else can.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `room` | `string` |
| `userId` | `string` |
| `source` | [`CallSource`](#callsource) |

###### Returns

`Promise`\<`void`\>

<a id="close"></a>

##### close()

```ts
close(room): Promise<void>;
```

Close a room, with everyone in it.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `room` | `string` |

###### Returns

`Promise`\<`void`\>

<a id="note"></a>

##### note()

```ts
note(room): Promise<string | undefined>;
```

What `setNote()` saved. `undefined` if there is no such room, or nothing was saved

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `room` | `string` |

###### Returns

`Promise`\<`string` \| `undefined`\>

<a id="setnote"></a>

##### setNote()

```ts
setNote(room, note): Promise<void>;
```

Save a short text with a room, until it closes. Everyone in the room can read it.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `room` | `string` |
| `note` | `string` |

###### Returns

`Promise`\<`void`\>

***

<a id="iceserver"></a>

### IceServer

A STUN or TURN server, in the form that browsers take.

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-urls"></a> `urls` | `string` \| `string`[] |
| <a id="property-username"></a> `username?` | `string` |
| <a id="property-credential"></a> `credential?` | `string` |

***

<a id="turnoptions"></a>

### TurnOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-urls-1"></a> `urls` | `string` \| `string`[] | Such as `turn:turn.example.com:3478` and `turns:turn.example.com:5349` |
| <a id="property-secret"></a> `secret` | `string` | The `static-auth-secret` of coturn. Never send it to clients |
| <a id="property-lifetime"></a> `lifetime?` | `number` | How long the password works, in seconds. Must cover the longest call. Default: 12 hours |

***

<a id="keydirectory"></a>

### KeyDirectory

Where users' public encryption keys are stored. It has the same shape as
`KeyDirectoryAdapter` in chatly-sdk, so an adapter written for that works here.

#### Methods

<a id="getdevicekeys"></a>

##### getDeviceKeys()

```ts
getDeviceKeys(userId): Promise<DeviceKeys | undefined>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<[`DeviceKeys`](#devicekeys) \| `undefined`\>

<a id="putdevicekeys"></a>

##### putDeviceKeys()

```ts
putDeviceKeys(keys): Promise<void>;
```

If `identityKey` changes, delete the user's one-time keys in the same transaction.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `keys` | [`DeviceKeys`](#devicekeys) |

###### Returns

`Promise`\<`void`\>

<a id="addonetimekeys"></a>

##### addOneTimeKeys()

```ts
addOneTimeKeys(
   userId, 
   identityKey, 
   keys
): Promise<void>;
```

Must fail if `identityKey` is not the user's current one.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `identityKey` | `string` |
| `keys` | [`SignedKey`](#signedkey)[] |

###### Returns

`Promise`\<`void`\>

<a id="countonetimekeys"></a>

##### countOneTimeKeys()

```ts
countOneTimeKeys(userId): Promise<number>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<`number`\>

<a id="claimkeys"></a>

##### claimKeys()

```ts
claimKeys(userId): Promise<ClaimedKeys | undefined>;
```

Must be atomic: two callers must never receive the same one-time key.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<[`ClaimedKeys`](#claimedkeys) \| `undefined`\>

***

<a id="ratelimits"></a>

### RateLimits

All limits. Set one to `Infinity` to turn it off.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-messagespersecond"></a> `messagesPerSecond` | `number` | Messages per second that a user may send, over all their connections. Default: 10 |
| <a id="property-messageburst"></a> `messageBurst` | `number` | How many a user may send at once after a quiet period. Default: 100 |
| <a id="property-bytespersecond"></a> `bytesPerSecond` | `number` | The same in bytes of message content. Default: 512 KiB, at once 8 MiB |
| <a id="property-byteburst"></a> `byteBurst` | `number` | - |
| <a id="property-requestspersecond"></a> `requestsPerSecond` | `number` | Other requests per second on one connection. Going over slows the connection down and does not close it. Default: 100, at once 600, which is enough to start a group of 256 |
| <a id="property-requestburst"></a> `requestBurst` | `number` | - |
| <a id="property-claimspersecond"></a> `claimsPerSecond` | `number` | New contacts per second, by claiming their keys. Default: 1, at once 300 |
| <a id="property-claimburst"></a> `claimBurst` | `number` | - |
| <a id="property-connectionsperuser"></a> `connectionsPerUser` | `number` | Connections that a user may have open. Default: 10 |
| <a id="property-connectspersecond"></a> `connectsPerSecond` | `number` | New connections per second from one address. Default: 1, at once 60 |
| <a id="property-connectburst"></a> `connectBurst` | `number` | - |

***

<a id="livekitroomsoptions"></a>

### LiveKitRoomsOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-url-1"></a> `url` | `string` | The address of the LiveKit server for clients, such as `wss://livekit.example.com` |
| <a id="property-apiurl"></a> `apiUrl?` | `string` | Its address for this server, if that is another one. Default: from `url` |
| <a id="property-apikey"></a> `apiKey` | `string` | - |
| <a id="property-apisecret"></a> `apiSecret` | `string` | Never send it to clients |

***

<a id="relaymessage"></a>

### RelayMessage

An encrypted message. The server can read who it is from and to, not what it says.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-id-1"></a> `id` | `string` | - |
| <a id="property-senderid"></a> `senderId` | `string` | - |
| <a id="property-receiverid"></a> `receiverId?` | `string` | - |
| <a id="property-groupid-1"></a> `groupId?` | `string` | - |
| <a id="property-ciphertext"></a> `ciphertext` | `string` | - |
| <a id="property-iv"></a> `iv` | `string` | - |
| <a id="property-timestamp"></a> `timestamp` | `number` | - |
| <a id="property-type"></a> `type` | `"text"` \| `"media"` \| `"system"` | "system" is between two devices, such as a delivery receipt, and not shown to users |
| <a id="property-media"></a> `media?` | [`RelayMedia`](#relaymedia) | - |

***

<a id="relaymedia"></a>

### RelayMedia

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-type-1"></a> `type` | `string` |
| <a id="property-data"></a> `data?` | `string` |
| <a id="property-metadata"></a> `metadata` | `object` |
| `metadata.filename` | `string` |
| `metadata.mimeType` | `string` |
| `metadata.size` | `number` |
| <a id="property-storage"></a> `storage?` | `string` |
| <a id="property-storagekey"></a> `storageKey?` | `string` |
| <a id="property-url-2"></a> `url?` | `string` |

***

<a id="signedkey"></a>

### SignedKey

A public key with its signature. The server stores these and cannot misuse them.

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-key"></a> `key` | `string` |
| <a id="property-signature"></a> `signature` | `string` |

***

<a id="devicekeys"></a>

### DeviceKeys

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-userid"></a> `userId` | `string` |
| <a id="property-identitykey"></a> `identityKey` | `string` |
| <a id="property-signingkey"></a> `signingKey` | `string` |
| <a id="property-signature-1"></a> `signature` | `string` |
| <a id="property-fallbackkey"></a> `fallbackKey` | [`SignedKey`](#signedkey) |

***

<a id="claimedkeys"></a>

### ClaimedKeys

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-devicekeys"></a> `deviceKeys` | [`DeviceKeys`](#devicekeys) |
| <a id="property-onetimekey"></a> `oneTimeKey?` | [`SignedKey`](#signedkey) |

***

<a id="messagequeue"></a>

### MessageQueue

Holds messages until each recipient confirms that they stored them.

A message is identified by its sender and ID, because senders choose the IDs.

#### Methods

<a id="add"></a>

##### add()

```ts
add(userId, message): Promise<void>;
```

Add a message for a user. Must not resolve before it is stored as durably as you
need, because the sender is then told that it was sent. Adding a waiting message
again must change nothing. Throw `QueueFullError` to refuse it.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `message` | [`RelayMessage`](#relaymessage) |

###### Returns

`Promise`\<`void`\>

<a id="addtoall"></a>

##### addToAll()?

```ts
addToAll?(userIds, message): Promise<void>;
```

Add a group message for every member at once. Without this, `add()` runs for each.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userIds` | `string`[] |
| `message` | [`RelayMessage`](#relaymessage) |

###### Returns

`Promise`\<`void`\>

<a id="list-2"></a>

##### list()

```ts
list(userId): Promise<RelayMessage[]>;
```

A user's waiting messages, oldest first.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<[`RelayMessage`](#relaymessage)[]\>

<a id="remove-4"></a>

##### remove()

```ts
remove(
   userId, 
   senderId, 
   messageId
): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `senderId` | `string` |
| `messageId` | `string` |

###### Returns

`Promise`\<`void`\>

***

<a id="authenticated"></a>

### Authenticated

Who a token belongs to.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-userid-1"></a> `userId` | `string` | - |
| <a id="property-expiresat-1"></a> `expiresAt?` | `number` | When the connection must sign in again, in milliseconds since 1970 |

***

<a id="chatserveroptions"></a>

### ChatServerOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-port"></a> `port?` | `number` | Port to listen on. Use this or `server`. |
| <a id="property-host"></a> `host?` | `string` | - |
| <a id="property-server"></a> `server?` | \| `Server`\<*typeof* `IncomingMessage`, *typeof* `ServerResponse`\> \| `Server`\<*typeof* `IncomingMessage`, *typeof* `ServerResponse`\> | An existing HTTP(S) server to attach to. |
| <a id="property-path"></a> `path?` | `string` | Only accept connections on this path, such as "/ws" |
| <a id="property-authenticate"></a> `authenticate` | (`token`) => \| [`Authenticated`](#authenticated) \| `Promise`\<[`Authenticated`](#authenticated) \| `undefined`\> \| `undefined` | Check a token and say who it belongs to. Return `undefined`, or throw, to refuse it. The token comes from the client's `getToken` option. |
| <a id="property-getgroupmembers"></a> `getGroupMembers?` | (`groupId`) => `Promise`\<`string`[] \| `undefined`\> | The current members of a group, or `undefined` if it does not exist. Decides who may send to a group and who receives it. Without this, group messages are refused. |
| <a id="property-keydirectory"></a> `keyDirectory?` | [`KeyDirectory`](#keydirectory) | Where users' public encryption keys are stored. Lets clients use `ServerKeyDirectory`. Without this, they need another way to exchange keys. |
| <a id="property-geticeservers"></a> `getIceServers?` | (`userId`) => [`IceServer`](#iceserver)[] \| `Promise`\<[`IceServer`](#iceserver)[]\> | The STUN and TURN servers that a user should use for calls, such as from `createTurnServer()`. Without this, calls work only where a direct connection does. |
| <a id="property-groupcalls"></a> `groupCalls?` | [`CallRooms`](#callrooms) | The media server for group calls, such as `LiveKitRooms`. Members of a group may join its call. Needs `getGroupMembers`. Without this, there are no group calls. |
| <a id="property-iscallhost"></a> `isCallHost?` | (`groupId`, `userId`) => `boolean` \| `Promise`\<`boolean`\> | Who may mute and remove people in the call of a group, lock it, and end it for everyone. Several people can be hosts. Default: nobody. |
| <a id="property-calllinks"></a> `callLinks?` | [`CallLinkStore`](#calllinkstore) | Where the links are kept with which hosts invite guests. Default: in memory, for one server. |
| <a id="property-cansend"></a> `canSend?` | (`senderId`, `receiverId`) => `boolean` \| `Promise`\<`boolean`\> | Whether someone may write to someone else, for example for block lists. Default: yes. |
| <a id="property-canseepresence"></a> `canSeePresence?` | (`viewerId`, `userId`) => `boolean` \| `Promise`\<`boolean`\> | Whether someone may see if someone else is online. Default: no. |
| <a id="property-queue"></a> `queue?` | [`MessageQueue`](#messagequeue) | Where messages wait for their recipients. Default: in memory, lost on restart. |
| <a id="property-cluster"></a> `cluster?` | [`Cluster`](#cluster) | Connects this server to others that run at the same time, such as `RedisCluster` from `chatly-sdk/server/redis`. They must share the `queue` and `keyDirectory`. |
| <a id="property-limits"></a> `limits?` | `Partial`\<[`RateLimits`](#ratelimits)\> | Rate limits that differ from the defaults. They count within this process only. |
| <a id="property-clientaddress"></a> `clientAddress?` | (`request`) => `string` \| `undefined` | The address that a request came from, for the limit on new connections. Set this behind a reverse proxy, and only use a header that your proxy overwrites. By default the address of the connection is used, and local addresses are not limited. |
| <a id="property-maxframesize"></a> `maxFrameSize?` | `number` | Largest frame in bytes. Default: 1 MiB. Files belong in a storage provider. |
| <a id="property-authtimeout"></a> `authTimeout?` | `number` | How long a connection may take to sign in, in ms. Default: 10 seconds. |
| <a id="property-heartbeatinterval"></a> `heartbeatInterval?` | `number` | How often to check that connections are alive, in ms. Default: 30 seconds. |
| <a id="property-onerror"></a> `onError?` | (`error`) => `void` | Called when one of the functions above or the queue fails. Default: writes the type and location of the error, but not its text, which can contain user data. |

## Type Aliases

<a id="callsource"></a>

### CallSource

```ts
type CallSource = "microphone" | "camera" | "screen";
```

What someone can send in a call.

***

<a id="groupcallcontrol"></a>

### GroupCallControl

```ts
type GroupCallControl = 
  | {
  type: "mute";
  userId?: string;
  source: CallSource;
  roomId?: string;
}
  | {
  type: "remove";
  userId: string;
}
  | {
  type: "lock";
  isLocked: boolean;
}
  | {
  type: "recording";
  isAllowed: boolean;
}
  | {
  type: "admit" | "refuse";
  userId: string;
}
  | {
  type: "open-breakouts";
  rooms: object[];
}
  | {
  type: "move";
  userId: string;
  roomId: string | null;
}
  | {
  type: "close-breakouts";
  delay: number;
}
  | {
  type: "end";
};
```

What a host can do.

#### Union Members

##### Type Literal

```ts
{
  type: "mute";
  userId?: string;
  source: CallSource;
  roomId?: string;
}
```

With `roomId`, in a breakout room

***

##### Type Literal

```ts
{
  type: "remove";
  userId: string;
}
```

Until the call is over, they cannot come back

***

##### Type Literal

```ts
{
  type: "lock";
  isLocked: boolean;
}
```

While it is locked, only hosts can join

***

##### Type Literal

```ts
{
  type: "recording";
  isAllowed: boolean;
}
```

Whether those who are not hosts may record. Clients obey, but the server cannot check it

***

##### Type Literal

```ts
{
  type: "admit" | "refuse";
  userId: string;
}
```

Let someone in who asked with a link, or not. Then they cannot ask again in this call

***

##### Type Literal

```ts
{
  type: "open-breakouts";
  rooms: object[];
}
```

Split the call

***

##### Type Literal

```ts
{
  type: "move";
  userId: string;
  roomId: string | null;
}
```

Into a breakout room, or `null` for none

***

##### Type Literal

```ts
{
  type: "close-breakouts";
  delay: number;
}
```

Everyone comes back after `delay` ms

***

##### Type Literal

```ts
{
  type: "end";
}
```

For everyone

***

<a id="knockanswer"></a>

### KnockAnswer

```ts
type KnockAnswer = 
  | {
  status: "not-started";
}
  | {
  status: "waiting";
}
  | {
  status: "member";
  groupId: string;
}
  | object & RoomAccess;
```

What a client gets that asks to come in.

#### Union Members

##### Type Literal

```ts
{
  status: "not-started";
}
```

Nobody is in the call

***

##### Type Literal

```ts
{
  status: "waiting";
}
```

***

##### Type Literal

```ts
{
  status: "member";
  groupId: string;
}
```

They do not need the link

***

`object` & [`RoomAccess`](#roomaccess)

`introducerId` can tell the guest who the others are

***

<a id="groupcallrequest"></a>

### GroupCallRequest

```ts
type GroupCallRequest = 
  | {
  action: "join-group-call";
  groupId: string;
}
  | {
  action: "get-group-call";
  groupId: string;
}
  | {
  action: "join-breakout";
  groupId: string;
  roomId: string;
}
  | {
  action: "control-group-call";
  groupId: string;
  control: GroupCallControl;
}
  | {
  action: "create-call-link";
  groupId: string;
  lifetime?: number;
}
  | {
  action: "get-call-links";
  groupId: string;
}
  | {
  action: "revoke-call-link";
  groupId: string;
  linkId: string;
}
  | {
  action: "knock";
  linkId: string;
  name: string;
};
```

#### Union Members

##### Type Literal

```ts
{
  action: "join-group-call";
  groupId: string;
}
```

***

##### Type Literal

```ts
{
  action: "get-group-call";
  groupId: string;
}
```

***

##### Type Literal

```ts
{
  action: "join-breakout";
  groupId: string;
  roomId: string;
}
```

Also for guests

***

##### Type Literal

```ts
{
  action: "control-group-call";
  groupId: string;
  control: GroupCallControl;
}
```

For hosts only

***

##### Type Literal

```ts
{
  action: "create-call-link";
  groupId: string;
  lifetime?: number;
}
```

These three are for hosts only. `lifetime` is in ms

***

##### Type Literal

```ts
{
  action: "get-call-links";
  groupId: string;
}
```

***

##### Type Literal

```ts
{
  action: "revoke-call-link";
  groupId: string;
  linkId: string;
}
```

***

##### Type Literal

```ts
{
  action: "knock";
  linkId: string;
  name: string;
}
```

For everyone who has a link. Repeat it while waiting

***

<a id="serverrequest"></a>

### ServerRequest

```ts
type ServerRequest = 
  | KeyRequest
  | {
  action: "get-ice-servers";
}
  | GroupCallRequest;
```

Requests that get a `response`.

#### Union Members

[`KeyRequest`](#keyrequest)

***

##### Type Literal

```ts
{
  action: "get-ice-servers";
}
```

Which STUN and TURN servers to use for a call

***

[`GroupCallRequest`](#groupcallrequest)

***

<a id="keyrequest"></a>

### KeyRequest

```ts
type KeyRequest = 
  | {
  action: "get-keys";
  userId: string;
}
  | {
  action: "claim-keys";
  userId: string;
}
  | {
  action: "put-keys";
  keys: DeviceKeys;
}
  | {
  action: "add-one-time-keys";
  identityKey: string;
  keys: SignedKey[];
}
  | {
  action: "count-one-time-keys";
};
```

The last three are always about the sender's own keys.

***

<a id="clientframe"></a>

### ClientFrame

```ts
type ClientFrame = 
  | {
  type: "auth";
  token: string;
}
  | {
  type: "message";
  message: RelayMessage;
}
  | {
  type: "received";
  id: string;
  senderId: string;
}
  | {
  type: "watch";
  userIds: string[];
}
  | {
  type: "request";
  id: string;
  request: ServerRequest;
}
  | {
  type: "ping";
};
```

#### Union Members

##### Type Literal

```ts
{
  type: "auth";
  token: string;
}
```

***

##### Type Literal

```ts
{
  type: "message";
  message: RelayMessage;
}
```

***

##### Type Literal

```ts
{
  type: "received";
  id: string;
  senderId: string;
}
```

The client has stored a message, so the server can drop it

***

##### Type Literal

```ts
{
  type: "watch";
  userIds: string[];
}
```

Replaces the users whose presence this connection follows

***

##### Type Literal

```ts
{
  type: "request";
  id: string;
  request: ServerRequest;
}
```

***

##### Type Literal

```ts
{
  type: "ping";
}
```

***

<a id="errorcode"></a>

### ErrorCode

```ts
type ErrorCode = 
  | "invalid"
  | "forbidden"
  | "locked"
  | "rate-limited"
  | "queue-full"
  | "internal";
```

***

<a id="serverframe"></a>

### ServerFrame

```ts
type ServerFrame = 
  | {
  type: "ready";
  userId: string;
}
  | {
  type: "message";
  message: RelayMessage;
}
  | {
  type: "sent";
  id: string;
}
  | {
  type: "presence";
  userId: string;
  online: boolean;
}
  | {
  type: "error";
  code: ErrorCode;
  message: string;
  id?: string;
  retryAfter?: number;
}
  | {
  type: "response";
  id: string;
  result: unknown;
}
  | {
  type: "response";
  id: string;
  error: {
     code: ErrorCode;
     message: string;
     retryAfter?: number;
  };
}
  | {
  type: "keys-low";
}
  | {
  type: "pong";
};
```

#### Union Members

##### Type Literal

```ts
{
  type: "ready";
  userId: string;
}
```

***

##### Type Literal

```ts
{
  type: "message";
  message: RelayMessage;
}
```

***

##### Type Literal

```ts
{
  type: "sent";
  id: string;
}
```

A message is safely queued for everyone it is for

***

##### Type Literal

```ts
{
  type: "presence";
  userId: string;
  online: boolean;
}
```

***

##### Type Literal

```ts
{
  type: "error";
  code: ErrorCode;
  message: string;
  id?: string;
  retryAfter?: number;
}
```

`id` is the message that was refused, if it was about one. `retryAfter` comes with
"rate-limited", in milliseconds.

***

##### Type Literal

```ts
{
  type: "response";
  id: string;
  result: unknown;
}
```

***

##### Type Literal

```ts
{
  type: "response";
  id: string;
  error: {
     code: ErrorCode;
     message: string;
     retryAfter?: number;
  };
}
```

***

##### Type Literal

```ts
{
  type: "keys-low";
}
```

The user should upload more one-time keys

***

##### Type Literal

```ts
{
  type: "pong";
}
```

## Functions

<a id="createturnserver"></a>

### createTurnServer()

```ts
function createTurnServer(__namedParameters): IceServer;
```

Makes a password for a TURN server that expires. Works with coturn and other servers that
support `use-auth-secret`, which check it without asking anyone. The user name is random,
so that the TURN server does not learn who is calling.

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `__namedParameters` | [`TurnOptions`](#turnoptions) |

#### Returns

[`IceServer`](#iceserver)
