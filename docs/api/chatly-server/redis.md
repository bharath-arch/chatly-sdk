# chatly-server/redis

Run several servers, connected through Redis 7 or newer.

## Classes

<a id="redisqueue"></a>

### RedisQueue

Keeps waiting messages in Redis, for one or more servers.

#### Implements

- [`MessageQueue`](../chatly-server.md#messagequeue)

#### Constructors

<a id="constructor"></a>

##### Constructor

```ts
new RedisQueue(client, options?): RedisQueue;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `client` | [`RedisClient`](#redisclient) |
| `options?` | [`RedisQueueOptions`](#redisqueueoptions) |

###### Returns

[`RedisQueue`](#redisqueue)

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
| `message` | [`RelayMessage`](../chatly-server.md#relaymessage) |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`MessageQueue`](../chatly-server.md#messagequeue).[`add`](../chatly-server.md#add)

<a id="addtoall"></a>

##### addToAll()

```ts
addToAll(userIds, message): Promise<void>;
```

Either everyone gets the message or nobody does.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userIds` | `string`[] |
| `message` | [`RelayMessage`](../chatly-server.md#relaymessage) |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`MessageQueue`](../chatly-server.md#messagequeue).[`addToAll`](../chatly-server.md#addtoall)

<a id="list"></a>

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

`Promise`\<[`RelayMessage`](../chatly-server.md#relaymessage)[]\>

###### Implementation of

[`MessageQueue`](../chatly-server.md#messagequeue).[`list`](../chatly-server.md#list)

<a id="remove"></a>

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

[`MessageQueue`](../chatly-server.md#messagequeue).[`remove`](../chatly-server.md#remove)

***

<a id="rediscluster"></a>

### RedisCluster

Lets several servers deliver to each other's users, and share who is online.

#### Implements

- [`Cluster`](../chatly-server.md#cluster)

#### Constructors

<a id="constructor-1"></a>

##### Constructor

```ts
new RedisCluster(options): RedisCluster;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options` | [`RedisClusterOptions`](#redisclusteroptions) |

###### Returns

[`RedisCluster`](#rediscluster)

#### Methods

<a id="subscribe-1"></a>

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

###### Implementation of

[`Cluster`](../chatly-server.md#cluster).[`subscribe`](../chatly-server.md#subscribe)

<a id="unsubscribe-1"></a>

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

###### Implementation of

[`Cluster`](../chatly-server.md#cluster).[`unsubscribe`](../chatly-server.md#unsubscribe)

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

###### Implementation of

[`Cluster`](../chatly-server.md#cluster).[`publish`](../chatly-server.md#publish)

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

###### Implementation of

[`Cluster`](../chatly-server.md#cluster).[`join`](../chatly-server.md#join)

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

###### Implementation of

[`Cluster`](../chatly-server.md#cluster).[`leave`](../chatly-server.md#leave)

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

###### Implementation of

[`Cluster`](../chatly-server.md#cluster).[`isOnline`](../chatly-server.md#isonline)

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

###### Implementation of

[`Cluster`](../chatly-server.md#cluster).[`onResync`](../chatly-server.md#onresync)

## Interfaces

<a id="redisclient"></a>

### RedisClient

The parts used of a client from the `redis` package. Redis Cluster is not supported.

#### Methods

<a id="sendcommand"></a>

##### sendCommand()

```ts
sendCommand(command): Promise<unknown>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `command` | `string`[] |

###### Returns

`Promise`\<`unknown`\>

***

<a id="redissubscriber"></a>

### RedisSubscriber

#### Methods

<a id="subscribe"></a>

##### subscribe()

```ts
subscribe(channel, listener): Promise<unknown>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `channel` | `string` |
| `listener` | (`data`) => `void` |

###### Returns

`Promise`\<`unknown`\>

<a id="unsubscribe"></a>

##### unsubscribe()

```ts
unsubscribe(channel): Promise<unknown>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `channel` | `string` |

###### Returns

`Promise`\<`unknown`\>

<a id="on"></a>

##### on()

```ts
on(event, listener): unknown;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `event` | `"ready"` |
| `listener` | () => `void` |

###### Returns

`unknown`

***

<a id="redisqueueoptions"></a>

### RedisQueueOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-prefix"></a> `prefix?` | `string` | Put before every key. Default: "chatly:" |
| <a id="property-maxperuser"></a> `maxPerUser?` | `number` | Messages that may wait for one user. Default: 10,000 |
| <a id="property-maxtotalsize"></a> `maxTotalSize?` | `number` | Characters of message content that may wait in total. Default: 256 MiB |
| <a id="property-maxsizepersender"></a> `maxSizePerSender?` | `number` | The same for one sender, so that nobody uses up the space for everyone. Default: 16 MiB |

***

<a id="redisclusteroptions"></a>

### RedisClusterOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-client"></a> `client` | [`RedisClient`](#redisclient) | - |
| <a id="property-subscriber"></a> `subscriber` | [`RedisSubscriber`](#redissubscriber) | A second connection, because Redis allows nothing else on one that subscribes |
| <a id="property-prefix-1"></a> `prefix?` | `string` | Put before every key and channel. Default: "chatly:" |
