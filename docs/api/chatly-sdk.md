# chatly-sdk

The main package. Runs in Node.js and browsers. Start with [ChatSDK](#chatsdk).

## Classes

<a id="chatsession"></a>

### ChatSession

A 1:1 chat. Messages are encrypted with Olm, so each has its own key and is bound to
its ID, sender, recipient and time.

#### Constructors

<a id="constructor"></a>

##### Constructor

```ts
new ChatSession(
   id, 
   userA, 
   userB, 
   options
): ChatSession;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |
| `userA` | [`UserProfile`](#userprofile) |
| `userB` | [`UserProfile`](#userprofile) |
| `options` | [`ChatSessionOptions`](#chatsessionoptions) |

###### Returns

[`ChatSession`](#chatsession)

#### Methods

<a id="initialize"></a>

##### initialize()

```ts
initialize(): Promise<void>;
```

Check that a participant's private identity is on this device, and that the other
one still has the identity seen before.

###### Returns

`Promise`\<`void`\>

<a id="encrypt"></a>

##### encrypt()

```ts
encrypt(plaintext, senderId): Promise<Message>;
```

Encrypt a message for this session

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `plaintext` | `string` |
| `senderId` | `string` |

###### Returns

`Promise`\<[`Message`](#message)\>

<a id="encryptmedia"></a>

##### encryptMedia()

```ts
encryptMedia(
   plaintext, 
   media, 
   senderId
): Promise<Message>;
```

Encrypt a media message for this session. The file gets its own random key, which
travels with its name and details inside the encrypted message.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `plaintext` | `string` |
| `media` | [`MediaAttachment`](#mediaattachment) |
| `senderId` | `string` |

###### Returns

`Promise`\<[`Message`](#message)\>

<a id="decrypt"></a>

##### decrypt()

```ts
decrypt(message, user): Promise<string>;
```

Decrypt a message in this session. Can be repeated: the device keeps an encrypted
copy, because Olm can decrypt each message only once.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | [`Message`](#message) |
| `user` | [`UserProfile`](#userprofile) |

###### Returns

`Promise`\<`string`\>

<a id="decryptmedia"></a>

##### decryptMedia()

```ts
decryptMedia(message, user): Promise<{
  text: string;
  media: MediaAttachment;
}>;
```

Decrypt a media message in this session

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | [`Message`](#message) |
| `user` | [`UserProfile`](#userprofile) |

###### Returns

`Promise`\<\{
  `text`: `string`;
  `media`: [`MediaAttachment`](#mediaattachment);
\}\>

#### Properties

| Property | Modifier | Type |
| ------ | ------ | ------ |
| <a id="id"></a> `id` | `public readonly` | `string` |
| <a id="usera"></a> `userA` | `public readonly` | [`UserProfile`](#userprofile) |
| <a id="userb"></a> `userB` | `public readonly` | [`UserProfile`](#userprofile) |

***

<a id="groupsession"></a>

### GroupSession

A group chat. Messages are encrypted with Megolm under a random key per sender, which
is replaced when the members change.

#### Constructors

<a id="constructor-1"></a>

##### Constructor

```ts
new GroupSession(group, options): GroupSession;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `group` | [`Group`](#group-1) |
| `options` | [`GroupSessionOptions`](#groupsessionoptions) |

###### Returns

[`GroupSession`](#groupsession)

#### Methods

<a id="encrypt-1"></a>

##### encrypt()

```ts
encrypt(plaintext, senderId): Promise<Message>;
```

Encrypt a message for this group

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `plaintext` | `string` |
| `senderId` | `string` |

###### Returns

`Promise`\<[`Message`](#message)\>

<a id="encryptmedia-1"></a>

##### encryptMedia()

```ts
encryptMedia(
   plaintext, 
   media, 
   senderId
): Promise<Message>;
```

Encrypt a media message for this group. The file gets its own random key, which
travels with its name and details inside the encrypted message.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `plaintext` | `string` |
| `media` | [`MediaAttachment`](#mediaattachment) |
| `senderId` | `string` |

###### Returns

`Promise`\<[`Message`](#message)\>

<a id="confirmsent"></a>

##### confirmSent()

```ts
confirmSent(message): Promise<void>;
```

Record that a message from `encrypt()` or `encryptMedia()` was sent. Optional: until
then, messages repeat the encrypted group key and are larger. `ChatSDK` calls it.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | [`Message`](#message) |

###### Returns

`Promise`\<`void`\>

<a id="decrypt-1"></a>

##### decrypt()

```ts
decrypt(message, user): Promise<string>;
```

Decrypt a message in this group, as one of its members

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | [`Message`](#message) |
| `user` | [`UserProfile`](#userprofile) |

###### Returns

`Promise`\<`string`\>

<a id="decryptmedia-1"></a>

##### decryptMedia()

```ts
decryptMedia(message, user): Promise<{
  text: string;
  media: MediaAttachment;
}>;
```

Decrypt a media message in this group, as one of its members

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | [`Message`](#message) |
| `user` | [`UserProfile`](#userprofile) |

###### Returns

`Promise`\<\{
  `text`: `string`;
  `media`: [`MediaAttachment`](#mediaattachment);
\}\>

#### Properties

| Property | Modifier | Type |
| ------ | ------ | ------ |
| <a id="group"></a> `group` | `public` | [`Group`](#group-1) |

***

<a id="chatsdk"></a>

### ChatSDK

Main ChatSDK class - WhatsApp-style chat SDK
Extends EventEmitter to provide event-driven architecture

Events:
- message:sent - Emitted when a message is sent
- message:received - Emitted when a message is received
- message:failed - Emitted when sending fails, with whether it will be tried again
- message:delivered - Emitted when a recipient's device decrypted a message
- message:read - Emitted when a recipient read a message
- connection:state - Emitted when connection state changes
- session:created - Emitted when a session is created
- group:created - Emitted when a group is created
- group:updated - Emitted when a member is added or removed
- group:members-changed - Emitted when someone else changed the members, on the next message
- user:created - Emitted when a user is created
- error - Emitted when an error occurs

#### Extends

- `EventEmitter`

#### Constructors

<a id="constructor-2"></a>

##### Constructor

```ts
new ChatSDK(config): ChatSDK;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `config` | [`ChatSDKConfig`](#chatsdkconfig) |

###### Returns

[`ChatSDK`](#chatsdk)

###### Overrides

`EventEmitter.constructor`

#### Methods

<a id="createuser"></a>

##### createUser()

```ts
createUser(username): Promise<UserProfile>;
```

Create a new user with generated identity keys. The private key goes to the
key store; only the public profile is stored, emitted and returned.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `username` | `string` |

###### Returns

`Promise`\<[`UserProfile`](#userprofile)\>

<a id="importuser"></a>

##### importUser()

```ts
importUser(userData, identity?): Promise<UserProfile>;
```

Import an existing user. Pass `identity` when the user belongs to this device,
so that it can be used to encrypt and decrypt.

To import a 2.x user, separate the private key first with `splitLegacyUser()`.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userData` | [`StoredUser`](#storeduser) |
| `identity?` | [`LocalIdentity`](#localidentity) |

###### Returns

`Promise`\<[`UserProfile`](#userprofile)\>

<a id="setcurrentuser"></a>

##### setCurrentUser()

```ts
setCurrentUser(user): Promise<void>;
```

Set the current active user

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `user` | [`UserProfile`](#userprofile) |

###### Returns

`Promise`\<`void`\>

<a id="publishkeys"></a>

##### publishKeys()

```ts
publishKeys(options?): Promise<number>;
```

Publish the current user's public encryption keys, so that others can start an
encrypted chat while this user is offline. `createUser()` does this once; call it
again on every start and from time to time while running, to replace used keys.

Returns the number of one-time keys uploaded.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options?` | [`PublishKeysOptions`](#publishkeysoptions) |

###### Returns

`Promise`\<`number`\>

<a id="trustnewidentity"></a>

##### trustNewIdentity()

```ts
trustNewIdentity(contactId): Promise<void>;
```

Accept a contact's new encryption identity after an `IdentityChangedError`. Do this
only when the user confirms it, ideally after checking with the contact another way.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `contactId` | `string` |

###### Returns

`Promise`\<`void`\>

<a id="getsafetynumber"></a>

##### getSafetyNumber()

```ts
getSafetyNumber(contactId): Promise<string>;
```

The safety number for a chat with a contact: 60 digits, the same on both devices.
Show it as text or as a QR code. If it differs, someone may be in between.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `contactId` | `string` |

###### Returns

`Promise`\<`string`\>

<a id="verifycontact"></a>

##### verifyContact()

```ts
verifyContact(contactId, safetyNumber): Promise<void>;
```

Mark a contact as verified. Pass the number scanned from *their* device, or the one
you showed once the user confirms that both are the same. Throws a `ValidationError`
if it does not match.
A match also accepts the contact's new identity, if they have one.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `contactId` | `string` |
| `safetyNumber` | `string` |

###### Returns

`Promise`\<`void`\>

<a id="iscontactverified"></a>

##### isContactVerified()

```ts
isContactVerified(contactId): Promise<boolean>;
```

Whether the user verified this contact's current identity.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `contactId` | `string` |

###### Returns

`Promise`\<`boolean`\>

<a id="clearverification"></a>

##### clearVerification()

```ts
clearVerification(contactId): Promise<void>;
```

Undo `verifyContact()`.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `contactId` | `string` |

###### Returns

`Promise`\<`void`\>

<a id="getcurrentuser"></a>

##### getCurrentUser()

```ts
getCurrentUser(): UserProfile | null;
```

Get the current active user

###### Returns

[`UserProfile`](#userprofile) \| `null`

<a id="startsession"></a>

##### startSession()

```ts
startSession(userA, userB): Promise<ChatSession>;
```

Start a 1:1 chat session between two users

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userA` | [`UserProfile`](#userprofile) |
| `userB` | [`UserProfile`](#userprofile) |

###### Returns

`Promise`\<[`ChatSession`](#chatsession)\>

<a id="creategroup"></a>

##### createGroup()

```ts
createGroup(name, members): Promise<GroupSession>;
```

Create a new group with members

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `name` | `string` |
| `members` | [`UserProfile`](#userprofile)[] |

###### Returns

`Promise`\<[`GroupSession`](#groupsession)\>

<a id="addgroupmember"></a>

##### addGroupMember()

```ts
addGroupMember(groupId, user): Promise<GroupSession>;
```

Add a member to a group. They can read messages sent from now on, not earlier ones.
Your server must check that the caller may do this.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |
| `user` | [`UserProfile`](#userprofile) |

###### Returns

`Promise`\<[`GroupSession`](#groupsession)\>

<a id="removegroupmember"></a>

##### removeGroupMember()

```ts
removeGroupMember(groupId, userId): Promise<GroupSession>;
```

Remove a member from a group. They keep what they already received, but get no key
for messages sent from now on. Your server must check that the caller may do this.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |
| `userId` | `string` |

###### Returns

`Promise`\<[`GroupSession`](#groupsession)\>

<a id="loadgroup"></a>

##### loadGroup()

```ts
loadGroup(id): Promise<GroupSession>;
```

Load an existing group by ID

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |

###### Returns

`Promise`\<[`GroupSession`](#groupsession)\>

<a id="sendmessage"></a>

##### sendMessage()

```ts
sendMessage(session, plaintext): Promise<Message>;
```

Send a message in a chat session (1:1 or group).

Resolves once the message is saved, and was sent if possible. If not, it is kept in
the key store and sent as soon as it can be, also after a restart. Messages of one
conversation arrive in the order of these calls.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `session` | [`ChatSession`](#chatsession) \| [`GroupSession`](#groupsession) |
| `plaintext` | `string` |

###### Returns

`Promise`\<[`Message`](#message)\>

<a id="sendmediamessage"></a>

##### sendMediaMessage()

```ts
sendMediaMessage(
   session, 
   caption, 
   media
): Promise<Message>;
```

Send a media message in a chat session (1:1 or group). It takes its place in the
conversation once the file is uploaded, so that text does not wait for a large file.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `session` | [`ChatSession`](#chatsession) \| [`GroupSession`](#groupsession) |
| `caption` | `string` |
| `media` | [`MediaAttachment`](#mediaattachment) |

###### Returns

`Promise`\<[`Message`](#message)\>

<a id="markasread"></a>

##### markAsRead()

```ts
markAsRead(messages): void;
```

Tell the senders that the user has read their messages. Call it when the messages are
shown, or not at all if the user turned read receipts off.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `messages` | [`Message`](#message) \| [`Message`](#message)[] |

###### Returns

`void`

<a id="decryptmessage"></a>

##### decryptMessage()

```ts
decryptMessage(message, user): Promise<string>;
```

Decrypt a message

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | [`Message`](#message) |
| `user` | [`UserProfile`](#userprofile) |

###### Returns

`Promise`\<`string`\>

<a id="decryptmediamessage"></a>

##### decryptMediaMessage()

```ts
decryptMediaMessage(message, user): Promise<{
  text: string;
  media: MediaAttachment;
}>;
```

Decrypt a media message

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | [`Message`](#message) |
| `user` | [`UserProfile`](#userprofile) |

###### Returns

`Promise`\<\{
  `text`: `string`;
  `media`: [`MediaAttachment`](#mediaattachment);
\}\>

<a id="getmessagesforuser"></a>

##### getMessagesForUser()

```ts
getMessagesForUser(userId): Promise<Message[]>;
```

Get messages for a user

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<[`Message`](#message)[]\>

<a id="getmessagesforgroup"></a>

##### getMessagesForGroup()

```ts
getMessagesForGroup(groupId): Promise<Message[]>;
```

Get messages for a group

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |

###### Returns

`Promise`\<[`Message`](#message)[]\>

<a id="gettransport"></a>

##### getTransport()

```ts
getTransport(): TransportAdapter | undefined;
```

Get the transport adapter

###### Returns

[`TransportAdapter`](#transportadapter) \| `undefined`

<a id="listusers"></a>

##### listUsers()

```ts
listUsers(): Promise<UserProfile[]>;
```

Get all users

###### Returns

`Promise`\<[`UserProfile`](#userprofile)[]\>

<a id="getuserbyid"></a>

##### getUserById()

```ts
getUserById(userId): Promise<UserProfile | undefined>;
```

Get user by ID

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<[`UserProfile`](#userprofile) \| `undefined`\>

<a id="listgroups"></a>

##### listGroups()

```ts
listGroups(): Promise<Group[]>;
```

Get all groups

###### Returns

`Promise`\<[`Group`](#group-1)[]\>

<a id="getconnectionstate"></a>

##### getConnectionState()

```ts
getConnectionState(): ConnectionState;
```

Get connection state

###### Returns

[`ConnectionState`](#connectionstate)

<a id="isconnected"></a>

##### isConnected()

```ts
isConnected(): boolean;
```

Check if connected

###### Returns

`boolean`

<a id="disconnect"></a>

##### disconnect()

```ts
disconnect(): Promise<void>;
```

Disconnect transport

###### Returns

`Promise`\<`void`\>

<a id="reconnect"></a>

##### reconnect()

```ts
reconnect(): Promise<void>;
```

Reconnect transport

###### Returns

`Promise`\<`void`\>

<a id="getqueuestatus"></a>

##### getQueueStatus()

```ts
getQueueStatus(): object;
```

Messages, including receipts, that the server has not confirmed yet. `pending` were
not tried yet, and `retryable` failed and will be tried again.

###### Returns

`object`

| Name | Type |
| ------ | ------ |
| `size` | `number` |
| `pending` | `number` |
| `retryable` | `number` |

***

<a id="indexeddbkeystore"></a>

### IndexedDBKeyStore

Browser key store. Identities and secrets are encrypted in IndexedDB with AES-256-GCM under
a non-extractable WebCrypto key, so a copy of the stored records alone does not
reveal them.

Script running on the same origin (XSS) can still use the key through this
class. Browsers may also clear site data; call `navigator.storage.persist()` to
ask them not to.

#### Implements

- [`KeyStore`](#keystore)

#### Constructors

<a id="constructor-3"></a>

##### Constructor

```ts
new IndexedDBKeyStore(databaseName?): IndexedDBKeyStore;
```

###### Parameters

| Parameter | Type | Default value |
| ------ | ------ | ------ |
| `databaseName?` | `string` | `"chatly-keystore"` |

###### Returns

[`IndexedDBKeyStore`](#indexeddbkeystore)

#### Methods

<a id="save-1"></a>

##### save()

```ts
save(identity): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `identity` | [`LocalIdentity`](#localidentity) |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`KeyStore`](#keystore).[`save`](#save)

<a id="load-1"></a>

##### load()

```ts
load(userId): Promise<LocalIdentity | undefined>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<[`LocalIdentity`](#localidentity) \| `undefined`\>

###### Implementation of

[`KeyStore`](#keystore).[`load`](#load)

<a id="delete-1"></a>

##### delete()

```ts
delete(userId): Promise<void>;
```

Delete the identity and every secret of a user.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`KeyStore`](#keystore).[`delete`](#delete)

<a id="savesecret-1"></a>

##### saveSecret()

```ts
saveSecret(
   userId, 
   name, 
   secret
): Promise<void>;
```

Store a named private record for a user, replacing any previous one. This is
called often, and must not resolve before the record is durable: losing the
latest encryption state can reuse message keys.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `name` | `string` |
| `secret` | `Uint8Array` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`KeyStore`](#keystore).[`saveSecret`](#savesecret)

<a id="loadsecret-1"></a>

##### loadSecret()

```ts
loadSecret(userId, name): Promise<Uint8Array<ArrayBufferLike> | undefined>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `name` | `string` |

###### Returns

`Promise`\<`Uint8Array`\<`ArrayBufferLike`\> \| `undefined`\>

###### Implementation of

[`KeyStore`](#keystore).[`loadSecret`](#loadsecret)

<a id="deletesecret-1"></a>

##### deleteSecret()

```ts
deleteSecret(userId, name): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `name` | `string` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`KeyStore`](#keystore).[`deleteSecret`](#deletesecret)

#### Properties

| Property | Modifier | Type | Description |
| ------ | ------ | ------ | ------ |
| <a id="lockname"></a> `lockName` | `readonly` | `string` | Set this if several browser tabs can use the same data. It names the lock that keeps them from changing it at once, so it must be the same in every tab, and different for other data. Without it, only one tab or process may use a key store at a time. |

***

<a id="inmemorykeystore"></a>

### InMemoryKeyStore

Keeps identities in memory only. For tests and demos: every key is lost when
the process exits, and messages encrypted to it can no longer be read.

#### Implements

- [`KeyStore`](#keystore)

#### Constructors

<a id="constructor-4"></a>

##### Constructor

```ts
new InMemoryKeyStore(): InMemoryKeyStore;
```

###### Returns

[`InMemoryKeyStore`](#inmemorykeystore)

#### Methods

<a id="save-2"></a>

##### save()

```ts
save(identity): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `identity` | [`LocalIdentity`](#localidentity) |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`KeyStore`](#keystore).[`save`](#save)

<a id="load-2"></a>

##### load()

```ts
load(userId): Promise<LocalIdentity | undefined>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<[`LocalIdentity`](#localidentity) \| `undefined`\>

###### Implementation of

[`KeyStore`](#keystore).[`load`](#load)

<a id="delete-2"></a>

##### delete()

```ts
delete(userId): Promise<void>;
```

Delete the identity and every secret of a user.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`KeyStore`](#keystore).[`delete`](#delete)

<a id="savesecret-2"></a>

##### saveSecret()

```ts
saveSecret(
   userId, 
   name, 
   secret
): Promise<void>;
```

Store a named private record for a user, replacing any previous one. This is
called often, and must not resolve before the record is durable: losing the
latest encryption state can reuse message keys.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `name` | `string` |
| `secret` | `Uint8Array` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`KeyStore`](#keystore).[`saveSecret`](#savesecret)

<a id="loadsecret-2"></a>

##### loadSecret()

```ts
loadSecret(userId, name): Promise<Uint8Array<ArrayBufferLike> | undefined>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `name` | `string` |

###### Returns

`Promise`\<`Uint8Array`\<`ArrayBufferLike`\> \| `undefined`\>

###### Implementation of

[`KeyStore`](#keystore).[`loadSecret`](#loadsecret)

<a id="deletesecret-2"></a>

##### deleteSecret()

```ts
deleteSecret(userId, name): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `name` | `string` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`KeyStore`](#keystore).[`deleteSecret`](#deletesecret)

***

<a id="inmemorygroupstore"></a>

### InMemoryGroupStore

#### Implements

- [`GroupStoreAdapter`](#groupstoreadapter)

#### Constructors

<a id="constructor-5"></a>

##### Constructor

```ts
new InMemoryGroupStore(): InMemoryGroupStore;
```

###### Returns

[`InMemoryGroupStore`](#inmemorygroupstore)

#### Methods

<a id="create-3"></a>

##### create()

```ts
create(group): Promise<Group>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `group` | [`Group`](#group-1) |

###### Returns

`Promise`\<[`Group`](#group-1)\>

###### Implementation of

[`GroupStoreAdapter`](#groupstoreadapter).[`create`](#create-2)

<a id="findbyid-3"></a>

##### findById()

```ts
findById(id): Promise<Group | undefined>;
```

Must return the current members: they decide who gets the key for new messages.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |

###### Returns

`Promise`\<[`Group`](#group-1) \| `undefined`\>

###### Implementation of

[`GroupStoreAdapter`](#groupstoreadapter).[`findById`](#findbyid-2)

<a id="save-5"></a>

##### save()

```ts
save(group): Promise<void>;
```

Replace an existing group, including its members.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `group` | [`Group`](#group-1) |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`GroupStoreAdapter`](#groupstoreadapter).[`save`](#save-4)

<a id="list-2"></a>

##### list()

```ts
list(): Promise<Group[]>;
```

###### Returns

`Promise`\<[`Group`](#group-1)[]\>

###### Implementation of

[`GroupStoreAdapter`](#groupstoreadapter).[`list`](#list-1)

***

<a id="inmemorykeydirectory"></a>

### InMemoryKeyDirectory

For tests and demos.

#### Implements

- [`KeyDirectoryAdapter`](#keydirectoryadapter)

#### Constructors

<a id="constructor-6"></a>

##### Constructor

```ts
new InMemoryKeyDirectory(): InMemoryKeyDirectory;
```

###### Returns

[`InMemoryKeyDirectory`](#inmemorykeydirectory)

#### Methods

<a id="getdevicekeys-1"></a>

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

###### Implementation of

[`KeyDirectoryAdapter`](#keydirectoryadapter).[`getDeviceKeys`](#getdevicekeys)

<a id="putdevicekeys-1"></a>

##### putDeviceKeys()

```ts
putDeviceKeys(keys): Promise<void>;
```

Store or replace a user's device keys. If `identityKey` changes, delete the
user's one-time keys in the same transaction, because they belong to the old one.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `keys` | [`DeviceKeys`](#devicekeys) |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`KeyDirectoryAdapter`](#keydirectoryadapter).[`putDeviceKeys`](#putdevicekeys)

<a id="addonetimekeys-1"></a>

##### addOneTimeKeys()

```ts
addOneTimeKeys(
   userId, 
   identityKey, 
   keys
): Promise<void>;
```

Add one-time keys. Must fail if `identityKey` is not the user's current one.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `identityKey` | `string` |
| `keys` | [`SignedKey`](#signedkey)[] |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`KeyDirectoryAdapter`](#keydirectoryadapter).[`addOneTimeKeys`](#addonetimekeys)

<a id="countonetimekeys-1"></a>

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

###### Implementation of

[`KeyDirectoryAdapter`](#keydirectoryadapter).[`countOneTimeKeys`](#countonetimekeys)

<a id="claimkeys-1"></a>

##### claimKeys()

```ts
claimKeys(userId): Promise<ClaimedKeys | undefined>;
```

Return a user's device keys and remove one of their one-time keys. This must be
atomic: two callers must never receive the same one-time key. When none are left,
omit `oneTimeKey`, and the caller uses the fallback key.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<[`ClaimedKeys`](#claimedkeys) \| `undefined`\>

###### Implementation of

[`KeyDirectoryAdapter`](#keydirectoryadapter).[`claimKeys`](#claimkeys)

***

<a id="inmemorymessagestore"></a>

### InMemoryMessageStore

#### Implements

- [`MessageStoreAdapter`](#messagestoreadapter)

#### Constructors

<a id="constructor-7"></a>

##### Constructor

```ts
new InMemoryMessageStore(): InMemoryMessageStore;
```

###### Returns

[`InMemoryMessageStore`](#inmemorymessagestore)

#### Methods

<a id="create-4"></a>

##### create()

```ts
create(message): Promise<Message>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | [`Message`](#message) |

###### Returns

`Promise`\<[`Message`](#message)\>

###### Implementation of

[`MessageStoreAdapter`](#messagestoreadapter).[`create`](#create-1)

<a id="findbyid-4"></a>

##### findById()

```ts
findById(id): Promise<Message | undefined>;
```

Also used to find the message that holds the key for a later group message.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |

###### Returns

`Promise`\<[`Message`](#message) \| `undefined`\>

###### Implementation of

[`MessageStoreAdapter`](#messagestoreadapter).[`findById`](#findbyid-1)

<a id="listbyuser-1"></a>

##### listByUser()

```ts
listByUser(userId): Promise<Message[]>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<[`Message`](#message)[]\>

###### Implementation of

[`MessageStoreAdapter`](#messagestoreadapter).[`listByUser`](#listbyuser)

<a id="listbygroup-1"></a>

##### listByGroup()

```ts
listByGroup(groupId): Promise<Message[]>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |

###### Returns

`Promise`\<[`Message`](#message)[]\>

###### Implementation of

[`MessageStoreAdapter`](#messagestoreadapter).[`listByGroup`](#listbygroup)

<a id="delete-5"></a>

##### delete()

```ts
delete(id): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`MessageStoreAdapter`](#messagestoreadapter).[`delete`](#delete-4)

***

<a id="inmemoryuserstore"></a>

### InMemoryUserStore

Stores public user profiles, usually on a server. Private keys never reach it;
they live in a `KeyStore` on the user's device.

#### Implements

- [`UserStoreAdapter`](#userstoreadapter)

#### Constructors

<a id="constructor-8"></a>

##### Constructor

```ts
new InMemoryUserStore(): InMemoryUserStore;
```

###### Returns

[`InMemoryUserStore`](#inmemoryuserstore)

#### Methods

<a id="create-5"></a>

##### create()

```ts
create(user): Promise<UserProfile>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `user` | [`UserProfile`](#userprofile) |

###### Returns

`Promise`\<[`UserProfile`](#userprofile)\>

###### Implementation of

[`UserStoreAdapter`](#userstoreadapter).[`create`](#create)

<a id="findbyid-5"></a>

##### findById()

```ts
findById(id): Promise<UserProfile | undefined>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |

###### Returns

`Promise`\<[`UserProfile`](#userprofile) \| `undefined`\>

###### Implementation of

[`UserStoreAdapter`](#userstoreadapter).[`findById`](#findbyid)

<a id="save-6"></a>

##### save()

```ts
save(user): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `user` | [`StoredUser`](#storeduser) |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`UserStoreAdapter`](#userstoreadapter).[`save`](#save-3)

<a id="list-3"></a>

##### list()

```ts
list(): Promise<UserProfile[]>;
```

###### Returns

`Promise`\<[`UserProfile`](#userprofile)[]\>

###### Implementation of

[`UserStoreAdapter`](#userstoreadapter).[`list`](#list)

***

<a id="inmemorytransport"></a>

### InMemoryTransport

In-memory transport for testing (no actual network communication)

#### Implements

- [`TransportAdapter`](#transportadapter)

#### Constructors

<a id="constructor-9"></a>

##### Constructor

```ts
new InMemoryTransport(): InMemoryTransport;
```

###### Returns

[`InMemoryTransport`](#inmemorytransport)

#### Methods

<a id="connect-1"></a>

##### connect()

```ts
connect(_userId): Promise<void>;
```

Connect to the transport

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `_userId` | `string` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`TransportAdapter`](#transportadapter).[`connect`](#connect)

<a id="disconnect-2"></a>

##### disconnect()

```ts
disconnect(): Promise<void>;
```

Disconnect from the transport

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`TransportAdapter`](#transportadapter).[`disconnect`](#disconnect-1)

<a id="reconnect-2"></a>

##### reconnect()

```ts
reconnect(): Promise<void>;
```

Reconnect to the transport

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`TransportAdapter`](#transportadapter).[`reconnect`](#reconnect-1)

<a id="send-1"></a>

##### send()

```ts
send(message): Promise<void>;
```

Send a message. Reject if it is not known to have arrived; it is then tried again.

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `message` | [`Message`](#message) | Message to send |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`TransportAdapter`](#transportadapter).[`send`](#send)

<a id="onmessage-1"></a>

##### onMessage()

```ts
onMessage(handler): void;
```

Register a message handler

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `handler` | [`MessageHandler`](#messagehandler) | Function to call when a message is received |

###### Returns

`void`

###### Implementation of

[`TransportAdapter`](#transportadapter).[`onMessage`](#onmessage)

<a id="onconnectionstatechange-1"></a>

##### onConnectionStateChange()

```ts
onConnectionStateChange(handler): void;
```

Register a connection state change handler

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `handler` | (`state`) => `void` | Function to call when connection state changes |

###### Returns

`void`

###### Implementation of

[`TransportAdapter`](#transportadapter).[`onConnectionStateChange`](#onconnectionstatechange)

<a id="onerror-1"></a>

##### onError()

```ts
onError(handler): void;
```

Register an error handler

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `handler` | (`error`) => `void` | Function to call when an error occurs |

###### Returns

`void`

###### Implementation of

[`TransportAdapter`](#transportadapter).[`onError`](#onerror)

<a id="getconnectionstate-2"></a>

##### getConnectionState()

```ts
getConnectionState(): ConnectionState;
```

Get the current connection state

###### Returns

[`ConnectionState`](#connectionstate)

###### Implementation of

[`TransportAdapter`](#transportadapter).[`getConnectionState`](#getconnectionstate-1)

<a id="isconnected-2"></a>

##### isConnected()

```ts
isConnected(): boolean;
```

Check if transport is connected

###### Returns

`boolean`

###### Implementation of

[`TransportAdapter`](#transportadapter).[`isConnected`](#isconnected-1)

<a id="simulatereceive"></a>

##### simulateReceive()

```ts
simulateReceive(message): void;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | [`Message`](#message) |

###### Returns

`void`

<a id="simulateerror"></a>

##### simulateError()

```ts
simulateError(error): void;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `error` | `Error` |

###### Returns

`void`

***

<a id="serverkeydirectory"></a>

### ServerKeyDirectory

Exchanges public encryption keys through a `chatly-sdk/server`, over the connection of a
`WebSocketClient`. Use the same client as the SDK's `transport`.

It needs that connection, so `createUser()` cannot publish a new user's keys yet. That
happens after `setCurrentUser()`, by itself or with `publishKeys()`.

#### Implements

- [`KeyDirectoryAdapter`](#keydirectoryadapter)

#### Constructors

<a id="constructor-10"></a>

##### Constructor

```ts
new ServerKeyDirectory(client): ServerKeyDirectory;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `client` | `Pick`\<[`WebSocketClient`](#websocketclient), `"request"`\> |

###### Returns

[`ServerKeyDirectory`](#serverkeydirectory)

#### Methods

<a id="getdevicekeys-2"></a>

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

###### Implementation of

[`KeyDirectoryAdapter`](#keydirectoryadapter).[`getDeviceKeys`](#getdevicekeys)

<a id="putdevicekeys-2"></a>

##### putDeviceKeys()

```ts
putDeviceKeys(keys): Promise<void>;
```

Store or replace a user's device keys. If `identityKey` changes, delete the
user's one-time keys in the same transaction, because they belong to the old one.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `keys` | [`DeviceKeys`](#devicekeys) |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`KeyDirectoryAdapter`](#keydirectoryadapter).[`putDeviceKeys`](#putdevicekeys)

<a id="addonetimekeys-2"></a>

##### addOneTimeKeys()

```ts
addOneTimeKeys(
   _userId, 
   identityKey, 
   keys
): Promise<void>;
```

The server adds them for the signed-in user, whatever `_userId` says.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `_userId` | `string` |
| `identityKey` | `string` |
| `keys` | [`SignedKey`](#signedkey)[] |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`KeyDirectoryAdapter`](#keydirectoryadapter).[`addOneTimeKeys`](#addonetimekeys)

<a id="countonetimekeys-2"></a>

##### countOneTimeKeys()

```ts
countOneTimeKeys(_userId): Promise<number>;
```

The server counts them for the signed-in user, whatever `_userId` says.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `_userId` | `string` |

###### Returns

`Promise`\<`number`\>

###### Implementation of

[`KeyDirectoryAdapter`](#keydirectoryadapter).[`countOneTimeKeys`](#countonetimekeys)

<a id="claimkeys-2"></a>

##### claimKeys()

```ts
claimKeys(userId): Promise<ClaimedKeys | undefined>;
```

Return a user's device keys and remove one of their one-time keys. This must be
atomic: two callers must never receive the same one-time key. When none are left,
omit `oneTimeKey`, and the caller uses the fallback key.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<[`ClaimedKeys`](#claimedkeys) \| `undefined`\>

###### Implementation of

[`KeyDirectoryAdapter`](#keydirectoryadapter).[`claimKeys`](#claimkeys)

***

<a id="websocketclient"></a>

### WebSocketClient

Connects to a `chatly-sdk/server`. Signs in with a token in the first frame, never in the
URL, because URLs end up in logs.

#### Implements

- [`TransportAdapter`](#transportadapter)

#### Constructors

<a id="constructor-11"></a>

##### Constructor

```ts
new WebSocketClient(url, options): WebSocketClient;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `url` | `string` |
| `options` | [`WebSocketClientOptions`](#websocketclientoptions) |

###### Returns

[`WebSocketClient`](#websocketclient)

#### Methods

<a id="connect-2"></a>

##### connect()

```ts
connect(userId): Promise<void>;
```

Connect to the transport

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `userId` | `string` | User ID to connect as |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`TransportAdapter`](#transportadapter).[`connect`](#connect)

<a id="disconnect-3"></a>

##### disconnect()

```ts
disconnect(): Promise<void>;
```

Disconnect from the transport

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`TransportAdapter`](#transportadapter).[`disconnect`](#disconnect-1)

<a id="reconnect-3"></a>

##### reconnect()

```ts
reconnect(): Promise<void>;
```

Reconnect to the transport

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`TransportAdapter`](#transportadapter).[`reconnect`](#reconnect-1)

<a id="send-2"></a>

##### send()

```ts
send(message): Promise<void>;
```

Send a message. Resolves once the server has it safely queued for the recipients, and
rejects if it refuses, does not answer in time, or the connection drops. After a
rejection the message may still have arrived; sending it again is safe.

If the server says that this is too fast, waits as long as it asks and tries again.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | [`Message`](#message) |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`TransportAdapter`](#transportadapter).[`send`](#send)

<a id="onmessage-2"></a>

##### onMessage()

```ts
onMessage(handler): void;
```

Handle incoming messages, one at a time. The server keeps a message, and sends it
again after the next connect, until the handler is done and did not return `false`.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `handler` | [`MessageHandler`](#messagehandler) |

###### Returns

`void`

###### Implementation of

[`TransportAdapter`](#transportadapter).[`onMessage`](#onmessage)

<a id="onconnectionstatechange-2"></a>

##### onConnectionStateChange()

```ts
onConnectionStateChange(handler): void;
```

Register a connection state change handler

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `handler` | (`state`) => `void` | Function to call when connection state changes |

###### Returns

`void`

###### Implementation of

[`TransportAdapter`](#transportadapter).[`onConnectionStateChange`](#onconnectionstatechange)

<a id="onerror-2"></a>

##### onError()

```ts
onError(handler): void;
```

Register an error handler

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `handler` | (`error`) => `void` | Function to call when an error occurs |

###### Returns

`void`

###### Implementation of

[`TransportAdapter`](#transportadapter).[`onError`](#onerror)

<a id="onkeyslow-1"></a>

##### onKeysLow()

```ts
onKeysLow(handler): void;
```

Register a handler for when the user should upload more one-time keys. `ChatSDK` then
calls `publishKeys()`.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `handler` | () => `void` |

###### Returns

`void`

###### Implementation of

[`TransportAdapter`](#transportadapter).[`onKeysLow`](#onkeyslow)

<a id="request"></a>

##### request()

```ts
request(request): Promise<unknown>;
```

Ask the server something and wait for the answer. Used by `ServerKeyDirectory`.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `request` | \{ \[`field`: `string`\]: `unknown`; `action`: `string`; \} |
| `request.action` | `string` |

###### Returns

`Promise`\<`unknown`\>

<a id="watchpresence"></a>

##### watchPresence()

```ts
watchPresence(userIds, handler): void;
```

Follow whether users are online. Replaces the previous list. The server decides whose
presence this user may see; others always look offline.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userIds` | `string`[] |
| `handler` | (`userId`, `online`) => `void` |

###### Returns

`void`

<a id="getconnectionstate-3"></a>

##### getConnectionState()

```ts
getConnectionState(): ConnectionState;
```

Get the current connection state

###### Returns

[`ConnectionState`](#connectionstate)

###### Implementation of

[`TransportAdapter`](#transportadapter).[`getConnectionState`](#getconnectionstate-1)

<a id="isconnected-3"></a>

##### isConnected()

```ts
isConnected(): boolean;
```

Check if transport is connected

###### Returns

`boolean`

###### Implementation of

[`TransportAdapter`](#transportadapter).[`isConnected`](#isconnected-1)

***

<a id="sdkerror"></a>

### SDKError

Base SDK Error class

#### Extends

- `Error`

#### Extended by

- [`NetworkError`](#networkerror)
- [`EncryptionError`](#encryptionerror)
- [`AuthError`](#autherror)
- [`ValidationError`](#validationerror)
- [`StorageError`](#storageerror)
- [`SessionError`](#sessionerror)
- [`IdentityChangedError`](#identitychangederror)
- [`TransportError`](#transporterror)
- [`ConfigError`](#configerror)
- [`MediaError`](chatly-sdk/calls.md#mediaerror)

#### Constructors

<a id="constructor-12"></a>

##### Constructor

```ts
new SDKError(
   message, 
   code, 
   retryable?, 
   details?
): SDKError;
```

###### Parameters

| Parameter | Type | Default value |
| ------ | ------ | ------ |
| `message` | `string` | `undefined` |
| `code` | `string` | `undefined` |
| `retryable?` | `boolean` | `false` |
| `details?` | `Record`\<`string`, `unknown`\> | `undefined` |

###### Returns

[`SDKError`](#sdkerror)

###### Overrides

`Error.constructor`

#### Methods

<a id="tojson"></a>

##### toJSON()

```ts
toJSON(): object;
```

###### Returns

`object`

| Name | Type |
| ------ | ------ |
| `name` | `string` |
| `message` | `string` |
| `code` | `string` |
| `retryable` | `boolean` |
| `details` | `Record`\<`string`, `unknown`\> \| `undefined` |

#### Properties

| Property | Modifier | Type | Default value |
| ------ | ------ | ------ | ------ |
| <a id="code"></a> `code` | `public readonly` | `string` | `undefined` |
| <a id="retryable"></a> `retryable` | `public readonly` | `boolean` | `false` |
| <a id="details"></a> `details?` | `public readonly` | `Record`\<`string`, `unknown`\> | `undefined` |

***

<a id="networkerror"></a>

### NetworkError

Network-related errors (connection, timeout, etc.)

#### Extends

- [`SDKError`](#sdkerror)

#### Constructors

<a id="constructor-13"></a>

##### Constructor

```ts
new NetworkError(message, details?): NetworkError;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | `string` |
| `details?` | `Record`\<`string`, `unknown`\> |

###### Returns

[`NetworkError`](#networkerror)

###### Overrides

[`SDKError`](#sdkerror).[`constructor`](#constructor-12)

#### Methods

<a id="tojson-1"></a>

##### toJSON()

```ts
toJSON(): object;
```

###### Returns

`object`

| Name | Type |
| ------ | ------ |
| `name` | `string` |
| `message` | `string` |
| `code` | `string` |
| `retryable` | `boolean` |
| `details` | `Record`\<`string`, `unknown`\> \| `undefined` |

###### Inherited from

[`SDKError`](#sdkerror).[`toJSON`](#tojson)

#### Properties

| Property | Modifier | Type | Default value | Inherited from |
| ------ | ------ | ------ | ------ | ------ |
| <a id="code-1"></a> `code` | `public readonly` | `string` | `undefined` | [`SDKError`](#sdkerror).[`code`](#code) |
| <a id="retryable-1"></a> `retryable` | `public readonly` | `boolean` | `false` | [`SDKError`](#sdkerror).[`retryable`](#retryable) |
| <a id="details-1"></a> `details?` | `public readonly` | `Record`\<`string`, `unknown`\> | `undefined` | [`SDKError`](#sdkerror).[`details`](#details) |

***

<a id="encryptionerror"></a>

### EncryptionError

Encryption/Decryption errors

#### Extends

- [`SDKError`](#sdkerror)

#### Constructors

<a id="constructor-14"></a>

##### Constructor

```ts
new EncryptionError(message, details?): EncryptionError;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | `string` |
| `details?` | `Record`\<`string`, `unknown`\> |

###### Returns

[`EncryptionError`](#encryptionerror)

###### Overrides

[`SDKError`](#sdkerror).[`constructor`](#constructor-12)

#### Methods

<a id="tojson-2"></a>

##### toJSON()

```ts
toJSON(): object;
```

###### Returns

`object`

| Name | Type |
| ------ | ------ |
| `name` | `string` |
| `message` | `string` |
| `code` | `string` |
| `retryable` | `boolean` |
| `details` | `Record`\<`string`, `unknown`\> \| `undefined` |

###### Inherited from

[`SDKError`](#sdkerror).[`toJSON`](#tojson)

#### Properties

| Property | Modifier | Type | Default value | Inherited from |
| ------ | ------ | ------ | ------ | ------ |
| <a id="code-2"></a> `code` | `public readonly` | `string` | `undefined` | [`SDKError`](#sdkerror).[`code`](#code) |
| <a id="retryable-2"></a> `retryable` | `public readonly` | `boolean` | `false` | [`SDKError`](#sdkerror).[`retryable`](#retryable) |
| <a id="details-2"></a> `details?` | `public readonly` | `Record`\<`string`, `unknown`\> | `undefined` | [`SDKError`](#sdkerror).[`details`](#details) |

***

<a id="autherror"></a>

### AuthError

Authentication/Authorization errors

#### Extends

- [`SDKError`](#sdkerror)

#### Constructors

<a id="constructor-15"></a>

##### Constructor

```ts
new AuthError(message, details?): AuthError;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | `string` |
| `details?` | `Record`\<`string`, `unknown`\> |

###### Returns

[`AuthError`](#autherror)

###### Overrides

[`SDKError`](#sdkerror).[`constructor`](#constructor-12)

#### Methods

<a id="tojson-3"></a>

##### toJSON()

```ts
toJSON(): object;
```

###### Returns

`object`

| Name | Type |
| ------ | ------ |
| `name` | `string` |
| `message` | `string` |
| `code` | `string` |
| `retryable` | `boolean` |
| `details` | `Record`\<`string`, `unknown`\> \| `undefined` |

###### Inherited from

[`SDKError`](#sdkerror).[`toJSON`](#tojson)

#### Properties

| Property | Modifier | Type | Default value | Inherited from |
| ------ | ------ | ------ | ------ | ------ |
| <a id="code-3"></a> `code` | `public readonly` | `string` | `undefined` | [`SDKError`](#sdkerror).[`code`](#code) |
| <a id="retryable-3"></a> `retryable` | `public readonly` | `boolean` | `false` | [`SDKError`](#sdkerror).[`retryable`](#retryable) |
| <a id="details-3"></a> `details?` | `public readonly` | `Record`\<`string`, `unknown`\> | `undefined` | [`SDKError`](#sdkerror).[`details`](#details) |

***

<a id="validationerror"></a>

### ValidationError

Validation errors (invalid input)

#### Extends

- [`SDKError`](#sdkerror)

#### Constructors

<a id="constructor-16"></a>

##### Constructor

```ts
new ValidationError(message, details?): ValidationError;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | `string` |
| `details?` | `Record`\<`string`, `unknown`\> |

###### Returns

[`ValidationError`](#validationerror)

###### Overrides

[`SDKError`](#sdkerror).[`constructor`](#constructor-12)

#### Methods

<a id="tojson-4"></a>

##### toJSON()

```ts
toJSON(): object;
```

###### Returns

`object`

| Name | Type |
| ------ | ------ |
| `name` | `string` |
| `message` | `string` |
| `code` | `string` |
| `retryable` | `boolean` |
| `details` | `Record`\<`string`, `unknown`\> \| `undefined` |

###### Inherited from

[`SDKError`](#sdkerror).[`toJSON`](#tojson)

#### Properties

| Property | Modifier | Type | Default value | Inherited from |
| ------ | ------ | ------ | ------ | ------ |
| <a id="code-4"></a> `code` | `public readonly` | `string` | `undefined` | [`SDKError`](#sdkerror).[`code`](#code) |
| <a id="retryable-4"></a> `retryable` | `public readonly` | `boolean` | `false` | [`SDKError`](#sdkerror).[`retryable`](#retryable) |
| <a id="details-4"></a> `details?` | `public readonly` | `Record`\<`string`, `unknown`\> | `undefined` | [`SDKError`](#sdkerror).[`details`](#details) |

***

<a id="storageerror"></a>

### StorageError

Storage-related errors

#### Extends

- [`SDKError`](#sdkerror)

#### Constructors

<a id="constructor-17"></a>

##### Constructor

```ts
new StorageError(
   message, 
   retryable?, 
   details?
): StorageError;
```

###### Parameters

| Parameter | Type | Default value |
| ------ | ------ | ------ |
| `message` | `string` | `undefined` |
| `retryable?` | `boolean` | `true` |
| `details?` | `Record`\<`string`, `unknown`\> | `undefined` |

###### Returns

[`StorageError`](#storageerror)

###### Overrides

[`SDKError`](#sdkerror).[`constructor`](#constructor-12)

#### Methods

<a id="tojson-5"></a>

##### toJSON()

```ts
toJSON(): object;
```

###### Returns

`object`

| Name | Type |
| ------ | ------ |
| `name` | `string` |
| `message` | `string` |
| `code` | `string` |
| `retryable` | `boolean` |
| `details` | `Record`\<`string`, `unknown`\> \| `undefined` |

###### Inherited from

[`SDKError`](#sdkerror).[`toJSON`](#tojson)

#### Properties

| Property | Modifier | Type | Default value | Inherited from |
| ------ | ------ | ------ | ------ | ------ |
| <a id="code-5"></a> `code` | `public readonly` | `string` | `undefined` | [`SDKError`](#sdkerror).[`code`](#code) |
| <a id="retryable-5"></a> `retryable` | `public readonly` | `boolean` | `false` | [`SDKError`](#sdkerror).[`retryable`](#retryable) |
| <a id="details-5"></a> `details?` | `public readonly` | `Record`\<`string`, `unknown`\> | `undefined` | [`SDKError`](#sdkerror).[`details`](#details) |

***

<a id="sessionerror"></a>

### SessionError

Session-related errors

#### Extends

- [`SDKError`](#sdkerror)

#### Constructors

<a id="constructor-18"></a>

##### Constructor

```ts
new SessionError(message, details?): SessionError;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | `string` |
| `details?` | `Record`\<`string`, `unknown`\> |

###### Returns

[`SessionError`](#sessionerror)

###### Overrides

[`SDKError`](#sdkerror).[`constructor`](#constructor-12)

#### Methods

<a id="tojson-6"></a>

##### toJSON()

```ts
toJSON(): object;
```

###### Returns

`object`

| Name | Type |
| ------ | ------ |
| `name` | `string` |
| `message` | `string` |
| `code` | `string` |
| `retryable` | `boolean` |
| `details` | `Record`\<`string`, `unknown`\> \| `undefined` |

###### Inherited from

[`SDKError`](#sdkerror).[`toJSON`](#tojson)

#### Properties

| Property | Modifier | Type | Default value | Inherited from |
| ------ | ------ | ------ | ------ | ------ |
| <a id="code-6"></a> `code` | `public readonly` | `string` | `undefined` | [`SDKError`](#sdkerror).[`code`](#code) |
| <a id="retryable-6"></a> `retryable` | `public readonly` | `boolean` | `false` | [`SDKError`](#sdkerror).[`retryable`](#retryable) |
| <a id="details-6"></a> `details?` | `public readonly` | `Record`\<`string`, `unknown`\> | `undefined` | [`SDKError`](#sdkerror).[`details`](#details) |

***

<a id="identitychangederror"></a>

### IdentityChangedError

A contact's encryption identity is not the one seen before. They may have
reinstalled the app, or someone may be impersonating them. Ask the user, and call
`ChatSDK.trustNewIdentity()` only if they accept.

#### Extends

- [`SDKError`](#sdkerror)

#### Constructors

<a id="constructor-19"></a>

##### Constructor

```ts
new IdentityChangedError(userId, wasVerified?): IdentityChangedError;
```

###### Parameters

| Parameter | Type | Default value | Description |
| ------ | ------ | ------ | ------ |
| `userId` | `string` | `undefined` | - |
| `wasVerified?` | `boolean` | `false` | Whether the user had verified the old identity, which makes the change more suspicious |

###### Returns

[`IdentityChangedError`](#identitychangederror)

###### Overrides

[`SDKError`](#sdkerror).[`constructor`](#constructor-12)

#### Methods

<a id="tojson-7"></a>

##### toJSON()

```ts
toJSON(): object;
```

###### Returns

`object`

| Name | Type |
| ------ | ------ |
| `name` | `string` |
| `message` | `string` |
| `code` | `string` |
| `retryable` | `boolean` |
| `details` | `Record`\<`string`, `unknown`\> \| `undefined` |

###### Inherited from

[`SDKError`](#sdkerror).[`toJSON`](#tojson)

#### Properties

| Property | Modifier | Type | Default value | Description | Inherited from |
| ------ | ------ | ------ | ------ | ------ | ------ |
| <a id="code-7"></a> `code` | `public readonly` | `string` | `undefined` | - | [`SDKError`](#sdkerror).[`code`](#code) |
| <a id="retryable-7"></a> `retryable` | `public readonly` | `boolean` | `false` | - | [`SDKError`](#sdkerror).[`retryable`](#retryable) |
| <a id="details-7"></a> `details?` | `public readonly` | `Record`\<`string`, `unknown`\> | `undefined` | - | [`SDKError`](#sdkerror).[`details`](#details) |
| <a id="wasverified"></a> `wasVerified` | `public readonly` | `boolean` | `false` | Whether the user had verified the old identity, which makes the change more suspicious | - |

***

<a id="transporterror"></a>

### TransportError

Transport-related errors

#### Extends

- [`SDKError`](#sdkerror)

#### Constructors

<a id="constructor-20"></a>

##### Constructor

```ts
new TransportError(
   message, 
   retryable?, 
   details?
): TransportError;
```

###### Parameters

| Parameter | Type | Default value |
| ------ | ------ | ------ |
| `message` | `string` | `undefined` |
| `retryable?` | `boolean` | `true` |
| `details?` | `Record`\<`string`, `unknown`\> | `undefined` |

###### Returns

[`TransportError`](#transporterror)

###### Overrides

[`SDKError`](#sdkerror).[`constructor`](#constructor-12)

#### Methods

<a id="tojson-8"></a>

##### toJSON()

```ts
toJSON(): object;
```

###### Returns

`object`

| Name | Type |
| ------ | ------ |
| `name` | `string` |
| `message` | `string` |
| `code` | `string` |
| `retryable` | `boolean` |
| `details` | `Record`\<`string`, `unknown`\> \| `undefined` |

###### Inherited from

[`SDKError`](#sdkerror).[`toJSON`](#tojson)

#### Properties

| Property | Modifier | Type | Default value | Inherited from |
| ------ | ------ | ------ | ------ | ------ |
| <a id="code-8"></a> `code` | `public readonly` | `string` | `undefined` | [`SDKError`](#sdkerror).[`code`](#code) |
| <a id="retryable-8"></a> `retryable` | `public readonly` | `boolean` | `false` | [`SDKError`](#sdkerror).[`retryable`](#retryable) |
| <a id="details-8"></a> `details?` | `public readonly` | `Record`\<`string`, `unknown`\> | `undefined` | [`SDKError`](#sdkerror).[`details`](#details) |

***

<a id="configerror"></a>

### ConfigError

Configuration errors

#### Extends

- [`SDKError`](#sdkerror)

#### Constructors

<a id="constructor-21"></a>

##### Constructor

```ts
new ConfigError(message, details?): ConfigError;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | `string` |
| `details?` | `Record`\<`string`, `unknown`\> |

###### Returns

[`ConfigError`](#configerror)

###### Overrides

[`SDKError`](#sdkerror).[`constructor`](#constructor-12)

#### Methods

<a id="tojson-9"></a>

##### toJSON()

```ts
toJSON(): object;
```

###### Returns

`object`

| Name | Type |
| ------ | ------ |
| `name` | `string` |
| `message` | `string` |
| `code` | `string` |
| `retryable` | `boolean` |
| `details` | `Record`\<`string`, `unknown`\> \| `undefined` |

###### Inherited from

[`SDKError`](#sdkerror).[`toJSON`](#tojson)

#### Properties

| Property | Modifier | Type | Default value | Inherited from |
| ------ | ------ | ------ | ------ | ------ |
| <a id="code-9"></a> `code` | `public readonly` | `string` | `undefined` | [`SDKError`](#sdkerror).[`code`](#code) |
| <a id="retryable-9"></a> `retryable` | `public readonly` | `boolean` | `false` | [`SDKError`](#sdkerror).[`retryable`](#retryable) |
| <a id="details-9"></a> `details?` | `public readonly` | `Record`\<`string`, `unknown`\> | `undefined` | [`SDKError`](#sdkerror).[`details`](#details) |

***

<a id="logger"></a>

### Logger

Structured logger that only writes IDs, numbers, booleans and states. Other values
become `[redacted]`, whatever the level.

#### Constructors

<a id="constructor-22"></a>

##### Constructor

```ts
new Logger(config?): Logger;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `config?` | `Partial`\<[`LoggerConfig`](#loggerconfig)\> |

###### Returns

[`Logger`](#logger)

#### Methods

<a id="debug"></a>

##### debug()

```ts
debug(message, data?): void;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | `string` |
| `data?` | `unknown` |

###### Returns

`void`

<a id="info"></a>

##### info()

```ts
info(message, data?): void;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | `string` |
| `data?` | `unknown` |

###### Returns

`void`

<a id="warn"></a>

##### warn()

```ts
warn(message, data?): void;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | `string` |
| `data?` | `unknown` |

###### Returns

`void`

<a id="error"></a>

##### error()

```ts
error(message, error?): void;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | `string` |
| `error?` | `unknown` |

###### Returns

`void`

<a id="setlevel"></a>

##### setLevel()

```ts
setLevel(level): void;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `level` | [`LogLevel`](#loglevel) |

###### Returns

`void`

<a id="getlevel"></a>

##### getLevel()

```ts
getLevel(): LogLevel;
```

###### Returns

[`LogLevel`](#loglevel)

## Interfaces

<a id="chatsessionoptions"></a>

### ChatSessionOptions

#### Extended by

- [`GroupSessionOptions`](#groupsessionoptions)

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-now"></a> `now?` | () => `number` | The time for the next message. Default: `Date.now`. |
| <a id="property-keystore"></a> `keyStore` | [`KeyStore`](#keystore) | - |
| <a id="property-keydirectory"></a> `keyDirectory` | [`KeyDirectoryAdapter`](#keydirectoryadapter) | - |
| <a id="property-storageprovider"></a> `storageProvider?` | [`StorageProvider`](#storageprovider) | - |
| <a id="property-readlegacymessages"></a> `readLegacyMessages?` | `boolean` | See `ChatSDKConfig.readLegacyMessages` |

***

<a id="groupsessionoptions"></a>

### GroupSessionOptions

#### Extends

- [`ChatSessionOptions`](#chatsessionoptions)
- [`GroupMembersOptions`](#groupmembersoptions)

#### Properties

| Property | Type | Description | Inherited from |
| ------ | ------ | ------ | ------ |
| <a id="property-now-1"></a> `now?` | () => `number` | The time for the next message. Default: `Date.now`. | [`ChatSessionOptions`](#chatsessionoptions).[`now`](#property-now) |
| <a id="property-keystore-1"></a> `keyStore` | [`KeyStore`](#keystore) | - | [`ChatSessionOptions`](#chatsessionoptions).[`keyStore`](#property-keystore) |
| <a id="property-keydirectory-1"></a> `keyDirectory` | [`KeyDirectoryAdapter`](#keydirectoryadapter) | - | [`ChatSessionOptions`](#chatsessionoptions).[`keyDirectory`](#property-keydirectory) |
| <a id="property-storageprovider-1"></a> `storageProvider?` | [`StorageProvider`](#storageprovider) | - | [`ChatSessionOptions`](#chatsessionoptions).[`storageProvider`](#property-storageprovider) |
| <a id="property-readlegacymessages-1"></a> `readLegacyMessages?` | `boolean` | See `ChatSDKConfig.readLegacyMessages` | [`ChatSessionOptions`](#chatsessionoptions).[`readLegacyMessages`](#property-readlegacymessages) |
| <a id="property-findgroup"></a> `findGroup?` | (`id`) => `Promise`\<[`Group`](#group-1) \| `undefined`\> | Load the group's current members before each send. Without it, `group` is used. | - |
| <a id="property-findmessage"></a> `findMessage?` | [`FindMessage`](#findmessage) | Find an earlier message, which may hold the key for a later one | - |
| <a id="property-confirmnewmembers"></a> `confirmNewMembers?` | (`change`) => `boolean` \| `Promise`\<`boolean`\> | Called before a message is encrypted for people who were not in the group before. Return false to refuse; the message is then not sent. Without it, they are accepted. | [`GroupMembersOptions`](#groupmembersoptions).[`confirmNewMembers`](#property-confirmnewmembers-1) |
| <a id="property-onmemberschanged"></a> `onMembersChanged?` | (`change`) => `void` | Called when the members changed since the last message, and were accepted | [`GroupMembersOptions`](#groupmembersoptions).[`onMembersChanged`](#property-onmemberschanged-1) |

***

<a id="groupmemberschange"></a>

### GroupMembersChange

How a group differs from what this device last knew. The server decides who is in it.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-groupid"></a> `groupId` | `string` | - |
| <a id="property-added"></a> `added` | `string`[] | User IDs |
| <a id="property-removed"></a> `removed` | `string`[] | User IDs |

***

<a id="groupmembersoptions"></a>

### GroupMembersOptions

#### Extended by

- [`GroupSessionOptions`](#groupsessionoptions)

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-confirmnewmembers-1"></a> `confirmNewMembers?` | (`change`) => `boolean` \| `Promise`\<`boolean`\> | Called before a message is encrypted for people who were not in the group before. Return false to refuse; the message is then not sent. Without it, they are accepted. |
| <a id="property-onmemberschanged-1"></a> `onMembersChanged?` | (`change`) => `void` | Called when the members changed since the last message, and were accepted |

***

<a id="messagereceipt"></a>

### MessageReceipt

What a recipient did with one of the user's messages.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-messageid"></a> `messageId` | `string` | - |
| <a id="property-userid"></a> `userId` | `string` | The recipient. In a group, every member sends their own. |
| <a id="property-timestamp"></a> `timestamp` | `number` | When they sent the receipt, by their clock |

***

<a id="publishkeysoptions"></a>

### PublishKeysOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-replaceidentity"></a> `replaceIdentity?` | `boolean` | Replace an identity that another installation published. Contacts will see a new key, and messages already sent to the old one cannot be read here. |

***

<a id="chatsdkconfig"></a>

### ChatSDKConfig

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-userstore"></a> `userStore` | [`UserStoreAdapter`](#userstoreadapter) | Public user profiles; usually backed by your server |
| <a id="property-keystore-2"></a> `keyStore` | [`KeyStore`](#keystore) | Private identities; must stay on the user's device |
| <a id="property-keydirectory-2"></a> `keyDirectory` | [`KeyDirectoryAdapter`](#keydirectoryadapter) | Signed public encryption keys; usually backed by your server |
| <a id="property-messagestore"></a> `messageStore` | [`MessageStoreAdapter`](#messagestoreadapter) | - |
| <a id="property-groupstore"></a> `groupStore` | [`GroupStoreAdapter`](#groupstoreadapter) | - |
| <a id="property-storageprovider-2"></a> `storageProvider?` | [`StorageProvider`](#storageprovider) | - |
| <a id="property-readlegacymessages-2"></a> `readLegacyMessages?` | `boolean` | Also decrypt messages in the 2.x format. Off by default, because they can be forged: 2.x kept private keys on the server, and derived group keys from the group ID. Turn it on only if you have 2.x history to show. New messages never use that format. |
| <a id="property-confirmnewmembers-2"></a> `confirmNewMembers?` | (`change`) => `boolean` \| `Promise`\<`boolean`\> | Asked before a group message is encrypted for people who joined since the last one. The server decides who is in a group, so a dishonest one could add someone. Return false to refuse; `sendMessage()` then throws. Without this, new members are accepted, and `group:members-changed` reports them. Do not send to the same group in here: that message would wait for this one. |
| <a id="property-transport"></a> `transport?` | [`TransportAdapter`](#transportadapter) | - |
| <a id="property-deliveryreceipts"></a> `deliveryReceipts?` | `boolean` | Tell senders when their message was decrypted on this device. Default: true. Needs a transport. Read receipts are separate, see `markAsRead()`. |
| <a id="property-loglevel"></a> `logLevel?` | [`LogLevel`](#loglevel) | - |

***

<a id="keystore"></a>

### KeyStore

Holds private identities and other private state on the user's own device.

Implementations must not send either anywhere else, must not log them, and must
protect them at rest. `load()` and `loadSecret()` return `undefined` only when
nothing is stored; if something is stored but cannot be read, they must throw.

#### Methods

<a id="save"></a>

##### save()

```ts
save(identity): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `identity` | [`LocalIdentity`](#localidentity) |

###### Returns

`Promise`\<`void`\>

<a id="load"></a>

##### load()

```ts
load(userId): Promise<LocalIdentity | undefined>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<[`LocalIdentity`](#localidentity) \| `undefined`\>

<a id="delete"></a>

##### delete()

```ts
delete(userId): Promise<void>;
```

Delete the identity and every secret of a user.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<`void`\>

<a id="savesecret"></a>

##### saveSecret()

```ts
saveSecret(
   userId, 
   name, 
   secret
): Promise<void>;
```

Store a named private record for a user, replacing any previous one. This is
called often, and must not resolve before the record is durable: losing the
latest encryption state can reuse message keys.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `name` | `string` |
| `secret` | `Uint8Array` |

###### Returns

`Promise`\<`void`\>

<a id="loadsecret"></a>

##### loadSecret()

```ts
loadSecret(userId, name): Promise<Uint8Array<ArrayBufferLike> | undefined>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `name` | `string` |

###### Returns

`Promise`\<`Uint8Array`\<`ArrayBufferLike`\> \| `undefined`\>

<a id="deletesecret"></a>

##### deleteSecret()

```ts
deleteSecret(userId, name): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `name` | `string` |

###### Returns

`Promise`\<`void`\>

#### Properties

| Property | Modifier | Type | Description |
| ------ | ------ | ------ | ------ |
| <a id="property-lockname"></a> `lockName?` | `readonly` | `string` | Set this if several browser tabs can use the same data. It names the lock that keeps them from changing it at once, so it must be the same in every tab, and different for other data. Without it, only one tab or process may use a key store at a time. |

***

<a id="signedkey"></a>

### SignedKey

A public key, signed by the signing key of the device that owns it.

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-key"></a> `key` | `string` |
| <a id="property-signature"></a> `signature` | `string` |

***

<a id="devicekeys"></a>

### DeviceKeys

The public encryption keys of a user's device. Safe to store on a server.

The signatures prove that the keys belong together, not who owns them: a dishonest
server could publish a complete set of its own. Only comparing keys with the other
person detects that.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-userid-1"></a> `userId` | `string` | - |
| <a id="property-identitykey"></a> `identityKey` | `string` | Curve25519 key, used to start sessions |
| <a id="property-signingkey"></a> `signingKey` | `string` | Ed25519 key that signs everything else here |
| <a id="property-signature-1"></a> `signature` | `string` | - |
| <a id="property-fallbackkey"></a> `fallbackKey` | [`SignedKey`](#signedkey) | Handed out when no one-time keys are left |

***

<a id="claimedkeys"></a>

### ClaimedKeys

What someone needs to start a session with a user.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-devicekeys"></a> `deviceKeys` | [`DeviceKeys`](#devicekeys) | - |
| <a id="property-onetimekey"></a> `oneTimeKey?` | [`SignedKey`](#signedkey) | Absent when the user has none left |

***

<a id="group-1"></a>

### Group

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-id"></a> `id` | `string` |
| <a id="property-name"></a> `name` | `string` |
| <a id="property-members"></a> `members` | [`UserProfile`](#userprofile)[] |
| <a id="property-createdat"></a> `createdAt` | `number` |

***

<a id="mediametadata"></a>

### MediaMetadata

Media metadata

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-filename"></a> `filename` | `string` |
| <a id="property-mimetype"></a> `mimeType` | `string` |
| <a id="property-size"></a> `size` | `number` |
| <a id="property-width"></a> `width?` | `number` |
| <a id="property-height"></a> `height?` | `number` |
| <a id="property-duration"></a> `duration?` | `number` |
| <a id="property-thumbnail"></a> `thumbnail?` | `string` |

***

<a id="mediaattachment"></a>

### MediaAttachment

Media attachment

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-type"></a> `type` | [`MediaType`](#mediatype) |
| <a id="property-data"></a> `data?` | `string` |
| <a id="property-iv"></a> `iv?` | `string` |
| <a id="property-metadata"></a> `metadata` | [`MediaMetadata`](#mediametadata) |
| <a id="property-storage"></a> `storage?` | `"s3"` \| `"local"` |
| <a id="property-storagekey"></a> `storageKey?` | `string` |
| <a id="property-url"></a> `url?` | `string` |

***

<a id="message"></a>

### Message

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-id-1"></a> `id` | `string` | - |
| <a id="property-senderid"></a> `senderId` | `string` | - |
| <a id="property-receiverid"></a> `receiverId?` | `string` | - |
| <a id="property-groupid-2"></a> `groupId?` | `string` | - |
| <a id="property-ciphertext"></a> `ciphertext` | `string` | Starts with "chatly3" since 3.0 |
| <a id="property-iv-1"></a> `iv` | `string` | Empty since 3.0, which needs no separate IV |
| <a id="property-timestamp-1"></a> `timestamp` | `number` | - |
| <a id="property-type-1"></a> `type` | [`MessageType`](#messagetype) | - |
| <a id="property-media"></a> `media?` | [`MediaAttachment`](#mediaattachment) | - |

***

<a id="userprofile"></a>

### UserProfile

Public information about a user. Safe to store on a server and share with
other users.

#### Extended by

- [`StoredUser`](#storeduser)
- [`LegacyUser`](#legacyuser)

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-id-2"></a> `id` | `string` |
| <a id="property-username"></a> `username` | `string` |
| <a id="property-identitykey-1"></a> `identityKey` | `string` |
| <a id="property-publickey"></a> `publicKey` | `string` |

***

<a id="storeduser"></a>

### StoredUser

Public information about a user. Safe to store on a server and share with
other users.

#### Extends

- [`UserProfile`](#userprofile)

#### Properties

| Property | Type | Inherited from |
| ------ | ------ | ------ |
| <a id="property-id-3"></a> `id` | `string` | [`UserProfile`](#userprofile).[`id`](#property-id-2) |
| <a id="property-username-1"></a> `username` | `string` | [`UserProfile`](#userprofile).[`username`](#property-username) |
| <a id="property-identitykey-2"></a> `identityKey` | `string` | [`UserProfile`](#userprofile).[`identityKey`](#property-identitykey-1) |
| <a id="property-publickey-1"></a> `publicKey` | `string` | [`UserProfile`](#userprofile).[`publicKey`](#property-publickey) |
| <a id="property-createdat-1"></a> `createdAt` | `number` | - |

***

<a id="localidentity"></a>

### LocalIdentity

A user's private key material. It belongs in a `KeyStore` on the user's own
device and must never be sent to a server.

This deliberately does not extend `UserProfile`, so passing it where a profile
is expected (for example, to a `UserStoreAdapter`) is a compile error.

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-userid-2"></a> `userId` | `string` |
| <a id="property-publickey-2"></a> `publicKey` | `string` |
| <a id="property-privatekey"></a> `privateKey` | `string` |

***

<a id="legacyuser"></a>

### LegacyUser

The 2.x user shape, which mixed public and private data. Only used to migrate
existing data with `splitLegacyUser()`.

#### Extends

- [`UserProfile`](#userprofile)

#### Properties

| Property | Type | Inherited from |
| ------ | ------ | ------ |
| <a id="property-id-4"></a> `id` | `string` | [`UserProfile`](#userprofile).[`id`](#property-id-2) |
| <a id="property-username-2"></a> `username` | `string` | [`UserProfile`](#userprofile).[`username`](#property-username) |
| <a id="property-identitykey-3"></a> `identityKey` | `string` | [`UserProfile`](#userprofile).[`identityKey`](#property-identitykey-1) |
| <a id="property-publickey-3"></a> `publicKey` | `string` | [`UserProfile`](#userprofile).[`publicKey`](#property-publickey) |
| <a id="property-privatekey-1"></a> `privateKey` | `string` | - |

***

<a id="storageuploadresult"></a>

### StorageUploadResult

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-storagekey-1"></a> `storageKey` | `string` |
| <a id="property-url-1"></a> `url?` | `string` |

***

<a id="storageprovider"></a>

### StorageProvider

#### Methods

<a id="upload"></a>

##### upload()

```ts
upload(
   data, 
   filename, 
   mimeType
): Promise<StorageUploadResult>;
```

Upload data to storage

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `data` | `string` \| `Uint8Array`\<`ArrayBufferLike`\> | Base64 encoded data, or bytes |
| `filename` | `string` | Desired filename or path |
| `mimeType` | `string` | MIME type of the file |

###### Returns

`Promise`\<[`StorageUploadResult`](#storageuploadresult)\>

<a id="download"></a>

##### download()

```ts
download(storageKey): Promise<string>;
```

Download data from storage

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `storageKey` | `string` | Key/path of the file in storage |

###### Returns

`Promise`\<`string`\>

Base64 encoded data

<a id="delete-3"></a>

##### delete()

```ts
delete(storageKey): Promise<void>;
```

Delete data from storage

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `storageKey` | `string` | Key/path of the file in storage |

###### Returns

`Promise`\<`void`\>

#### Properties

| Property | Modifier | Type | Description |
| ------ | ------ | ------ | ------ |
| <a id="property-name-1"></a> `name` | `readonly` | `string` | Name of the storage provider (e.g., 'local', 's3') |

***

<a id="userstoreadapter"></a>

### UserStoreAdapter

Stores public user profiles, usually on a server. Private keys never reach it;
they live in a `KeyStore` on the user's device.

#### Methods

<a id="create"></a>

##### create()

```ts
create(user): Promise<UserProfile>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `user` | [`UserProfile`](#userprofile) |

###### Returns

`Promise`\<[`UserProfile`](#userprofile)\>

<a id="findbyid"></a>

##### findById()

```ts
findById(id): Promise<UserProfile | undefined>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |

###### Returns

`Promise`\<[`UserProfile`](#userprofile) \| `undefined`\>

<a id="save-3"></a>

##### save()

```ts
save(user): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `user` | [`StoredUser`](#storeduser) |

###### Returns

`Promise`\<`void`\>

<a id="list"></a>

##### list()

```ts
list(): Promise<UserProfile[]>;
```

###### Returns

`Promise`\<[`UserProfile`](#userprofile)[]\>

***

<a id="messagestoreadapter"></a>

### MessageStoreAdapter

#### Methods

<a id="create-1"></a>

##### create()

```ts
create(message): Promise<Message>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | [`Message`](#message) |

###### Returns

`Promise`\<[`Message`](#message)\>

<a id="findbyid-1"></a>

##### findById()

```ts
findById(id): Promise<Message | undefined>;
```

Also used to find the message that holds the key for a later group message.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |

###### Returns

`Promise`\<[`Message`](#message) \| `undefined`\>

<a id="listbyuser"></a>

##### listByUser()

```ts
listByUser(userId): Promise<Message[]>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<[`Message`](#message)[]\>

<a id="listbygroup"></a>

##### listByGroup()

```ts
listByGroup(groupId): Promise<Message[]>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |

###### Returns

`Promise`\<[`Message`](#message)[]\>

<a id="delete-4"></a>

##### delete()

```ts
delete(id): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |

###### Returns

`Promise`\<`void`\>

***

<a id="groupstoreadapter"></a>

### GroupStoreAdapter

#### Methods

<a id="create-2"></a>

##### create()

```ts
create(group): Promise<Group>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `group` | [`Group`](#group-1) |

###### Returns

`Promise`\<[`Group`](#group-1)\>

<a id="findbyid-2"></a>

##### findById()

```ts
findById(id): Promise<Group | undefined>;
```

Must return the current members: they decide who gets the key for new messages.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |

###### Returns

`Promise`\<[`Group`](#group-1) \| `undefined`\>

<a id="save-4"></a>

##### save()

```ts
save(group): Promise<void>;
```

Replace an existing group, including its members.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `group` | [`Group`](#group-1) |

###### Returns

`Promise`\<`void`\>

<a id="list-1"></a>

##### list()

```ts
list(): Promise<Group[]>;
```

###### Returns

`Promise`\<[`Group`](#group-1)[]\>

***

<a id="keydirectoryadapter"></a>

### KeyDirectoryAdapter

Holds the signed public keys that let someone start an encrypted chat with a user
who is offline. Usually backed by your server, and never holds private keys.

The server must check who is calling: only a user may put or add their own keys.
It should also rate-limit `claimKeys()`, which uses up a key on every call.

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

Store or replace a user's device keys. If `identityKey` changes, delete the
user's one-time keys in the same transaction, because they belong to the old one.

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

Add one-time keys. Must fail if `identityKey` is not the user's current one.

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

Return a user's device keys and remove one of their one-time keys. This must be
atomic: two callers must never receive the same one-time key. When none are left,
omit `oneTimeKey`, and the caller uses the fallback key.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<[`ClaimedKeys`](#claimedkeys) \| `undefined`\>

***

<a id="transportadapter"></a>

### TransportAdapter

Transport adapter interface for network communication

#### Methods

<a id="connect"></a>

##### connect()

```ts
connect(userId): Promise<void>;
```

Connect to the transport

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `userId` | `string` | User ID to connect as |

###### Returns

`Promise`\<`void`\>

<a id="disconnect-1"></a>

##### disconnect()

```ts
disconnect(): Promise<void>;
```

Disconnect from the transport

###### Returns

`Promise`\<`void`\>

<a id="reconnect-1"></a>

##### reconnect()

```ts
reconnect(): Promise<void>;
```

Reconnect to the transport

###### Returns

`Promise`\<`void`\>

<a id="send"></a>

##### send()

```ts
send(message): Promise<void>;
```

Send a message. Reject if it is not known to have arrived; it is then tried again.

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `message` | [`Message`](#message) | Message to send |

###### Returns

`Promise`\<`void`\>

<a id="onmessage"></a>

##### onMessage()

```ts
onMessage(handler): void;
```

Register a message handler

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `handler` | [`MessageHandler`](#messagehandler) | Function to call when a message is received |

###### Returns

`void`

<a id="onconnectionstatechange"></a>

##### onConnectionStateChange()?

```ts
onConnectionStateChange?(handler): void;
```

Register a connection state change handler

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `handler` | (`state`) => `void` | Function to call when connection state changes |

###### Returns

`void`

<a id="onerror"></a>

##### onError()?

```ts
onError?(handler): void;
```

Register an error handler

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `handler` | (`error`) => `void` | Function to call when an error occurs |

###### Returns

`void`

<a id="onkeyslow"></a>

##### onKeysLow()?

```ts
onKeysLow?(handler): void;
```

Register a handler for when the user should upload more one-time keys. `ChatSDK` then
calls `publishKeys()`.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `handler` | () => `void` |

###### Returns

`void`

<a id="getconnectionstate-1"></a>

##### getConnectionState()

```ts
getConnectionState(): ConnectionState;
```

Get the current connection state

###### Returns

[`ConnectionState`](#connectionstate)

<a id="isconnected-1"></a>

##### isConnected()

```ts
isConnected(): boolean;
```

Check if transport is connected

###### Returns

`boolean`

***

<a id="groupcalllink"></a>

### GroupCallLink

Whoever has it can ask to join the call of a group.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-id-5"></a> `id` | `string` | Put it into the address of your page, after the `#`, so that it is not sent to web servers |
| <a id="property-groupid-3"></a> `groupId` | `string` | - |
| <a id="property-createdby"></a> `createdBy` | `string` | - |
| <a id="property-createdat-2"></a> `createdAt` | `number` | - |
| <a id="property-expiresat"></a> `expiresAt` | `number` | - |

***

<a id="groupcalldirectory"></a>

### GroupCallDirectory

Asks a server about the calls of groups.

#### Methods

<a id="join"></a>

##### join()

```ts
join(groupId): Promise<{
  url: string;
  token: string;
  isHost?: boolean;
  serverTime?: number;
}>;
```

What is needed to join the call of a group. Rejects if the user is not a member.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |

###### Returns

`Promise`\<\{
  `url`: `string`;
  `token`: `string`;
  `isHost?`: `boolean`;
  `serverTime?`: `number`;
\}\>

<a id="joinbreakout"></a>

##### joinBreakout()

```ts
joinBreakout(groupId, roomId): Promise<{
  url: string;
  token: string;
}>;
```

Get access to a breakout room. Rejects if a host did not put the user there.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |
| `roomId` | `string` |

###### Returns

`Promise`\<\{
  `url`: `string`;
  `token`: `string`;
\}\>

<a id="createlink"></a>

##### createLink()

```ts
createLink(groupId, options?): Promise<GroupCallLink>;
```

Make a link for guests. For hosts. `lifetime` is in ms. Default: 7 days

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |
| `options?` | \{ `lifetime?`: `number`; \} |
| `options.lifetime?` | `number` |

###### Returns

`Promise`\<[`GroupCallLink`](#groupcalllink)\>

<a id="links"></a>

##### links()

```ts
links(groupId): Promise<GroupCallLink[]>;
```

The links that are still valid. For hosts.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |

###### Returns

`Promise`\<[`GroupCallLink`](#groupcalllink)[]\>

<a id="revokelink"></a>

##### revokeLink()

```ts
revokeLink(groupId, linkId): Promise<void>;
```

Nobody can ask with it anymore. Those who are in the call stay. For hosts.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |
| `linkId` | `string` |

###### Returns

`Promise`\<`void`\>

<a id="knock"></a>

##### knock()

```ts
knock(linkId, name): Promise<GroupCallKnock>;
```

Ask to come in. `CallManager.joinWithLink()` does it, and repeats it.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `linkId` | `string` |
| `name` | `string` |

###### Returns

`Promise`\<[`GroupCallKnock`](#groupcallknock)\>

<a id="control"></a>

##### control()

```ts
control(groupId, control): Promise<void>;
```

Mute, remove, lock, admit, refuse, allow recording or end. Rejects if the user is not a host.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |
| `control` | [`GroupCallControl`](#groupcallcontrol) |

###### Returns

`Promise`\<`void`\>

<a id="participants"></a>

##### participants()

```ts
participants(groupId): Promise<string[]>;
```

Who is in the call of a group. Empty if there is none.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |

###### Returns

`Promise`\<`string`[]\>

***

<a id="websocketclientoptions"></a>

### WebSocketClientOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-gettoken"></a> `getToken` | (`userId`) => `string` \| `Promise`\<`string`\> | Get a token that proves who the user is, for example a short-lived JWT from your backend. Called for every connection, so it can return a fresh one. |
| <a id="property-timeout"></a> `timeout?` | `number` | How long to wait for the server, in ms. Default: 10 seconds. |
| <a id="property-heartbeatinterval"></a> `heartbeatInterval?` | `number` | How often to check that the connection is alive, in ms. Default: 30 seconds. |

***

<a id="loggerconfig"></a>

### LoggerConfig

Logger configuration

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-level"></a> `level` | [`LogLevel`](#loglevel) |
| <a id="property-prefix"></a> `prefix?` | `string` |
| <a id="property-timestamp-2"></a> `timestamp?` | `boolean` |

## Type Aliases

<a id="findmessage"></a>

### FindMessage

```ts
type FindMessage = (id) => Promise<
  | {
  senderId: string;
  groupId?: string;
  ciphertext: string;
}
| undefined>;
```

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `id` | `string` |

#### Returns

`Promise`\<
  \| \{
  `senderId`: `string`;
  `groupId?`: `string`;
  `ciphertext`: `string`;
\}
  \| `undefined`\>

***

<a id="messagetype"></a>

### MessageType

```ts
type MessageType = "text" | "media" | "system";
```

***

<a id="messagehandler"></a>

### MessageHandler

```ts
type MessageHandler = (message) => void | boolean | Promise<void | boolean>;
```

Handles an incoming message. Resolves to `false` if the message was not stored, so that
a transport that supports it can deliver it again.

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | [`Message`](#message) |

#### Returns

`void` \| `boolean` \| `Promise`\<`void` \| `boolean`\>

***

<a id="groupcallcontrol"></a>

### GroupCallControl

```ts
type GroupCallControl = 
  | {
  type: "mute";
  userId?: string;
  source: "microphone" | "camera" | "screen";
  roomId?: string;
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
  type: "end";
};
```

What a host can do in the call of a group.

#### Union Members

##### Type Literal

```ts
{
  type: "mute";
  userId?: string;
  source: "microphone" | "camera" | "screen";
  roomId?: string;
}
```

With `roomId`, in a breakout room

***

##### Type Literal

```ts
{
  type: "open-breakouts";
  rooms: object[];
}
```

***

##### Type Literal

```ts
{
  type: "move";
  userId: string;
  roomId: string | null;
}
```

`null` for the main call

***

##### Type Literal

```ts
{
  type: "close-breakouts";
  delay: number;
}
```

After `delay` ms

***

##### Type Literal

```ts
{
  type: "remove";
  userId: string;
}
```

***

##### Type Literal

```ts
{
  type: "lock";
  isLocked: boolean;
}
```

***

##### Type Literal

```ts
{
  type: "recording";
  isAllowed: boolean;
}
```

***

##### Type Literal

```ts
{
  type: "admit" | "refuse";
  userId: string;
}
```

***

##### Type Literal

```ts
{
  type: "end";
}
```

***

<a id="groupcallknock"></a>

### GroupCallKnock

```ts
type GroupCallKnock = 
  | {
  status: "not-started" | "waiting";
}
  | {
  status: "member";
  groupId: string;
}
  | {
  status: "admitted";
  groupId: string;
  introducerId: string;
  url: string;
  token: string;
  serverTime?: number;
};
```

## Enumerations

<a id="connectionstate"></a>

### ConnectionState

#### Enumeration Members

| Enumeration Member | Value |
| ------ | ------ |
| <a id="enumeration-member-disconnected"></a> `DISCONNECTED` | `"disconnected"` |
| <a id="enumeration-member-connecting"></a> `CONNECTING` | `"connecting"` |
| <a id="enumeration-member-connected"></a> `CONNECTED` | `"connected"` |
| <a id="enumeration-member-reconnecting"></a> `RECONNECTING` | `"reconnecting"` |
| <a id="enumeration-member-failed"></a> `FAILED` | `"failed"` |

***

<a id="mediatype"></a>

### MediaType

Media types supported by the SDK

#### Enumeration Members

| Enumeration Member | Value |
| ------ | ------ |
| <a id="enumeration-member-image"></a> `IMAGE` | `"image"` |
| <a id="enumeration-member-audio"></a> `AUDIO` | `"audio"` |
| <a id="enumeration-member-video"></a> `VIDEO` | `"video"` |
| <a id="enumeration-member-document"></a> `DOCUMENT` | `"document"` |

***

<a id="loglevel"></a>

### LogLevel

Log levels

#### Enumeration Members

| Enumeration Member | Value |
| ------ | ------ |
| <a id="enumeration-member-debug"></a> `DEBUG` | `0` |
| <a id="enumeration-member-info"></a> `INFO` | `1` |
| <a id="enumeration-member-warn"></a> `WARN` | `2` |
| <a id="enumeration-member-error"></a> `ERROR` | `3` |
| <a id="enumeration-member-none"></a> `NONE` | `4` |

## Functions

<a id="touserprofile"></a>

### toUserProfile()

```ts
function toUserProfile(user): UserProfile;
```

Copy only the public fields. Types are erased at runtime, so this is what stops
an object that still carries a `privateKey` from reaching a store.

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `user` | [`UserProfile`](#userprofile) |

#### Returns

[`UserProfile`](#userprofile)

***

<a id="splitlegacyuser"></a>

### splitLegacyUser()

```ts
function splitLegacyUser(user): object;
```

Split a 2.x user into its public profile and its private identity.

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `user` | [`LegacyUser`](#legacyuser) |

#### Returns

`object`

| Name | Type |
| ------ | ------ |
| `profile` | [`UserProfile`](#userprofile) |
| `identity` | [`LocalIdentity`](#localidentity) |

***

<a id="servergroupcalls"></a>

### serverGroupCalls()

```ts
function serverGroupCalls(client): GroupCallDirectory;
```

Asks a `chatly-sdk/server` with the option `groupCalls`, over the connection of a
`WebSocketClient`. Pass the result as `groupCalls` to a `CallManager`.

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `client` | `Pick`\<[`WebSocketClient`](#websocketclient), `"request"`\> |

#### Returns

[`GroupCallDirectory`](#groupcalldirectory)

***

<a id="servericeservers"></a>

### serverIceServers()

```ts
function serverIceServers(client): () => Promise<RTCIceServer[]>;
```

Asks a `chatly-sdk/server` for STUN and TURN servers, over the connection of a
`WebSocketClient`. Pass the result as `iceServers` to a `CallManager`.

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `client` | `Pick`\<[`WebSocketClient`](#websocketclient), `"request"`\> |

#### Returns

() => `Promise`\<`RTCIceServer`[]\>

***

<a id="encodefiletobase64"></a>

### encodeFileToBase64()

```ts
function encodeFileToBase64(file): Promise<string>;
```

Convert File or Blob to base64 string

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `file` | `Blob` \| `File` |

#### Returns

`Promise`\<`string`\>

***

<a id="decodebase64toblob"></a>

### decodeBase64ToBlob()

```ts
function decodeBase64ToBlob(base64, mimeType): Blob;
```

Convert base64 string to Blob

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `base64` | `string` |
| `mimeType` | `string` |

#### Returns

`Blob`

***

<a id="getmediatype"></a>

### getMediaType()

```ts
function getMediaType(mimeType): MediaType;
```

Detect media type from MIME type

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `mimeType` | `string` |

#### Returns

[`MediaType`](#mediatype)

***

<a id="validatemediafile"></a>

### validateMediaFile()

```ts
function validateMediaFile(file, filename?): void;
```

Validate media file

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `file` | `Blob` \| `File` |
| `filename?` | `string` |

#### Returns

`void`

***

<a id="createmediametadata"></a>

### createMediaMetadata()

```ts
function createMediaMetadata(file, filename?): Promise<MediaMetadata>;
```

Create media metadata from file

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `file` | `Blob` \| `File` |
| `filename?` | `string` |

#### Returns

`Promise`\<[`MediaMetadata`](#mediametadata)\>

***

<a id="createmediaattachment"></a>

### createMediaAttachment()

```ts
function createMediaAttachment(file, filename?): Promise<MediaAttachment>;
```

Create media attachment from file

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `file` | `Blob` \| `File` |
| `filename?` | `string` |

#### Returns

`Promise`\<[`MediaAttachment`](#mediaattachment)\>

***

<a id="formatfilesize"></a>

### formatFileSize()

```ts
function formatFileSize(bytes): string;
```

Format file size for display

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `bytes` | `number` |

#### Returns

`string`

***

<a id="validateusername"></a>

### validateUsername()

```ts
function validateUsername(username): void;
```

Validate username format

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `username` | `string` |

#### Returns

`void`

***

<a id="validatemessage"></a>

### validateMessage()

```ts
function validateMessage(message): void;
```

Validate message content

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | `string` |

#### Returns

`void`

***

<a id="validategroupname"></a>

### validateGroupName()

```ts
function validateGroupName(name): void;
```

Validate group name

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `name` | `string` |

#### Returns

`void`

***

<a id="validategroupmembers"></a>

### validateGroupMembers()

```ts
function validateGroupMembers(memberCount): void;
```

Validate group members count

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `memberCount` | `number` |

#### Returns

`void`

***

<a id="validateuserid"></a>

### validateUserId()

```ts
function validateUserId(userId): void;
```

Validate user ID format

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

#### Returns

`void`

## Variables

<a id="supported_curve"></a>

### SUPPORTED\_CURVE

```ts
const SUPPORTED_CURVE: "prime256v1" = "prime256v1";
```

SDK Configuration Constants

***

<a id="algorithm"></a>

### ALGORITHM

```ts
const ALGORITHM: "aes-256-gcm" = "aes-256-gcm";
```

***

<a id="iv_length"></a>

### IV\_LENGTH

```ts
const IV_LENGTH: 12 = 12;
```

***

<a id="salt_length"></a>

### SALT\_LENGTH

```ts
const SALT_LENGTH: 16 = 16;
```

***

<a id="key_length"></a>

### KEY\_LENGTH

```ts
const KEY_LENGTH: 32 = 32;
```

***

<a id="tag_length"></a>

### TAG\_LENGTH

```ts
const TAG_LENGTH: 16 = 16;
```

***

<a id="pbkdf2_iterations"></a>

### PBKDF2\_ITERATIONS

```ts
const PBKDF2_ITERATIONS: 100000 = 100000;
```

***

<a id="username_min_length"></a>

### USERNAME\_MIN\_LENGTH

```ts
const USERNAME_MIN_LENGTH: 3 = 3;
```

***

<a id="username_max_length"></a>

### USERNAME\_MAX\_LENGTH

```ts
const USERNAME_MAX_LENGTH: 20 = 20;
```

***

<a id="message_max_length"></a>

### MESSAGE\_MAX\_LENGTH

```ts
const MESSAGE_MAX_LENGTH: 10000 = 10000;
```

***

<a id="group_name_max_length"></a>

### GROUP\_NAME\_MAX\_LENGTH

```ts
const GROUP_NAME_MAX_LENGTH: 100 = 100;
```

***

<a id="group_min_members"></a>

### GROUP\_MIN\_MEMBERS

```ts
const GROUP_MIN_MEMBERS: 2 = 2;
```

***

<a id="group_max_members"></a>

### GROUP\_MAX\_MEMBERS

```ts
const GROUP_MAX_MEMBERS: 256 = 256;
```

***

<a id="reconnect_base_delay"></a>

### RECONNECT\_BASE\_DELAY

```ts
const RECONNECT_BASE_DELAY: 1000 = 1000;
```

***

<a id="reconnect_max_delay"></a>

### RECONNECT\_MAX\_DELAY

```ts
const RECONNECT_MAX_DELAY: 30000 = 30000;
```

***

<a id="heartbeat_interval"></a>

### HEARTBEAT\_INTERVAL

```ts
const HEARTBEAT_INTERVAL: 30000 = 30000;
```

***

<a id="connection_timeout"></a>

### CONNECTION\_TIMEOUT

```ts
const CONNECTION_TIMEOUT: 10000 = 10000;
```

***

<a id="max_queue_size"></a>

### MAX\_QUEUE\_SIZE

```ts
const MAX_QUEUE_SIZE: 1000 = 1000;
```

***

<a id="message_retry_delay"></a>

### MESSAGE\_RETRY\_DELAY

```ts
const MESSAGE_RETRY_DELAY: 2000 = 2000;
```

***

<a id="message_retry_max_delay"></a>

### MESSAGE\_RETRY\_MAX\_DELAY

```ts
const MESSAGE_RETRY_MAX_DELAY: 60000 = 60000;
```

***

<a id="events"></a>

### EVENTS

```ts
const EVENTS: object;
```

#### Type Declaration

| Name | Type | Default value |
| ------ | ------ | ------ |
| <a id="property-message_sent"></a> `MESSAGE_SENT` | `"message:sent"` | `'message:sent'` |
| <a id="property-message_received"></a> `MESSAGE_RECEIVED` | `"message:received"` | `'message:received'` |
| <a id="property-message_failed"></a> `MESSAGE_FAILED` | `"message:failed"` | `'message:failed'` |
| <a id="property-message_delivered"></a> `MESSAGE_DELIVERED` | `"message:delivered"` | `'message:delivered'` |
| <a id="property-message_read"></a> `MESSAGE_READ` | `"message:read"` | `'message:read'` |
| <a id="property-connection_state_changed"></a> `CONNECTION_STATE_CHANGED` | `"connection:state"` | `'connection:state'` |
| <a id="property-session_created"></a> `SESSION_CREATED` | `"session:created"` | `'session:created'` |
| <a id="property-group_created"></a> `GROUP_CREATED` | `"group:created"` | `'group:created'` |
| <a id="property-group_updated"></a> `GROUP_UPDATED` | `"group:updated"` | `'group:updated'` |
| <a id="property-group_members_changed"></a> `GROUP_MEMBERS_CHANGED` | `"group:members-changed"` | `'group:members-changed'` |
| <a id="property-error"></a> `ERROR` | `"error"` | `'error'` |
| <a id="property-user_created"></a> `USER_CREATED` | `"user:created"` | `'user:created'` |

***

<a id="supported_mime_types"></a>

### SUPPORTED\_MIME\_TYPES

```ts
const SUPPORTED_MIME_TYPES: object;
```

Supported MIME types

#### Type Declaration

| Name | Type |
| ------ | ------ |
| <a id="property-image"></a> `image` | `string`[] |
| <a id="property-audio"></a> `audio` | `string`[] |
| <a id="property-video"></a> `video` | `string`[] |
| <a id="property-document"></a> `document` | `string`[] |

***

<a id="file_size_limits"></a>

### FILE\_SIZE\_LIMITS

```ts
const FILE_SIZE_LIMITS: object;
```

File size limits (in bytes)

#### Type Declaration

| Name | Type |
| ------ | ------ |
| <a id="property-image-1"></a> `image` | `number` |
| <a id="property-audio-1"></a> `audio` | `number` |
| <a id="property-video-1"></a> `video` | `number` |
| <a id="property-document-1"></a> `document` | `number` |

***

<a id="logger-1"></a>

### logger

```ts
const logger: Logger;
```
