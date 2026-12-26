# chatly-sdk/node

The parts that need Node.js, because they use files.

## Classes

<a id="encryptedfilekeystore"></a>

### EncryptedFileKeyStore

Node.js key store: passphrase-encrypted files (scrypt + AES-256-GCM), one per
identity or secret, readable only by the current OS user.

The passphrase cannot be recovered. If it is lost, so are the keys.

#### Implements

- [`KeyStore`](../chatly-sdk.md#keystore)

#### Constructors

<a id="constructor"></a>

##### Constructor

```ts
new EncryptedFileKeyStore(options): EncryptedFileKeyStore;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options` | \{ `directory`: `string`; `passphrase`: `string`; \} |
| `options.directory` | `string` |
| `options.passphrase` | `string` |

###### Returns

[`EncryptedFileKeyStore`](#encryptedfilekeystore)

#### Methods

<a id="save"></a>

##### save()

```ts
save(identity): Promise<void>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `identity` | [`LocalIdentity`](../chatly-sdk.md#localidentity) |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`KeyStore`](../chatly-sdk.md#keystore).[`save`](../chatly-sdk.md#save)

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

`Promise`\<[`LocalIdentity`](../chatly-sdk.md#localidentity) \| `undefined`\>

###### Implementation of

[`KeyStore`](../chatly-sdk.md#keystore).[`load`](../chatly-sdk.md#load)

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

###### Implementation of

[`KeyStore`](../chatly-sdk.md#keystore).[`delete`](../chatly-sdk.md#delete)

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

###### Implementation of

[`KeyStore`](../chatly-sdk.md#keystore).[`saveSecret`](../chatly-sdk.md#savesecret)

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

###### Implementation of

[`KeyStore`](../chatly-sdk.md#keystore).[`loadSecret`](../chatly-sdk.md#loadsecret)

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

###### Implementation of

[`KeyStore`](../chatly-sdk.md#keystore).[`deleteSecret`](../chatly-sdk.md#deletesecret)

***

<a id="localstorageprovider"></a>

### LocalStorageProvider

Keeps files in a folder on disk. Keys name files inside it: a key from a received message
is chosen by its sender, so one that leads outside is refused with a `StorageError`.

#### Implements

- [`StorageProvider`](../chatly-sdk.md#storageprovider)

#### Constructors

<a id="constructor-1"></a>

##### Constructor

```ts
new LocalStorageProvider(storageDir?): LocalStorageProvider;
```

###### Parameters

| Parameter | Type | Default value |
| ------ | ------ | ------ |
| `storageDir?` | `string` | `'./storage'` |

###### Returns

[`LocalStorageProvider`](#localstorageprovider)

#### Methods

<a id="upload"></a>

##### upload()

```ts
upload(
   data, 
   filename, 
   _mimeType
): Promise<StorageUploadResult>;
```

Upload data to storage

###### Parameters

| Parameter | Type | Description |
| ------ | ------ | ------ |
| `data` | `string` \| `Uint8Array`\<`ArrayBufferLike`\> | Base64 encoded data, or bytes |
| `filename` | `string` | Desired filename or path |
| `_mimeType` | `string` | - |

###### Returns

`Promise`\<[`StorageUploadResult`](../chatly-sdk.md#storageuploadresult)\>

###### Implementation of

[`StorageProvider`](../chatly-sdk.md#storageprovider).[`upload`](../chatly-sdk.md#upload)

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

###### Implementation of

[`StorageProvider`](../chatly-sdk.md#storageprovider).[`download`](../chatly-sdk.md#download)

<a id="delete-1"></a>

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

###### Implementation of

[`StorageProvider`](../chatly-sdk.md#storageprovider).[`delete`](../chatly-sdk.md#delete-3)

#### Properties

| Property | Modifier | Type | Default value | Description |
| ------ | ------ | ------ | ------ | ------ |
| <a id="name"></a> `name` | `public readonly` | `"local"` | `'local'` | Name of the storage provider (e.g., 'local', 's3') |
