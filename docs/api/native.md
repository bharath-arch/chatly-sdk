# native

## Interfaces

<a id="nativeaccount"></a>

### NativeAccount

#### Extends

- `Stateful`

#### Methods

<a id="exportsecretstate"></a>

##### exportSecretState()

```ts
exportSecretState(): Uint8Array;
```

###### Returns

`Uint8Array`

###### Inherited from

`Stateful.exportSecretState`

<a id="free"></a>

##### free()

```ts
free(): void;
```

Wipes the object from memory. It cannot be used afterwards.

###### Returns

`void`

###### Inherited from

`Stateful.free`

<a id="sign"></a>

##### sign()

```ts
sign(message): string;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | `Uint8Array` |

###### Returns

`string`

<a id="generateonetimekeys"></a>

##### generateOneTimeKeys()

```ts
generateOneTimeKeys(count): void;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `count` | `number` |

###### Returns

`void`

<a id="unpublishedonetimekeys"></a>

##### unpublishedOneTimeKeys()

```ts
unpublishedOneTimeKeys(): string[];
```

###### Returns

`string`[]

<a id="generatefallbackkey"></a>

##### generateFallbackKey()

```ts
generateFallbackKey(): string | undefined;
```

###### Returns

`string` \| `undefined`

<a id="markkeysaspublished"></a>

##### markKeysAsPublished()

```ts
markKeysAsPublished(): void;
```

###### Returns

`void`

<a id="createoutboundsession"></a>

##### createOutboundSession()

```ts
createOutboundSession(identityKey, oneTimeKey): NativeSession;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `identityKey` | `string` |
| `oneTimeKey` | `string` |

###### Returns

[`NativeSession`](#nativesession)

<a id="createinboundsession"></a>

##### createInboundSession()

```ts
createInboundSession(
   identityKey, 
   messageType, 
   ciphertext
): NativeInboundSession;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `identityKey` | `string` |
| `messageType` | `number` |
| `ciphertext` | `Uint8Array` |

###### Returns

[`NativeInboundSession`](#nativeinboundsession)

#### Properties

| Property | Modifier | Type |
| ------ | ------ | ------ |
| <a id="property-identitykey"></a> `identityKey` | `readonly` | `string` |
| <a id="property-signingkey"></a> `signingKey` | `readonly` | `string` |
| <a id="property-maxonetimekeys"></a> `maxOneTimeKeys` | `readonly` | `number` |

***

<a id="nativeinboundsession"></a>

### NativeInboundSession

#### Methods

<a id="takesession"></a>

##### takeSession()

```ts
takeSession(): NativeSession | undefined;
```

Moves the session out. Returns `undefined` the second time.

###### Returns

[`NativeSession`](#nativesession) \| `undefined`

<a id="free-1"></a>

##### free()

```ts
free(): void;
```

###### Returns

`void`

#### Properties

| Property | Modifier | Type |
| ------ | ------ | ------ |
| <a id="property-plaintext"></a> `plaintext` | `readonly` | `Uint8Array` |

***

<a id="nativesession"></a>

### NativeSession

#### Extends

- `Stateful`

#### Methods

<a id="exportsecretstate-1"></a>

##### exportSecretState()

```ts
exportSecretState(): Uint8Array;
```

###### Returns

`Uint8Array`

###### Inherited from

`Stateful.exportSecretState`

<a id="free-2"></a>

##### free()

```ts
free(): void;
```

Wipes the object from memory. It cannot be used afterwards.

###### Returns

`void`

###### Inherited from

`Stateful.free`

<a id="encrypt"></a>

##### encrypt()

```ts
encrypt(plaintext): object;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `plaintext` | `Uint8Array` |

###### Returns

`object`

| Name | Type |
| ------ | ------ |
| `messageType` | `number` |
| `ciphertext` | `Uint8Array` |
| `free()` | () => `void` |

<a id="decrypt"></a>

##### decrypt()

```ts
decrypt(messageType, ciphertext): Uint8Array;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `messageType` | `number` |
| `ciphertext` | `Uint8Array` |

###### Returns

`Uint8Array`

#### Properties

| Property | Modifier | Type |
| ------ | ------ | ------ |
| <a id="property-id"></a> `id` | `readonly` | `string` |

***

<a id="nativeoutboundgroupsession"></a>

### NativeOutboundGroupSession

#### Extends

- `Stateful`

#### Methods

<a id="exportsecretstate-2"></a>

##### exportSecretState()

```ts
exportSecretState(): Uint8Array;
```

###### Returns

`Uint8Array`

###### Inherited from

`Stateful.exportSecretState`

<a id="free-3"></a>

##### free()

```ts
free(): void;
```

Wipes the object from memory. It cannot be used afterwards.

###### Returns

`void`

###### Inherited from

`Stateful.free`

<a id="sessionkey"></a>

##### sessionKey()

```ts
sessionKey(): string;
```

###### Returns

`string`

<a id="encrypt-1"></a>

##### encrypt()

```ts
encrypt(plaintext): Uint8Array;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `plaintext` | `Uint8Array` |

###### Returns

`Uint8Array`

#### Properties

| Property | Modifier | Type |
| ------ | ------ | ------ |
| <a id="property-id-1"></a> `id` | `readonly` | `string` |
| <a id="property-messageindex"></a> `messageIndex` | `readonly` | `number` |

***

<a id="nativeinboundgroupsession"></a>

### NativeInboundGroupSession

#### Extends

- `Stateful`

#### Methods

<a id="exportsecretstate-3"></a>

##### exportSecretState()

```ts
exportSecretState(): Uint8Array;
```

###### Returns

`Uint8Array`

###### Inherited from

`Stateful.exportSecretState`

<a id="free-4"></a>

##### free()

```ts
free(): void;
```

Wipes the object from memory. It cannot be used afterwards.

###### Returns

`void`

###### Inherited from

`Stateful.free`

<a id="decrypt-1"></a>

##### decrypt()

```ts
decrypt(ciphertext): object;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `ciphertext` | `Uint8Array` |

###### Returns

`object`

| Name | Type |
| ------ | ------ |
| `plaintext` | `Uint8Array` |
| `messageIndex` | `number` |
| `free()` | () => `void` |

#### Properties

| Property | Modifier | Type |
| ------ | ------ | ------ |
| <a id="property-id-2"></a> `id` | `readonly` | `string` |
| <a id="property-firstknownindex"></a> `firstKnownIndex` | `readonly` | `number` |

***

<a id="nativecrypto"></a>

### NativeCrypto

vodozemac (Olm and Megolm) as native code. The format of messages and of saved state is
the same as in the WebAssembly module, so apps with either can talk to each other.

#### Methods

<a id="verifysignature"></a>

##### verifySignature()

```ts
verifySignature(
   signingKey, 
   message, 
   signature
): void;
```

Throws unless `signature` is a valid Ed25519 signature of `message`.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `signingKey` | `string` |
| `message` | `Uint8Array` |
| `signature` | `string` |

###### Returns

`void`

#### Properties

| Property | Modifier | Type | Description |
| ------ | ------ | ------ | ------ |
| <a id="property-version"></a> `version` | `readonly` | `1` | Changes when this interface does, so that packages that do not match fail at once |
| <a id="property-account"></a> `Account` | `readonly` | \{ new (): [`NativeAccount`](#nativeaccount); `fromSecretState`(`state`): [`NativeAccount`](#nativeaccount); \} | - |
| `Account.fromSecretState` | `public` | (`state`) => [`NativeAccount`](#nativeaccount) | - |
| <a id="property-session"></a> `Session` | `readonly` | `object` | - |
| `Session.fromSecretState` | `public` | (`state`) => [`NativeSession`](#nativesession) | - |
| <a id="property-outboundgroupsession"></a> `OutboundGroupSession` | `readonly` | \{ new (): [`NativeOutboundGroupSession`](#nativeoutboundgroupsession); `fromSecretState`(`state`): [`NativeOutboundGroupSession`](#nativeoutboundgroupsession); \} | - |
| `OutboundGroupSession.fromSecretState` | `public` | (`state`) => [`NativeOutboundGroupSession`](#nativeoutboundgroupsession) | - |
| <a id="property-inboundgroupsession"></a> `InboundGroupSession` | `readonly` | \{ new (`sessionKey`): [`NativeInboundGroupSession`](#nativeinboundgroupsession); `fromSecretState`(`state`): [`NativeInboundGroupSession`](#nativeinboundgroupsession); \} | - |
| `InboundGroupSession.fromSecretState` | `public` | (`state`) => [`NativeInboundGroupSession`](#nativeinboundgroupsession) | - |

## Functions

<a id="setnativecrypto"></a>

### setNativeCrypto()

```ts
function setNativeCrypto(crypto): void;
```

Use native code for the encryption of messages instead of WebAssembly, on platforms that
cannot run WebAssembly. Call it before anything else in the SDK. In React Native, importing
`chatly-sdk-react-native` does this.

`crypto` sees every key and message, so only pass code you trust as much as the SDK.

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `crypto` | [`NativeCrypto`](#nativecrypto) |

#### Returns

`void`

## References

<a id="configerror"></a>

### ConfigError

Re-exports [ConfigError](chatly-sdk.md#configerror)

***

<a id="encryptionerror"></a>

### EncryptionError

Re-exports [EncryptionError](chatly-sdk.md#encryptionerror)

***

<a id="storageerror"></a>

### StorageError

Re-exports [StorageError](chatly-sdk.md#storageerror)

***

<a id="keystore"></a>

### KeyStore

Re-exports [KeyStore](chatly-sdk.md#keystore)

***

<a id="localidentity"></a>

### LocalIdentity

Re-exports [LocalIdentity](chatly-sdk.md#localidentity)
