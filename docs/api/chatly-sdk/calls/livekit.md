# chatly-sdk/calls/livekit

Group calls through [LiveKit](https://livekit.io), which you can run yourself.
Experimental, and not independently audited.

LiveKit's client is part of this file, in the one version that its encryption was checked
with.

## Classes

<a id="livekitmediaserver"></a>

### LiveKitMediaServer

Connects group calls to LiveKit.

#### Implements

- [`MediaServer`](../calls.md#mediaserver)

#### Constructors

<a id="constructor"></a>

##### Constructor

```ts
new LiveKitMediaServer(options?): LiveKitMediaServer;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options?` | [`LiveKitOptions`](#livekitoptions) |

###### Returns

[`LiveKitMediaServer`](#livekitmediaserver)

#### Methods

<a id="issupported"></a>

##### isSupported()

```ts
isSupported(): boolean;
```

Whether this browser can encrypt media end-to-end. If not, joining fails.

###### Returns

`boolean`

###### Implementation of

[`MediaServer`](../calls.md#mediaserver).[`isSupported`](../calls.md#issupported)

<a id="join"></a>

##### join()

```ts
join(options): Promise<MediaRoom>;
```

Connect to a room. Rejects if that is not possible.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options` | [`JoinRoomOptions`](../calls.md#joinroomoptions) |

###### Returns

`Promise`\<[`MediaRoom`](../calls.md#mediaroom)\>

###### Implementation of

[`MediaServer`](../calls.md#mediaserver).[`join`](../calls.md#join)

## Interfaces

<a id="livekitoptions"></a>

### LiveKitOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-createworker"></a> `createWorker?` | () => `Worker` | Makes the worker that encrypts media. Needed only if the page's Content Security Policy forbids workers from `blob:`. Then serve the file `chatly-sdk/calls/livekit-worker`, and return `new Worker(url)`. It must be from the same version of this package. |
