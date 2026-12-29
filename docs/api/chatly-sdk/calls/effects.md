# chatly-sdk/calls/effects

Effects for the microphone and camera, on this device. Loaded only by apps that use them.
Pass one to `useProcessor()` of a `LocalMedia`, and read the
[guide](https://github.com/bharath-arch/chatly-sdk/blob/main/docs/calls.md#effects).

## Classes

<a id="backgroundeffect"></a>

### BackgroundEffect

Blurs the background of the camera, or replaces it with an image, on this device. No
picture leaves it before the background was found.

If that fails or the device is too slow, the camera is turned off instead of showing the
background: the event `processor-failed` of `LocalMedia` says so, and the app can ask the
user whether to go on without it.

#### Implements

- [`TrackProcessor`](../calls.md#trackprocessor)

#### Constructors

<a id="constructor"></a>

##### Constructor

```ts
new BackgroundEffect(options): BackgroundEffect;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options` | [`BackgroundOptions`](#backgroundoptions) |

###### Returns

[`BackgroundEffect`](#backgroundeffect)

#### Methods

<a id="start"></a>

##### start()

```ts
start(track, failed): Promise<MediaStreamTrack>;
```

Returns the changed track. Called again when the user chose another device, and the track
that was returned before is not used anymore. The processor must not stop `track`. Call
`failed` if it does not work anymore later.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `track` | `MediaStreamTrack` |
| `failed` | (`error`) => `void` |

###### Returns

`Promise`\<`MediaStreamTrack`\>

###### Implementation of

[`TrackProcessor`](../calls.md#trackprocessor).[`start`](../calls.md#start-1)

<a id="stop"></a>

##### stop()

```ts
stop(): void;
```

The device was turned off. It can be started again afterwards.

###### Returns

`void`

###### Implementation of

[`TrackProcessor`](../calls.md#trackprocessor).[`stop`](../calls.md#stop-3)

#### Properties

| Property | Modifier | Type | Default value | Description |
| ------ | ------ | ------ | ------ | ------ |
| <a id="whenfailed"></a> `whenFailed` | `readonly` | `"turn-off"` | `"turn-off"` | What happens if it cannot start, or fails later: - `continue`: the sound or picture is sent as it is - `turn-off`: nothing is sent anymore. For processors that hide something |

***

<a id="noiseremoval"></a>

### NoiseRemoval

Removes noise from the microphone, such as fans, traffic and typing, on this device. Turn
off the browser's own noise suppression for it:

```ts
await local.useProcessor('microphone', new NoiseRemoval());
await local.useMicrophone({ noiseSuppression: false });
```

If the device is too slow, it stops, and the call goes on with the sound as it is.

#### Implements

- [`TrackProcessor`](../calls.md#trackprocessor)

#### Constructors

<a id="constructor-1"></a>

##### Constructor

```ts
new NoiseRemoval(options?): NoiseRemoval;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options?` | [`NoiseRemovalOptions`](#noiseremovaloptions) |

###### Returns

[`NoiseRemoval`](#noiseremoval)

#### Methods

<a id="start-1"></a>

##### start()

```ts
start(track, failed): Promise<MediaStreamTrack>;
```

Returns the changed track. Called again when the user chose another device, and the track
that was returned before is not used anymore. The processor must not stop `track`. Call
`failed` if it does not work anymore later.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `track` | `MediaStreamTrack` |
| `failed` | (`error`) => `void` |

###### Returns

`Promise`\<`MediaStreamTrack`\>

###### Implementation of

[`TrackProcessor`](../calls.md#trackprocessor).[`start`](../calls.md#start-1)

<a id="stop-1"></a>

##### stop()

```ts
stop(): void;
```

The device was turned off. It can be started again afterwards.

###### Returns

`void`

###### Implementation of

[`TrackProcessor`](../calls.md#trackprocessor).[`stop`](../calls.md#stop-3)

#### Properties

| Property | Modifier | Type | Default value | Description |
| ------ | ------ | ------ | ------ | ------ |
| <a id="whenfailed-1"></a> `whenFailed` | `readonly` | `"continue"` | `"continue"` | What happens if it cannot start, or fails later: - `continue`: the sound or picture is sent as it is - `turn-off`: nothing is sent anymore. For processors that hide something |

## Interfaces

<a id="personmask"></a>

### PersonMask

Where the person is in a picture.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-width"></a> `width` | `number` | - |
| <a id="property-height"></a> `height` | `number` | - |
| <a id="property-data"></a> `data` | `Float32Array` | From 0, the background, to 1, the person, for every pixel from the top left |

***

<a id="backgroundoptions"></a>

### BackgroundOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-segment"></a> `segment` | [`Segmenter`](#segmenter) | - |
| <a id="property-image"></a> `image?` | CanvasImageSource & \{ width: number \| SVGAnimatedLength; height: number \| SVGAnimatedLength; \} | An image to show instead of the background. Default: the background, blurred |

***

<a id="mediapipesegmenter"></a>

### MediaPipeSegmenter

What this needs of the `ImageSegmenter` of `@mediapipe/tasks-vision`.

#### Methods

<a id="segmentforvideo"></a>

##### segmentForVideo()

```ts
segmentForVideo(
   picture, 
   timestamp, 
   callback
): void;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `picture` | `ImageBitmap` |
| `timestamp` | `number` |
| `callback` | (`result`) => `void` |

###### Returns

`void`

***

<a id="noiseremovaloptions"></a>

### NoiseRemovalOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-workleturl"></a> `workletUrl?` | `string` | The address of `chatly-sdk/calls/noise-worklet`, if the Content Security Policy of the page does not allow scripts from `blob:`. |

## Type Aliases

<a id="segmenter"></a>

### Segmenter

```ts
type Segmenter = (picture, timestamp) => PersonMask | Promise<PersonMask>;
```

Finds the person in a picture of the camera. `mediaPipeSegmenter()` makes one.

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `picture` | `ImageBitmap` |
| `timestamp` | `number` |

#### Returns

[`PersonMask`](#personmask) \| `Promise`\<[`PersonMask`](#personmask)\>

## Functions

<a id="mediapipesegmenter-1"></a>

### mediaPipeSegmenter()

```ts
function mediaPipeSegmenter(segmenter): Segmenter;
```

Uses an `ImageSegmenter` of `@mediapipe/tasks-vision` with a model that finds one person,
made with `runningMode: 'VIDEO'` and `outputConfidenceMasks: true`.

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `segmenter` | [`MediaPipeSegmenter`](#mediapipesegmenter) |

#### Returns

[`Segmenter`](#segmenter)
