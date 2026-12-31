# chatly-sdk/calls

Audio and video calls with screen sharing, in browsers. Experimental, and not independently
audited. Start with [CallManager](#callmanager), and read the
[guide](https://github.com/bharath-arch/chatly-sdk/blob/main/docs/calls.md).

## Classes

<a id="breakouts"></a>

### Breakouts

Splits a group call into rooms. Everyone stays in the main call while they are in a room, but
hears and sends nothing there, so that they get messages of the hosts and can come back at once.

Events:
- `changed` when rooms were opened, closed, or someone was moved, and when the user came back
- `announcement` with an `Announcement`, also for the user's own

#### Extends

- `EventEmitter`

#### Accessors

<a id="rooms"></a>

##### rooms

###### Get Signature

```ts
get rooms(): readonly BreakoutRoom[];
```

Empty if the call is not split.

###### Returns

readonly [`BreakoutRoom`](#breakoutroom)[]

<a id="endsat"></a>

##### endsAt

###### Get Signature

```ts
get endsAt(): number | undefined;
```

When everyone goes back, by the clock of this device. `undefined` if it is not decided.

###### Returns

`number` \| `undefined`

<a id="ownroom"></a>

##### ownRoom

###### Get Signature

```ts
get ownRoom(): BreakoutRoom | undefined;
```

Where the user belongs.

###### Returns

[`BreakoutRoom`](#breakoutroom) \| `undefined`

<a id="current"></a>

##### current

###### Get Signature

```ts
get current(): GroupCall | undefined;
```

The call of the room where the user is, or is going. It is a `GroupCall` with keys, hands,
polls and so on of its own, and with the same `local`. `undefined` in the main call.

###### Returns

[`GroupCall`](#groupcall) \| `undefined`

#### Methods

<a id="open"></a>

##### open()

```ts
open(rooms): Promise<void>;
```

Split the call, as a host. Not everyone needs a room. People do not go there by themselves.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `rooms` | `object`[] |

###### Returns

`Promise`\<`void`\>

<a id="move"></a>

##### move()

```ts
move(userId, roomId): Promise<void>;
```

Put someone into another room, or into none, as a host.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `roomId` | `string` \| `undefined` |

###### Returns

`Promise`\<`void`\>

<a id="close"></a>

##### close()

```ts
close(seconds?): Promise<void>;
```

Bring everyone back after some seconds, as a host. Call it again to change the time.

###### Parameters

| Parameter | Type | Default value |
| ------ | ------ | ------ |
| `seconds?` | `number` | `60` |

###### Returns

`Promise`\<`void`\>

<a id="announce"></a>

##### announce()

```ts
announce(text): void;
```

Say something to everyone in all rooms, as a host. End-to-end encrypted.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `text` | `string` |

###### Returns

`void`

<a id="enter"></a>

##### enter()

```ts
enter(roomId?): Promise<GroupCall>;
```

Go to a room, by default the user's own. Hosts can go to every room. The microphone and
camera go with the user. Their recording, captions and shared screen in the main call end.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `roomId?` | `string` |

###### Returns

`Promise`\<[`GroupCall`](#groupcall)\>

<a id="leave"></a>

##### leave()

```ts
leave(): void;
```

Go back to the main call. Does nothing if the user is there.

###### Returns

`void`

***

<a id="browsercaptions"></a>

### BrowserCaptions

Recognises speech with the browser, **on the device only**. Chrome and Edge on computers can,
after downloading a language once. Never uses the service of the browser's maker, which
would hear what the user says; where only that is possible, it is `unavailable`.

#### Implements

- [`Captioner`](#captioner)

#### Constructors

<a id="constructor"></a>

##### Constructor

```ts
new BrowserCaptions(language): BrowserCaptions;
```

`language` is a tag such as `en-US`

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `language` | `string` |

###### Returns

[`BrowserCaptions`](#browsercaptions)

#### Methods

<a id="availability"></a>

##### availability()

```ts
static availability(language): Promise<CaptionsAvailability>;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `language` | `string` |

###### Returns

`Promise`\<[`CaptionsAvailability`](#captionsavailability)\>

<a id="install"></a>

##### install()

```ts
static install(language): Promise<boolean>;
```

Download a language. Can take minutes. Returns whether it worked.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `language` | `string` |

###### Returns

`Promise`\<`boolean`\>

<a id="start"></a>

##### start()

```ts
start(track, handlers): Promise<void>;
```

Listen to `track`, until `stop()`. Call `caption` with the text of the current sentence as
often as it changes, and once with `isFinal`. Call `failed` if it does not work anymore.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `track` | `MediaStreamTrack` |
| `handlers` | \{ `caption`(`text`, `isFinal`): `void`; `failed`(`error`): `void`; \} |
| `handlers.caption` | (`text`, `isFinal`) => `void` |
| `handlers.failed` | (`error`) => `void` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`Captioner`](#captioner).[`start`](#start-1)

<a id="stop"></a>

##### stop()

```ts
stop(): void;
```

###### Returns

`void`

###### Implementation of

[`Captioner`](#captioner).[`stop`](#stop-1)

***

<a id="call"></a>

### Call

A call with one other person. Emits `state` with the new `CallState` on every change;
on `ended`, `endReason` is already set. Emits `remote-media` with a `MediaState` when the
other person turns something on or off.

#### Extends

- `EventEmitter`

#### Accessors

<a id="id"></a>

##### id

###### Get Signature

```ts
get id(): string;
```

Changes once if both people call each other at the same time.

###### Returns

`string`

<a id="state"></a>

##### state

###### Get Signature

```ts
get state(): CallState;
```

###### Returns

[`CallState`](#callstate)

<a id="endreason"></a>

##### endReason

###### Get Signature

```ts
get endReason(): CallEndReason | undefined;
```

###### Returns

[`CallEndReason`](#callendreason) \| `undefined`

<a id="remotestreams"></a>

##### remoteStreams

###### Get Signature

```ts
get remoteStreams(): RemoteStreams | undefined;
```

What the other person sends, once the call was accepted.

###### Returns

[`RemoteStreams`](#remotestreams-1) \| `undefined`

<a id="remotemedia"></a>

##### remoteMedia

###### Get Signature

```ts
get remoteMedia(): Readonly<MediaState>;
```

What the other person has turned on.

###### Returns

`Readonly`\<[`MediaState`](#mediastate)\>

<a id="local"></a>

##### local

###### Get Signature

```ts
get local(): LocalMedia;
```

The user's own microphone and camera. They are off until the app turns them on, which
also works while it rings. Released when the call ends.

###### Returns

[`LocalMedia`](#localmedia)

<a id="isaccepted"></a>

##### isAccepted

###### Get Signature

```ts
get isAccepted(): boolean;
```

Whether both agreed to the call, and it is not over.

###### Returns

`boolean`

#### Methods

<a id="accept"></a>

##### accept()

```ts
accept(options?): Promise<void>;
```

Answer an incoming call. Pass `local` to go on with the devices of a preview.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options?` | \{ `local?`: [`LocalMedia`](#localmedia); \} |
| `options.local?` | [`LocalMedia`](#localmedia) |

###### Returns

`Promise`\<`void`\>

<a id="decline"></a>

##### decline()

```ts
decline(): void;
```

Refuse an incoming call. Does nothing if it is over.

###### Returns

`void`

<a id="end"></a>

##### end()

```ts
end(): void;
```

Hang up, stop calling, or decline. Does nothing if the call is over.

###### Returns

`void`

#### Properties

| Property | Modifier | Type | Description |
| ------ | ------ | ------ | ------ |
| <a id="contactid"></a> `contactId` | `readonly` | `string` | - |
| <a id="direction"></a> `direction` | `readonly` | `"outgoing"` \| `"incoming"` | - |
| <a id="video"></a> `video` | `readonly` | `boolean` | Whether the caller asked for a video call |
| <a id="screen"></a> `screen` | `readonly` | [`ScreenShare`](#screenshare) | Shares the user's screen, once the call was accepted. |

***

<a id="callmanager"></a>

### CallManager

Makes and receives calls. Create one per `ChatSDK`, after `setCurrentUser()`.

Events:
- `incoming` with a `Call` that rings on this device
- `missed` with a `MissedCall`, also for calls while the user was offline

- `group-call` with a `GroupCallInfo`, when a member starts the call of a group, and while it
  goes on when someone comes or goes. It also comes for the user's own call

With several tabs, a call rings in all of them, and stops when one answers.

#### Extends

- `EventEmitter`

#### Accessors

<a id="activecall"></a>

##### activeCall

###### Get Signature

```ts
get activeCall(): Call | undefined;
```

The call that the user is in, or is making. `undefined` while calls only ring.

###### Returns

[`Call`](#call) \| `undefined`

<a id="activegroupcall"></a>

##### activeGroupCall

###### Get Signature

```ts
get activeGroupCall(): GroupCall | undefined;
```

The group call that the user is in, or is joining.

###### Returns

[`GroupCall`](#groupcall) \| `undefined`

#### Constructors

<a id="constructor-1"></a>

##### Constructor

```ts
new CallManager(sdk, options?): CallManager;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `sdk` | [`ChatSDK`](../chatly-sdk.md#chatsdk) |
| `options?` | [`CallManagerOptions`](#callmanageroptions) |

###### Returns

[`CallManager`](#callmanager)

###### Overrides

`EventEmitter.constructor`

#### Methods

<a id="groupcallparticipants"></a>

##### groupCallParticipants()

```ts
groupCallParticipants(groupId): Promise<string[]>;
```

Who is in the call of a group now. Empty if there is none. While there is one, the event
`group-call` says when it changes. Ask for the user's groups when the app starts.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |

###### Returns

`Promise`\<`string`[]\>

<a id="joingroupcall"></a>

##### joinGroupCall()

```ts
joinGroupCall(groupId, options?): Promise<GroupCall>;
```

Join the call of a group, or start it if there is none. The media is end-to-end
encrypted, or joining fails: there is no other way to take part.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `groupId` | `string` |
| `options?` | \{ `local?`: [`LocalMedia`](#localmedia); \} |
| `options.local?` | [`LocalMedia`](#localmedia) |

###### Returns

`Promise`\<[`GroupCall`](#groupcall)\>

<a id="joinwithlink"></a>

##### joinWithLink()

```ts
joinWithLink(linkId, options): Promise<GroupCall>;
```

Ask to join a call with a link, as someone who is not in the group. Resolves once a host
let the user in, and they are in the call. Rejects with the `code` `forbidden` in
`details` if the link is not valid or a host refused, and `locked` if the call is locked.

The user is shown as a guest, under `name`. Before that, publish their keys with
`publishKeys()`.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `linkId` | `string` |
| `options` | [`LinkOptions`](#linkoptions) |

###### Returns

`Promise`\<[`GroupCall`](#groupcall)\>

<a id="call-1"></a>

##### call()

```ts
call(contactId, options?): Promise<Call>;
```

Call a contact. Resolves once the invite was sent, not when they answer.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `contactId` | `string` |
| `options?` | [`CallOptions`](#calloptions) |

###### Returns

`Promise`\<[`Call`](#call)\>

<a id="close-1"></a>

##### close()

```ts
close(): Promise<void>;
```

End all calls and stop listening, for example before the user signs out.

###### Returns

`Promise`\<`void`\>

***

<a id="captions"></a>

### Captions

Live captions of a group call. Everyone's own device recognises what they say, and sends the
text to the others, end-to-end encrypted. Off until the app calls `start()`.

Emits `caption` with a `Caption`, `wanted` when `wantedBy` changed, and `failed` with an
error when the user's own captions stopped working.

#### Extends

- `EventEmitter`

#### Accessors

<a id="ison"></a>

##### isOn

###### Get Signature

```ts
get isOn(): boolean;
```

Whether the user's own speech is captioned.

###### Returns

`boolean`

<a id="wantedby"></a>

##### wantedBy

###### Get Signature

```ts
get wantedBy(): string[];
```

The user IDs of those who want captions, also the user. An app can then ask the user to
turn on theirs. Do not do it without asking.

###### Returns

`string`[]

#### Methods

<a id="request"></a>

##### request()

```ts
request(isWanted?): void;
```

Let the others know that the user needs captions, or does not anymore.

###### Parameters

| Parameter | Type | Default value |
| ------ | ------ | ------ |
| `isWanted?` | `boolean` | `true` |

###### Returns

`void`

<a id="start-2"></a>

##### start()

```ts
start(captioner): Promise<void>;
```

Caption what the user says, for everyone in the call. Only while their microphone is on.
Rejects if the captioner does not start; with the microphone off, that shows only later,
as `failed`.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `captioner` | [`Captioner`](#captioner) |

###### Returns

`Promise`\<`void`\>

<a id="stop-2"></a>

##### stop()

```ts
stop(): void;
```

Does nothing if they are off.

###### Returns

`void`

***

<a id="groupcall"></a>

### GroupCall

The call of a group, which the user is in.

Events:
- `state` with the new `GroupCallState`; on `ended`, `endReason` is already set
- `participants` when someone comes or goes
- `participant` with a `GroupCallParticipant` whose media changed, whose key arrived,
  who started or stopped speaking, or whose connection changed
- `speaker` with the `GroupCallParticipant` who speaks now, or spoke last
- `hands` when someone raised or lowered their hand, see `raisedHands`
- `reaction` with a `Reaction`, also for the user's own
- `muted` with a `MediaSource`, when a host turned off something of the user. They can turn
  it on again
- `waiting` when `waitingGuests` changed
- `locked` with whether the call is locked now
- `recording` when someone started or stopped recording, see `recordedBy`
- `recording-allowed` with whether hosts allow it now
- `connection` with the user's own `ConnectionQuality`
- `pin` when `pinned` changed, also because they left or stopped
- `unreachable` with a user ID and an error, when someone cannot hear the user. With an
  `IdentityChangedError`, they can after `trustNewIdentity()`

#### Extends

- `EventEmitter`

#### Accessors

<a id="state-1"></a>

##### state

###### Get Signature

```ts
get state(): GroupCallState;
```

###### Returns

[`GroupCallState`](#groupcallstate)

<a id="endreason-1"></a>

##### endReason

###### Get Signature

```ts
get endReason(): GroupCallEndReason | undefined;
```

###### Returns

[`GroupCallEndReason`](#groupcallendreason) \| `undefined`

<a id="participants"></a>

##### participants

###### Get Signature

```ts
get participants(): GroupCallParticipant[];
```

The others in the call. Only members of the group, whatever the media server says.

###### Returns

[`GroupCallParticipant`](#groupcallparticipant)[]

<a id="activespeaker"></a>

##### activeSpeaker

###### Get Signature

```ts
get activeSpeaker(): GroupCallParticipant | undefined;
```

Who speaks now, or spoke last. Not the user.

###### Returns

[`GroupCallParticipant`](#groupcallparticipant) \| `undefined`

<a id="pinned"></a>

##### pinned

###### Get Signature

```ts
get pinned(): Readonly<Pin> | undefined;
```

What the user pinned. Only for them; the others do not notice.

###### Returns

`Readonly`\<[`Pin`](#pin)\> \| `undefined`

<a id="ishost"></a>

##### isHost

###### Get Signature

```ts
get isHost(): boolean;
```

Whether the user may use `mute()`, `remove()`, `lock()` and `endForEveryone()`.

###### Returns

`boolean`

<a id="islocked"></a>

##### isLocked

###### Get Signature

```ts
get isLocked(): boolean;
```

While a call is locked, only hosts can join.

###### Returns

`boolean`

<a id="isguest"></a>

##### isGuest

###### Get Signature

```ts
get isGuest(): boolean;
```

Whether the user joined with a link, and is not in the group.

###### Returns

`boolean`

<a id="waitingguests"></a>

##### waitingGuests

###### Get Signature

```ts
get waitingGuests(): readonly WaitingGuest[];
```

Those who ask to come in, the first one first. Empty if the user is not a host.

###### Returns

readonly [`WaitingGuest`](#waitingguest)[]

<a id="mayrecord"></a>

##### mayRecord

###### Get Signature

```ts
get mayRecord(): boolean;
```

Whether `startRecording()` works for the user. Hosts always can.

###### Returns

`boolean`

<a id="recordedby"></a>

##### recordedBy

###### Get Signature

```ts
get recordedBy(): string[];
```

The user IDs of those who record the call, also the user. **Show it to the user** as long as
it is not empty. Someone with other software can record without being listed here.

###### Returns

`string`[]

<a id="raisedhands"></a>

##### raisedHands

###### Get Signature

```ts
get raisedHands(): string[];
```

The user IDs of those who want to say something, the first one first. Also the user.

###### Returns

`string`[]

#### Methods

<a id="pin-1"></a>

##### pin()

```ts
pin(pin): void;
```

Keep showing someone's camera or screen, in high quality. `undefined` unpins.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `pin` | [`Pin`](#pin) \| `undefined` |

###### Returns

`void`

<a id="setquality"></a>

##### setQuality()

```ts
setQuality(
   userId, 
   source, 
   quality
): void;
```

Say how large the app shows someone's video, so that no more than needed is downloaded:
`high`, `low`, or `off` if it is not visible. What is pinned is always `high`. Default: `high`.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `source` | [`VideoSource`](#videosource) |
| `quality` | [`VideoQuality`](#videoquality) |

###### Returns

`void`

<a id="mute"></a>

##### mute()

```ts
mute(userId, source?): Promise<void>;
```

Turn off someone's microphone, camera or screen, as a host. They can turn it on again;
nobody can do that for them. Like the other controls, this is done by the server, and
rejects if the user is not a host.

###### Parameters

| Parameter | Type | Default value |
| ------ | ------ | ------ |
| `userId` | `string` | `undefined` |
| `source?` | `"microphone"` \| `"camera"` \| `"screen"` | `"microphone"` |

###### Returns

`Promise`\<`void`\>

<a id="muteeveryone"></a>

##### muteEveryone()

```ts
muteEveryone(): Promise<void>;
```

Mute everyone who is not a host.

###### Returns

`Promise`\<`void`\>

<a id="remove"></a>

##### remove()

```ts
remove(userId): Promise<void>;
```

Put someone out. They cannot come back until the call is over.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<`void`\>

<a id="admit"></a>

##### admit()

```ts
admit(userId): Promise<void>;
```

Let someone in who is waiting, as a host.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<`void`\>

<a id="refuse"></a>

##### refuse()

```ts
refuse(userId): Promise<void>;
```

Do not let someone in. They cannot ask again until the call is over.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`Promise`\<`void`\>

<a id="lock"></a>

##### lock()

```ts
lock(isLocked?): Promise<void>;
```

Let nobody else in, except hosts. Or open the call again, with `false`.

###### Parameters

| Parameter | Type | Default value |
| ------ | ------ | ------ |
| `isLocked?` | `boolean` | `true` |

###### Returns

`Promise`\<`void`\>

<a id="allowrecording"></a>

##### allowRecording()

```ts
allowRecording(isAllowed): Promise<void>;
```

Whether everyone may record, or only hosts. Recordings of others that run are stopped.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `isAllowed` | `boolean` |

###### Returns

`Promise`\<`void`\>

<a id="startrecording"></a>

##### startRecording()

```ts
startRecording(options): Promise<Recording>;
```

Record the call on this device: everyone's sound, cameras and a shared screen, as one video.
The others are told before it starts. Call it after a click, or the browser refuses.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options` | [`RecordingOptions`](#recordingoptions) |

###### Returns

`Promise`\<[`Recording`](#recording)\>

<a id="endforeveryone"></a>

##### endForEveryone()

```ts
endForEveryone(): Promise<void>;
```

###### Returns

`Promise`\<`void`\>

<a id="raisehand"></a>

##### raiseHand()

```ts
raiseHand(): void;
```

###### Returns

`void`

<a id="lowerhand"></a>

##### lowerHand()

```ts
lowerHand(): void;
```

###### Returns

`void`

<a id="react"></a>

##### react()

```ts
react(emoji): boolean;
```

Show an emoji to everyone for a moment. Returns false if it came too soon after another.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `emoji` | `string` |

###### Returns

`boolean`

<a id="leave-1"></a>

##### leave()

```ts
leave(): void;
```

###### Returns

`void`

#### Properties

| Property | Modifier | Type | Description |
| ------ | ------ | ------ | ------ |
| <a id="screen-1"></a> `screen` | `readonly` | [`ScreenShare`](#screenshare) | Shares the user's screen, once connected. |
| <a id="polls"></a> `polls` | `readonly` | [`Polls`](#polls-1) | - |
| <a id="questions"></a> `questions` | `readonly` | [`Questions`](#questions-1) | - |
| <a id="captions-1"></a> `captions` | `readonly` | [`Captions`](#captions) | - |
| <a id="breakouts-1"></a> `breakouts` | `readonly` | [`Breakouts`](#breakouts) | Of the main call. In a breakout room there are none |
| <a id="groupid"></a> `groupId` | `readonly` | `string` | - |
| <a id="local-1"></a> `local` | `readonly` | [`LocalMedia`](#localmedia) | The user's own microphone and camera. Off until the app turns them on |

***

<a id="localmedia"></a>

### LocalMedia

The user's own microphone and camera. Works without a call, for a preview, and can then
be handed to a call, which takes care of it from there.

Events:
- `change` when something was turned on or off
- `lost` with `"microphone"` or `"camera"`, when it stopped by itself, for example because
  it was unplugged or the user took back the permission. It is then off.
- `processor-failed` with `"microphone"` or `"camera"` and an error, when the processor from
  `useProcessor()` stopped working. `whenFailed` of the processor says what happens then.

#### Extends

- `EventEmitter`

#### Accessors

<a id="ismicrophoneon"></a>

##### isMicrophoneOn

###### Get Signature

```ts
get isMicrophoneOn(): boolean;
```

Whether others can hear the user.

###### Returns

`boolean`

<a id="iscameraon"></a>

##### isCameraOn

###### Get Signature

```ts
get isCameraOn(): boolean;
```

###### Returns

`boolean`

<a id="cameratrack"></a>

##### cameraTrack

###### Get Signature

```ts
get cameraTrack(): MediaStreamTrack | undefined;
```

The user's own picture, to show it in a muted `<video>`.

###### Returns

`MediaStreamTrack` \| `undefined`

<a id="microphonetrack"></a>

##### microphoneTrack

###### Get Signature

```ts
get microphoneTrack(): MediaStreamTrack | undefined;
```

###### Returns

`MediaStreamTrack` \| `undefined`

#### Constructors

<a id="constructor-2"></a>

##### Constructor

```ts
new LocalMedia(options?): LocalMedia;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options?` | `EventEmitterOptions` |

###### Returns

[`LocalMedia`](#localmedia)

###### Inherited from

`EventEmitter.constructor`

#### Methods

<a id="useprocessor"></a>

##### useProcessor()

```ts
useProcessor(source, processor): Promise<void>;
```

Change the sound or picture before it is sent, for example with `NoiseRemoval` or
`BackgroundEffect` from `chatly-sdk/calls/effects`. Works also while the device is on.
`undefined` sends it as it is again. Rejects if the processor does not start, and then
nothing changes.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `source` | [`LocalSource`](#localsource) |
| `processor` | [`TrackProcessor`](#trackprocessor) \| `undefined` |

###### Returns

`Promise`\<`void`\>

<a id="turnonmicrophone"></a>

##### turnOnMicrophone()

```ts
turnOnMicrophone(): Promise<void>;
```

Turn the microphone on, or unmute it. Throws a `MediaError` if that is not possible.

###### Returns

`Promise`\<`void`\>

<a id="usemicrophone"></a>

##### useMicrophone()

```ts
useMicrophone(options): Promise<void>;
```

Choose a microphone. If it is on, switches at once, and stays muted if it was. If not,
the choice is for the next time. If the new one does not work, the old one stays on.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options` | `MediaTrackConstraints` |

###### Returns

`Promise`\<`void`\>

<a id="mute-1"></a>

##### mute()

```ts
mute(): Promise<void>;
```

Mute. The microphone stays open, so that turning it on again is instant and the browser
does not ask again. Only silence is sent.

###### Returns

`Promise`\<`void`\>

<a id="turnoncamera"></a>

##### turnOnCamera()

```ts
turnOnCamera(): Promise<void>;
```

Turn the camera on. Throws a `MediaError` if that is not possible.

###### Returns

`Promise`\<`void`\>

<a id="usecamera"></a>

##### useCamera()

```ts
useCamera(options): Promise<void>;
```

Choose a camera, like `useMicrophone()`.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options` | `MediaTrackConstraints` |

###### Returns

`Promise`\<`void`\>

<a id="turnoffcamera"></a>

##### turnOffCamera()

```ts
turnOffCamera(): Promise<void>;
```

Turn the camera off, and its light too.

###### Returns

`Promise`\<`void`\>

<a id="stop-3"></a>

##### stop()

```ts
stop(): void;
```

Release the microphone and camera for good. A call does this when it ends.

###### Returns

`void`

***

<a id="mediaerror"></a>

### MediaError

The camera, microphone or screen cannot be used. `reason` says what to tell the user.

#### Extends

- [`SDKError`](../chatly-sdk.md#sdkerror)

#### Constructors

<a id="constructor-3"></a>

##### Constructor

```ts
new MediaError(message, reason): MediaError;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `message` | `string` |
| `reason` | [`MediaErrorReason`](#mediaerrorreason) |

###### Returns

[`MediaError`](#mediaerror)

###### Overrides

[`SDKError`](../chatly-sdk.md#sdkerror).[`constructor`](../chatly-sdk.md#constructor-12)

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

###### Inherited from

[`SDKError`](../chatly-sdk.md#sdkerror).[`toJSON`](../chatly-sdk.md#tojson)

#### Properties

| Property | Modifier | Type | Default value | Inherited from |
| ------ | ------ | ------ | ------ | ------ |
| <a id="reason"></a> `reason` | `readonly` | [`MediaErrorReason`](#mediaerrorreason) | `undefined` | - |
| <a id="code"></a> `code` | `public readonly` | `string` | `undefined` | [`SDKError`](../chatly-sdk.md#sdkerror).[`code`](../chatly-sdk.md#code) |
| <a id="retryable"></a> `retryable` | `public readonly` | `boolean` | `false` | [`SDKError`](../chatly-sdk.md#sdkerror).[`retryable`](../chatly-sdk.md#retryable) |
| <a id="details"></a> `details?` | `public readonly` | `Record`\<`string`, `unknown`\> | `undefined` | [`SDKError`](../chatly-sdk.md#sdkerror).[`details`](../chatly-sdk.md#details) |

***

<a id="polls-1"></a>

### Polls

The polls of a group call. They exist only as long as it goes on, and on the devices of
those who are in it. Emits `changed`.

#### Extends

- `EventEmitter`

#### Accessors

<a id="all"></a>

##### all

###### Get Signature

```ts
get all(): Poll[];
```

The oldest first.

###### Returns

[`Poll`](#poll)[]

#### Methods

<a id="create"></a>

##### create()

```ts
create(__namedParameters): string;
```

Ask everyone something. Returns the ID of the poll.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `__namedParameters` | [`NewPoll`](#newpoll) |

###### Returns

`string`

<a id="vote"></a>

##### vote()

```ts
vote(pollId, choice): void;
```

Choose one or more options, by their positions. Replaces an earlier vote, and an empty
list takes it back.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `pollId` | `string` |
| `choice` | `number` \| `number`[] |

###### Returns

`void`

<a id="close-2"></a>

##### close()

```ts
close(pollId): void;
```

Nobody can vote anymore, and everyone sees the same result. Only for the user's own polls.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `pollId` | `string` |

###### Returns

`void`

***

<a id="questions-1"></a>

### Questions

Questions of those in a group call. They exist only as long as it goes on, and on the
devices of those who are in it. Emits `changed`.

#### Extends

- `EventEmitter`

#### Accessors

<a id="all-1"></a>

##### all

###### Get Signature

```ts
get all(): Question[];
```

Open questions first, then those with the most votes, then the oldest.

###### Returns

[`Question`](#question)[]

#### Methods

<a id="ask"></a>

##### ask()

```ts
ask(text): string;
```

Returns the ID of the question.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `text` | `string` |

###### Returns

`string`

<a id="upvote"></a>

##### upvote()

```ts
upvote(questionId, isUpvoted?): void;
```

Say that the user wants to know this too, or not anymore.

###### Parameters

| Parameter | Type | Default value |
| ------ | ------ | ------ |
| `questionId` | `string` | `undefined` |
| `isUpvoted?` | `boolean` | `true` |

###### Returns

`void`

<a id="markanswered"></a>

##### markAnswered()

```ts
markAnswered(questionId, isAnswered?): void;
```

Everyone in the call can do this, and everyone sees who did. Only the same person can
take it back. If only hosts should, show the button to them only.

###### Parameters

| Parameter | Type | Default value |
| ------ | ------ | ------ |
| `questionId` | `string` | `undefined` |
| `isAnswered?` | `boolean` | `true` |

###### Returns

`void`

***

<a id="recording"></a>

### Recording

A recording that runs. Made by `GroupCall.startRecording()`.

#### Accessors

<a id="mimetype"></a>

##### mimeType

###### Get Signature

```ts
get mimeType(): string;
```

For the file. A `.webm` file, or `.mp4` in browsers that cannot make one.

###### Returns

`string`

<a id="isrunning"></a>

##### isRunning

###### Get Signature

```ts
get isRunning(): boolean;
```

###### Returns

`boolean`

#### Methods

<a id="stop-4"></a>

##### stop()

```ts
stop(): Promise<RecordingEnd>;
```

Resolves once everything is written.

###### Returns

`Promise`\<[`RecordingEnd`](#recordingend)\>

#### Properties

| Property | Modifier | Type | Description |
| ------ | ------ | ------ | ------ |
| <a id="startedat"></a> `startedAt` | `public` | `number` | When the first picture was recorded, or was meant to |
| <a id="finished"></a> `finished` | `readonly` | `Promise`\<[`RecordingEnd`](#recordingend)\> | Resolves once everything is written, however it ended. Never rejects |

***

<a id="recordingfile"></a>

### RecordingFile

A file in the private storage that the browser keeps for the page, so that a long recording
does not fill the memory. **Not encrypted**: whoever can use the browser profile can read it,
so remove it once it is saved elsewhere.

#### Implements

- [`RecordingTarget`](#recordingtarget)

#### Methods

<a id="create-1"></a>

##### create()

```ts
static create(): Promise<RecordingFile>;
```

###### Returns

`Promise`\<[`RecordingFile`](#recordingfile)\>

<a id="removeall"></a>

##### removeAll()

```ts
static removeAll(): Promise<void>;
```

Remove what was left over, for example because the page was closed. Not while one runs.

###### Returns

`Promise`\<`void`\>

<a id="write-1"></a>

##### write()

```ts
write(piece): Promise<void>;
```

The next piece. The one after it comes when this is done

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `piece` | `Blob` |

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`RecordingTarget`](#recordingtarget).[`write`](#write)

<a id="close-4"></a>

##### close()

```ts
close(): Promise<void>;
```

There is no more. Also called if the recording failed

###### Returns

`Promise`\<`void`\>

###### Implementation of

[`RecordingTarget`](#recordingtarget).[`close`](#close-3)

<a id="file"></a>

##### file()

```ts
file(name, mimeType): Promise<File>;
```

The recording, once it is over. It is not loaded into the memory.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `name` | `string` |
| `mimeType` | `string` |

###### Returns

`Promise`\<`File`\>

<a id="remove-1"></a>

##### remove()

```ts
remove(): Promise<void>;
```

###### Returns

`Promise`\<`void`\>

***

<a id="screenshare"></a>

### ScreenShare

Shares a screen, window or tab, next to the camera. The browser lets the user choose.

Emits `change` when it starts and stops, also when the user stops it with the button of
the browser.

#### Extends

- `EventEmitter`

#### Accessors

<a id="ison-1"></a>

##### isOn

###### Get Signature

```ts
get isOn(): boolean;
```

###### Returns

`boolean`

<a id="hasaudio"></a>

##### hasAudio

###### Get Signature

```ts
get hasAudio(): boolean;
```

Whether sound is shared too.

###### Returns

`boolean`

<a id="localstream"></a>

##### localStream

###### Get Signature

```ts
get localStream(): MediaStream | undefined;
```

What is shared, for a preview. Mute it, or it echoes.

###### Returns

`MediaStream` \| `undefined`

#### Constructors

<a id="constructor-4"></a>

##### Constructor

```ts
new ScreenShare(options?): ScreenShare;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options?` | `EventEmitterOptions` |

###### Returns

[`ScreenShare`](#screenshare)

###### Inherited from

`EventEmitter.constructor`

#### Methods

<a id="start-3"></a>

##### start()

```ts
start(__namedParameters?): Promise<void>;
```

Ask the user what to share. Browsers allow this only right after a click. Throws a
`MediaError` with the reason `cancelled` if the user changes their mind.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `__namedParameters?` | [`ScreenShareOptions`](#screenshareoptions) |

###### Returns

`Promise`\<`void`\>

<a id="stop-5"></a>

##### stop()

```ts
stop(): Promise<void>;
```

Does nothing if nothing is shared.

###### Returns

`Promise`\<`void`\>

## Interfaces

<a id="breakoutroom"></a>

### BreakoutRoom

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-id"></a> `id` | `string` | - |
| <a id="property-name"></a> `name` | `string` | - |
| <a id="property-userids"></a> `userIds` | `string`[] | Who belongs there. They may not have gone there yet |

***

<a id="announcement"></a>

### Announcement

What a host says to everyone, in all rooms.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-userid"></a> `userId` | `string` | Who sent it. Show their name: devices do not know who the other hosts are |
| <a id="property-text"></a> `text` | `string` | - |

***

<a id="callmanageroptions"></a>

### CallManagerOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-allowcall"></a> `allowCall?` | (`contactId`) => `boolean` \| `Promise`\<`boolean`\> | Whether a contact may call this user. If not, the call is ignored, and the caller hears nothing. Default: everyone whom the server lets through may. |
| <a id="property-ringtimeout"></a> `ringTimeout?` | `number` | How long to call before giving up, in ms. Default: 45 seconds. |
| <a id="property-iceservers"></a> `iceServers?` | \| `RTCIceServer`[] \| (() => `RTCIceServer`[] \| `Promise`\<`RTCIceServer`[]\>) | STUN and TURN servers, or a function that is asked for every call, such as `serverIceServers(transport)`. Without them, calls work only in the same network. |
| <a id="property-relayonly"></a> `relayOnly?` | `boolean` | Send everything through a TURN server, so that the other person does not see this user's IP address. Calls fail if there is none. Default: false. |
| <a id="property-mediaserver"></a> `mediaServer?` | [`MediaServer`](#mediaserver) | The media server for group calls, such as `new LiveKitMediaServer()`. |
| <a id="property-groupcalls"></a> `groupCalls?` | [`GroupCallDirectory`](../chatly-sdk.md#groupcalldirectory) | Asks your server about group calls, such as `serverGroupCalls(transport)`. |

***

<a id="calloptions"></a>

### CallOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-video"></a> `video?` | `boolean` | Tell the contact that this is a video call. Does not turn the camera on. Default: false |
| <a id="property-local"></a> `local?` | [`LocalMedia`](#localmedia) | Go on with the microphone and camera of a preview |

***

<a id="linkoptions"></a>

### LinkOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-name-1"></a> `name` | `string` | What the others see. Up to 80 characters |
| <a id="property-local-1"></a> `local?` | [`LocalMedia`](#localmedia) | Go on with the microphone and camera of a preview |
| <a id="property-signal"></a> `signal?` | `AbortSignal` | Stops asking |
| <a id="property-onstatus"></a> `onStatus?` | (`status`) => `void` | `not-started` while nobody is in the call, then `waiting` until a host decides |

***

<a id="missedcall"></a>

### MissedCall

A call that came while the user could not answer it.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-callid"></a> `callId` | `string` | The same in every tab, so that an app can store it once |
| <a id="property-contactid"></a> `contactId` | `string` | - |
| <a id="property-video-1"></a> `video` | `boolean` | - |

***

<a id="caption"></a>

### Caption

What someone says, as text.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-id-1"></a> `id` | `string` | The same while the text of one sentence grows and changes. Replace what you showed for it |
| <a id="property-userid-1"></a> `userId` | `string` | Also the user themselves |
| <a id="property-text-1"></a> `text` | `string` | - |
| <a id="property-isfinal"></a> `isFinal` | `boolean` | Whether this text stays as it is |

***

<a id="captioner"></a>

### Captioner

Turns the speech of the user into text. `BrowserCaptions` does it on the device, and an app
can bring its own. A service on the internet hears everything that the user says.

#### Methods

<a id="start-1"></a>

##### start()

```ts
start(track, handlers): void | Promise<void>;
```

Listen to `track`, until `stop()`. Call `caption` with the text of the current sentence as
often as it changes, and once with `isFinal`. Call `failed` if it does not work anymore.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `track` | `MediaStreamTrack` |
| `handlers` | \{ `caption`(`text`, `isFinal`): `void`; `failed`(`error`): `void`; \} |
| `handlers.caption` | (`text`, `isFinal`) => `void` |
| `handlers.failed` | (`error`) => `void` |

###### Returns

`void` \| `Promise`\<`void`\>

<a id="stop-1"></a>

##### stop()

```ts
stop(): void;
```

###### Returns

`void`

***

<a id="mediastate"></a>

### MediaState

What someone can send in a call.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-microphone"></a> `microphone` | `boolean` | - |
| <a id="property-camera"></a> `camera` | `boolean` | - |
| <a id="property-screen"></a> `screen` | `boolean` | - |
| <a id="property-screenaudio"></a> `screenAudio` | `boolean` | Sound of the shared screen |

***

<a id="remotestreams-1"></a>

### RemoteStreams

What the other person sends. Each stream stays the same for the whole call.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-microphone-1"></a> `microphone` | `MediaStream` | - |
| <a id="property-camera-1"></a> `camera` | `MediaStream` | - |
| <a id="property-screen-1"></a> `screen` | `MediaStream` | Picture and sound of a shared screen |

***

<a id="groupcallparticipant"></a>

### GroupCallParticipant

Someone else in a group call. The same object for as long as they are in it.

#### Properties

| Property | Modifier | Type | Description |
| ------ | ------ | ------ | ------ |
| <a id="property-userid-2"></a> `userId` | `readonly` | `string` | - |
| <a id="property-isguest"></a> `isGuest` | `readonly` | `boolean` | Not in the group: a host let them in. Show it, together with the name |
| <a id="property-name-2"></a> `name` | `readonly` | `string` \| `undefined` | Of guests, and what they call themselves. If the user is a guest, of everyone. |
| <a id="property-streams"></a> `streams` | `readonly` | [`RemoteStreams`](#remotestreams-1) | What they send. The streams stay the same |
| <a id="property-media"></a> `media` | `readonly` | `Readonly`\<[`MediaState`](#mediastate)\> | What they have turned on. Said by the media server, which could be wrong |
| <a id="property-haskey"></a> `hasKey` | `readonly` | `boolean` | Whether their key arrived. Until then they are silent and black |
| <a id="property-isspeaking"></a> `isSpeaking` | `readonly` | `boolean` | Said by the media server, which hears how loud someone is, but not what they say |
| <a id="property-connection"></a> `connection` | `readonly` | [`ConnectionQuality`](#connectionquality) | - |
| <a id="property-ishandraised"></a> `isHandRaised` | `readonly` | `boolean` | - |

***

<a id="reaction"></a>

### Reaction

An emoji to show for a moment.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-userid-3"></a> `userId` | `string` | Also the user themselves |
| <a id="property-emoji"></a> `emoji` | `string` | - |

***

<a id="waitingguest"></a>

### WaitingGuest

Someone with a link who asks to come in.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-userid-4"></a> `userId` | `string` | - |
| <a id="property-name-3"></a> `name` | `string` | What they call themselves. It can be anything, also the name of someone else |

***

<a id="pin"></a>

### Pin

Something to show large, whoever speaks.

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-userid-5"></a> `userId` | `string` |
| <a id="property-source"></a> `source` | [`VideoSource`](#videosource) |

***

<a id="groupcallinfo"></a>

### GroupCallInfo

The call of a group, which can go on without the user.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-groupid"></a> `groupId` | `string` | - |
| <a id="property-participants"></a> `participants` | `string`[] | User IDs of the members in it. Empty when it is over |

***

<a id="devices"></a>

### Devices

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-microphones"></a> `microphones` | `MediaDeviceInfo`[] | - |
| <a id="property-cameras"></a> `cameras` | `MediaDeviceInfo`[] | - |
| <a id="property-speakers"></a> `speakers` | `MediaDeviceInfo`[] | Empty where the browser does not let pages choose, such as in Safari |

***

<a id="mediaserver"></a>

### MediaServer

A media server passes on the sound and pictures of a group call, so that nobody has to
send them to everyone. It must not be trusted: it never gets the keys, and what it says
about participants can be wrong.

`LiveKitMediaServer` from `chatly-sdk/calls/livekit` is one. Implement this to use another.

#### Methods

<a id="issupported"></a>

##### isSupported()

```ts
isSupported(): boolean;
```

Whether this browser can encrypt media end-to-end. If not, joining fails.

###### Returns

`boolean`

<a id="join"></a>

##### join()

```ts
join(options): Promise<MediaRoom>;
```

Connect to a room. Rejects if that is not possible.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `options` | [`JoinRoomOptions`](#joinroomoptions) |

###### Returns

`Promise`\<[`MediaRoom`](#mediaroom)\>

***

<a id="roomaccess"></a>

### RoomAccess

What the chat server gives a member who wants to join.

#### Extended by

- [`JoinRoomOptions`](#joinroomoptions)

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-url"></a> `url` | `string` |
| <a id="property-token"></a> `token` | `string` |

***

<a id="joinroomoptions"></a>

### JoinRoomOptions

What the chat server gives a member who wants to join.

#### Extends

- [`RoomAccess`](#roomaccess)

#### Properties

| Property | Type | Description | Inherited from |
| ------ | ------ | ------ | ------ |
| <a id="property-url-1"></a> `url` | `string` | - | [`RoomAccess`](#roomaccess).[`url`](#property-url) |
| <a id="property-token-1"></a> `token` | `string` | - | [`RoomAccess`](#roomaccess).[`token`](#property-token) |
| <a id="property-userid-6"></a> `userId` | `string` | The user who joins | - |
| <a id="property-iceservers-1"></a> `iceServers` | `RTCIceServer`[] | - | - |
| <a id="property-relayonly-1"></a> `relayOnly` | `boolean` | - | - |
| <a id="property-handlers"></a> `handlers` | [`MediaRoomHandlers`](#mediaroomhandlers) | - | - |

***

<a id="remotemedia-1"></a>

### RemoteMedia

What someone in the room sends.

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-state"></a> `state` | [`MediaState`](#mediastate) | - |
| <a id="property-tracks"></a> `tracks` | `Partial`\<`Record`\<[`MediaSource`](#mediasource), `MediaStreamTrack`\>\> | Their tracks, already decrypted. Silent or black until their key is known |

***

<a id="mediaroomhandlers"></a>

### MediaRoomHandlers

#### Methods

<a id="joined"></a>

##### joined()

```ts
joined(userId): void;
```

Also called for those who were there before

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`void`

<a id="left"></a>

##### left()

```ts
left(userId): void;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |

###### Returns

`void`

<a id="media"></a>

##### media()

```ts
media(userId, media): void;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `media` | [`RemoteMedia`](#remotemedia-1) |

###### Returns

`void`

<a id="connected"></a>

##### connected()

```ts
connected(isConnected): void;
```

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `isConnected` | `boolean` |

###### Returns

`void`

<a id="speaking"></a>

##### speaking()

```ts
speaking(userIds): void;
```

Who is speaking now, the loudest first. Can contain the user

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userIds` | `string`[] |

###### Returns

`void`

<a id="data"></a>

##### data()

```ts
data(userId, data): void;
```

Someone sent this with `sendData()`, says the media server. It is encrypted

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `data` | `Uint8Array` |

###### Returns

`void`

<a id="connection"></a>

##### connection()

```ts
connection(userId, quality): void;
```

How well someone is connected, or the user

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `quality` | [`ConnectionQuality`](#connectionquality) |

###### Returns

`void`

<a id="muted"></a>

##### muted()

```ts
muted(source): void;
```

The server stopped something that the user sent, because a host wanted it. The server must
have no way to turn something on

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `source` | keyof [`MediaState`](#mediastate) |

###### Returns

`void`

<a id="note"></a>

##### note()

```ts
note(note): void;
```

What the chat server saved with the room. Everyone in it gets the same

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `note` | `string` |

###### Returns

`void`

<a id="ended"></a>

##### ended()

```ts
ended(reason): void;
```

Not called after `leave()`

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `reason` | [`RoomEndReason`](#roomendreason) |

###### Returns

`void`

***

<a id="mediaroom"></a>

### MediaRoom

#### Methods

<a id="settrack"></a>

##### setTrack()

```ts
setTrack(source, track): Promise<void>;
```

Send a track, or stop with `null`. Called again with the same track when it was muted
or unmuted. Must not stop the track itself, and must not send before there is a key.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `source` | keyof [`MediaState`](#mediastate) |
| `track` | `MediaStreamTrack` \| `null` |

###### Returns

`Promise`\<`void`\>

<a id="setkey"></a>

##### setKey()

```ts
setKey(
   userId, 
   index, 
   key
): Promise<void>;
```

Set the key of a person, which is 32 random bytes. The user's own key is used for
sending from then on. Keys of others are kept by `index`, from 0 to `KEY_SLOTS - 1`.

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `index` | `number` |
| `key` | `Uint8Array` |

###### Returns

`Promise`\<`void`\>

<a id="setquality-1"></a>

##### setQuality()

```ts
setQuality(
   userId, 
   source, 
   quality
): void;
```

Say how well a video is needed. Holds for videos that start later too. Default: `high`

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `userId` | `string` |
| `source` | [`VideoSource`](#videosource) |
| `quality` | [`VideoQuality`](#videoquality) |

###### Returns

`void`

<a id="senddata"></a>

##### sendData()

```ts
sendData(data): Promise<void>;
```

Send something small to everyone in the room, reliably. It is encrypted already

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `data` | `Uint8Array` |

###### Returns

`Promise`\<`void`\>

<a id="leave-2"></a>

##### leave()

```ts
leave(): Promise<void>;
```

###### Returns

`Promise`\<`void`\>

***

<a id="poll"></a>

### Poll

#### Properties

| Property | Modifier | Type | Description |
| ------ | ------ | ------ | ------ |
| <a id="property-id-2"></a> `id` | `readonly` | `string` | - |
| <a id="property-userid-7"></a> `userId` | `readonly` | `string` | Who asks |
| <a id="property-question"></a> `question` | `readonly` | `string` | - |
| <a id="property-options"></a> `options` | `readonly` | readonly `string`[] | - |
| <a id="property-ismultiple"></a> `isMultiple` | `readonly` | `boolean` | Whether one person can choose several options |
| <a id="property-isclosed"></a> `isClosed` | `readonly` | `boolean` | - |
| <a id="property-counts"></a> `counts` | `readonly` | readonly `number`[] | How many people chose each option, in the order of `options` |
| <a id="property-ownvote"></a> `ownVote` | `readonly` | readonly `number`[] | What the user chose, as positions in `options`. Empty if they did not vote |

***

<a id="newpoll"></a>

### NewPoll

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-question-1"></a> `question` | `string` | - |
| <a id="property-options-1"></a> `options` | `string`[] | From 2 to 10 |
| <a id="property-ismultiple-1"></a> `isMultiple?` | `boolean` | - |

***

<a id="question"></a>

### Question

#### Properties

| Property | Modifier | Type | Description |
| ------ | ------ | ------ | ------ |
| <a id="property-id-3"></a> `id` | `readonly` | `string` | - |
| <a id="property-userid-8"></a> `userId` | `readonly` | `string` | Who asks |
| <a id="property-text-2"></a> `text` | `readonly` | `string` | - |
| <a id="property-upvotes"></a> `upvotes` | `readonly` | `number` | How many people want to know this too |
| <a id="property-isupvoted"></a> `isUpvoted` | `readonly` | `boolean` | Whether the user is one of them |
| <a id="property-answeredby"></a> `answeredBy` | `readonly` | `string` \| `undefined` | Who said that it was answered |

***

<a id="recordingoptions"></a>

### RecordingOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-to"></a> `to` | [`RecordingTarget`](#recordingtarget) | Where to write it, for example a `RecordingFile` |
| <a id="property-video-2"></a> `video?` | `boolean` | `false` records only the sound. Default: true |
| <a id="property-nameof"></a> `nameOf?` | (`userId`) => `string` \| `undefined` | What to write below someone's picture. Default: the name of guests, and nothing for others |

***

<a id="recordingend"></a>

### RecordingEnd

- `stopped`: with `stop()`
- `forbidden`: a host does not allow it anymore
- `call-ended`: the call ended, or the user left
- `failed`: see `error`. What was written until then can usually be played

#### Properties

| Property | Type |
| ------ | ------ |
| <a id="property-reason"></a> `reason` | `"failed"` \| `"stopped"` \| `"forbidden"` \| `"call-ended"` |
| <a id="property-error"></a> `error?` | `Error` |

***

<a id="recordingtarget"></a>

### RecordingTarget

Where a recording goes, piece by piece. A `FileSystemWritableFileStream` is one.

#### Methods

<a id="write"></a>

##### write()

```ts
write(piece): unknown;
```

The next piece. The one after it comes when this is done

###### Parameters

| Parameter | Type |
| ------ | ------ |
| `piece` | `Blob` |

###### Returns

`unknown`

<a id="close-3"></a>

##### close()?

```ts
close?(): unknown;
```

There is no more. Also called if the recording failed

###### Returns

`unknown`

***

<a id="screenshareoptions"></a>

### ScreenShareOptions

#### Properties

| Property | Type | Description |
| ------ | ------ | ------ |
| <a id="property-audio"></a> `audio?` | `boolean` | Also share sound. Works in Chrome and Edge on computers, mostly for tabs. Elsewhere only the picture is shared; `hasAudio` says which it was. Default: true. |
| <a id="property-content"></a> `content?` | `"detail"` \| `"motion"` | `detail` keeps text sharp, and shows fewer pictures per second if the connection is slow. `motion` is for videos, and does the opposite. Default: `detail`. |

***

<a id="trackprocessor"></a>

### TrackProcessor

Changes the sound of the microphone or the picture of the camera before it is sent. Two are
in `chatly-sdk/calls/effects`, and an app can bring its own. One instance is for one
`LocalMedia`.

#### Methods

<a id="start-4"></a>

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

<a id="stop-6"></a>

##### stop()

```ts
stop(): void;
```

The device was turned off. It can be started again afterwards.

###### Returns

`void`

#### Properties

| Property | Modifier | Type | Description |
| ------ | ------ | ------ | ------ |
| <a id="property-whenfailed"></a> `whenFailed` | `readonly` | `"continue"` \| `"turn-off"` | What happens if it cannot start, or fails later: - `continue`: the sound or picture is sent as it is - `turn-off`: nothing is sent anymore. For processors that hide something |

## Type Aliases

<a id="captionsavailability"></a>

### CaptionsAvailability

```ts
type CaptionsAvailability = "available" | "downloadable" | "downloading" | "unavailable";
```

- `available`: works
- `downloadable`: after `install()`
- `downloading`: soon
- `unavailable`: this browser cannot do it on the device, or not in this language

***

<a id="callstate"></a>

### CallState

```ts
type CallState = 
  | "calling"
  | "ringing"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "ended";
```

- `calling`: the invite is on its way
- `ringing`: the other person's device rings, or this one
- `connecting`: accepted, and being connected
- `connected`: both can hear and see each other
- `reconnecting`: the connection was lost, and is being restored
- `ended`: over, see `endReason`

***

<a id="callendreason"></a>

### CallEndReason

```ts
type CallEndReason = 
  | "hung-up"
  | "cancelled"
  | "declined"
  | "busy"
  | "no-answer"
  | "answered-elsewhere"
  | "failed";
```

- `hung-up`: one of the two ended a call that was accepted
- `cancelled`: the caller gave up before it was accepted
- `declined`, `busy`: by the person who was called
- `no-answer`: nobody answered in time
- `answered-elsewhere`: accepted or declined in another tab of this user
- `failed`: the call could not be set up, for example because the connection was lost

***

<a id="mediasource"></a>

### MediaSource

```ts
type MediaSource = keyof MediaState;
```

***

<a id="groupcallstate"></a>

### GroupCallState

```ts
type GroupCallState = "connecting" | "connected" | "reconnecting" | "ended";
```

***

<a id="groupcallendreason"></a>

### GroupCallEndReason

```ts
type GroupCallEndReason = "left" | RoomEndReason;
```

- `left`: the user left
- `replaced`: the user joined from another tab
- `removed`: a host put the user out, or they are not a member anymore
- `closed`: a host ended the call for everyone
- `failed`: the connection was lost and could not be restored

***

<a id="localsource"></a>

### LocalSource

```ts
type LocalSource = "microphone" | "camera";
```

***

<a id="deviceoptions"></a>

### DeviceOptions

```ts
type DeviceOptions = MediaTrackConstraints;
```

`deviceId` is one from `listDevices()`; other constraints are passed to the browser.

***

<a id="mediaerrorreason"></a>

### MediaErrorReason

```ts
type MediaErrorReason = 
  | "permission-denied"
  | "not-found"
  | "in-use"
  | "cancelled"
  | "not-supported"
  | "too-slow";
```

- `permission-denied`: the user or the browser's settings refused it
- `not-found`: there is no such device, or it was unplugged
- `in-use`: another program uses it, or it does not work
- `cancelled`: the user closed the dialog to choose a screen
- `not-supported`: this browser cannot do it, or the page is not served over HTTPS
- `too-slow`: an effect needs a faster device

***

<a id="connectionquality"></a>

### ConnectionQuality

```ts
type ConnectionQuality = "good" | "poor" | "lost";
```

`lost` is while someone is being connected again.

***

<a id="videoquality"></a>

### VideoQuality

```ts
type VideoQuality = "high" | "low" | "off";
```

How well a video is needed: `high` for one that fills the screen, `low` for a small one,
and `off` for one that nobody looks at, which is then not downloaded.

***

<a id="videosource"></a>

### VideoSource

```ts
type VideoSource = "camera" | "screen";
```

***

<a id="roomendreason"></a>

### RoomEndReason

```ts
type RoomEndReason = "replaced" | "removed" | "closed" | "failed";
```

- `replaced`: the user joined from another tab or device
 - `removed`: the server put the user out
 - `closed`: the call was ended for everyone
 - `failed`: the connection was lost and could not be restored

## Functions

<a id="listdevices"></a>

### listDevices()

```ts
function listDevices(): Promise<Devices>;
```

The devices of this computer. Before the user allowed a camera or microphone, browsers
leave out the names, so ask again afterwards.

Browsers can wait with the answer until the user looks at the page.

#### Returns

`Promise`\<[`Devices`](#devices)\>

***

<a id="ondeviceschanged"></a>

### onDevicesChanged()

```ts
function onDevicesChanged(listener): () => void;
```

Calls the listener when a device is plugged in or out. Returns a function that stops it.

#### Parameters

| Parameter | Type |
| ------ | ------ |
| `listener` | () => `void` |

#### Returns

() => `void`

***

<a id="cansharescreen"></a>

### canShareScreen()

```ts
function canShareScreen(): boolean;
```

Whether this browser can share a screen. Phones cannot, but can watch one.

#### Returns

`boolean`

## Variables

<a id="key_slots"></a>

### KEY\_SLOTS

```ts
const KEY_SLOTS: 16 = 16;
```

How many keys of one person can be known at a time.
