# Calls

Audio and video calls with screen sharing, between two people or in a group, for Chrome and Firefox.

> [!WARNING]
> Calls are **experimental**. The API can change in a minor version, and no independent third party has audited them. What they protect, and what others can still see, is in [SECURITY.md](../SECURITY.md#calls-experimental).

## Set up

Create one `CallManager` after `setCurrentUser()`:

```typescript
import { serverIceServers } from 'chatly-sdk';
import { CallManager } from 'chatly-sdk/calls';

const calls = new CallManager(sdk, {
  iceServers: serverIceServers(transport), // Asks your server for STUN and TURN servers
  allowCall: (contactId) => !blocked.has(contactId),
});
```

The page must be served over HTTPS, or from `localhost`. For calls between different networks you need a TURN server, see [the server guide](./server.md#calls).

| Option | Purpose | Default |
|---|---|---|
| `iceServers` | STUN and TURN servers, or a function that returns them | None: calls work only in one network |
| `relayOnly` | Send everything through TURN, so that the other person does not see the user's IP address. Without a TURN server, calls fail | `false` |
| `allowCall(contactId)` | Whether someone may call. If not, the caller hears nothing and gives up | Everyone may |
| `ringTimeout` | How long to call, in ms | 45 seconds |
| `mediaServer`, `groupCalls` | For [group calls](#group-calls) | None: no group calls |

Before the user signs out, call `await calls.close()`.

## Make and answer calls

```typescript
const call = await calls.call(contact.id, { video: true });

calls.on('incoming', (call) => {
  showIncomingCall(call.contactId, call.video, {
    onAccept: () => call.accept(),
    onDecline: () => call.decline(),
  });
});
calls.on('missed', ({ callId, contactId }) => saveMissedCall(callId, contactId));

call.on('state', (state) => {
  if (state === 'ended') showEnded(call.endReason);
});
call.end(); // Hang up, or stop calling
```

- `state` goes from `calling` to `ringing`, `connecting`, `connected`, and `ended`. It is `reconnecting` while a lost connection is being restored, for up to 30 seconds.
- `endReason` is `hung-up`, `cancelled`, `declined`, `busy`, `no-answer`, `answered-elsewhere` or `failed`.
- A user can be in one call at a time. Others who call hear that the user is busy.
- **With several tabs open**, a call rings in all of them, and `missed` comes in all of them too. Store missed calls by `callId`, so that each counts once.
- A call never rings after the caller gave up, even if the user was offline. It is missed instead.

## Show the other person

The streams exist once the call was accepted, and stay the same until it ends:

```typescript
call.on('state', () => {
  if (!call.remoteStreams) return;
  cameraElement.srcObject = call.remoteStreams.camera; // <video autoplay playsinline>
  screenElement.srcObject = call.remoteStreams.screen; // <video autoplay playsinline>, has sound
  soundElement.srcObject = call.remoteStreams.microphone; // <audio autoplay>
});
call.on('remote-media', ({ microphone, camera, screen }) => {
  cameraElement.hidden = !camera;
  screenElement.hidden = !screen;
  mutedIcon.hidden = microphone;
});
```

Browsers play sound only after the user clicked something on the page, which accepting a call does.

## Microphone and camera

Both are off until your app turns them on, also in a video call. They are released when the call ends.

```typescript
import { listDevices, MediaError } from 'chatly-sdk/calls';

try {
  await call.local.turnOnMicrophone();
  await call.local.turnOnCamera();
} catch (error) {
  if (error instanceof MediaError) showHint(error.reason);
}
await call.local.mute();
await call.local.turnOffCamera();

const { microphones, cameras } = await listDevices();
await call.local.useCamera({ deviceId: cameras[0]!.deviceId }); // Switches at once if it is on
call.local.on('lost', (source) => showHint(`${source} was unplugged`));
```

- `reason` is `permission-denied`, `not-found`, `in-use`, `cancelled` or `not-supported`.
- Choosing another microphone while muted does not unmute.
- To show the user's own picture, put `call.local.cameraTrack` into a `new MediaStream([track])`, in a **muted** `<video>`.

For a preview before the call, use `LocalMedia` alone, and hand it over:

```typescript
import { LocalMedia } from 'chatly-sdk/calls';

const local = new LocalMedia();
await local.turnOnCamera();
const call = await calls.call(contact.id, { video: true, local }); // Or call.accept({ local })
```

Call `local.stop()` if there is no call after all.

## Effects

Effects change the sound or picture on this device, before it is encrypted and sent. They are a separate import, so apps without them do not load them.

### Remove noise

```typescript
import { NoiseRemoval } from 'chatly-sdk/calls/effects';

await local.useProcessor('microphone', new NoiseRemoval());
await local.useMicrophone({ noiseSuppression: false }); // The browser's own is not needed then
```

It is written in Rust, and removes steady noise such as fans, traffic and the sound of a room: about 30 to 50 dB in our measurements. For flat hiss it is not reliable, with 4 to 24 dB. The sound arrives about 20 ms later. The browser's own noise suppression is weaker, needs nothing, and is on by default; `useMicrophone({ noiseSuppression: false })` turns it off.

If your Content Security Policy does not allow scripts from `blob:`, serve the file `chatly-sdk/calls/noise-worklet` yourself, and pass its address as `workletUrl`.

### Blur or replace the background

This needs a model that finds the person. Chatly does not contain one. [MediaPipe](https://ai.google.dev/edge/mediapipe/solutions/vision/image_segmenter/web_js) has a free one, `selfie_segmenter.tflite`. Serve it and the files of `@mediapipe/tasks-vision` from your own server, so that nobody else learns who makes calls:

```javascript
import { FilesetResolver, ImageSegmenter } from '@mediapipe/tasks-vision';
import { BackgroundEffect, mediaPipeSegmenter } from 'chatly-sdk/calls/effects';

const segmenter = await ImageSegmenter.createFromOptions(await FilesetResolver.forVisionTasks('/mediapipe'), {
  baseOptions: { modelAssetPath: '/selfie_segmenter.tflite', delegate: 'GPU' },
  runningMode: 'VIDEO',
  outputConfidenceMasks: true,
});
const segment = mediaPipeSegmenter(segmenter);
await local.useProcessor('camera', new BackgroundEffect({ segment })); // Or with an image: { segment, image }
await local.useProcessor('camera', undefined); // As it is again
```

**It hides the background from view, but do not rely on it for secrets.** The model makes mistakes, mostly with things next to the person, and they can be visible for a moment.

### If the device is too slow

Both notice it, and `local` emits `processor-failed` with the device and a `MediaError` whose `reason` is `too-slow`:

- Without noise removal, the call goes on with the sound as it is.
- The background effect first shows fewer pictures per second. If that is not enough, **the camera is turned off**, because showing the room unasked would be worse. Ask the user whether to go on without it.

Your own effect implements `TrackProcessor`, and says with `whenFailed` which of the two it wants.

## Share a screen

```typescript
import { canShareScreen } from 'chatly-sdk/calls';

shareButton.hidden = !canShareScreen();
shareButton.onclick = async () => {
  if (call.screen.isOn) await call.screen.stop();
  else await call.screen.start({ content: 'detail' }); // Or 'motion' for videos
};
call.screen.on('change', () => updateShareButton(call.screen.isOn));
```

- It must start right after a click, because browsers ask for one.
- The camera stays on, and both people can share at once.
- Phones cannot share a screen from a browser, but can watch one.
- Sound is shared in Chrome and Edge on computers only. `call.screen.hasAudio` says whether it is.

## Group calls

They go through a media server, [LiveKit](https://livekit.io), which cannot see or hear them. [The server guide](./server.md#group-calls) shows how to run one.

```typescript
import { serverGroupCalls, serverIceServers } from 'chatly-sdk';
import { CallManager } from 'chatly-sdk/calls';
import { LiveKitMediaServer } from 'chatly-sdk/calls/livekit';

const calls = new CallManager(sdk, {
  iceServers: serverIceServers(transport),
  mediaServer: new LiveKitMediaServer(),
  groupCalls: serverGroupCalls(transport),
});

// Joins the call of the group, or starts one
const groupCall = await calls.joinGroupCall(groupId);
await groupCall.local.turnOnMicrophone();
await groupCall.local.turnOnCamera();
groupCall.leave();
```

`local` and `screen` work as in 1:1 calls. A user can be in one call at a time, of either kind.

### Who is in the call

```typescript
const groupCall = calls.activeGroupCall!;

groupCall.on('participants', () => {
  for (const { userId, streams, media } of groupCall.participants) {
    showTile(userId, streams.camera, { isVisible: media.camera, isMuted: !media.microphone });
  }
});
groupCall.on('participant', (participant) => updateTile(participant)); // Something about one of them changed
groupCall.on('state', (state) => {
  if (state === 'ended') showEnded(groupCall.endReason); // left, replaced, removed, closed or failed
});
groupCall.on('unreachable', (userId, error) => showHint(`${userId} cannot hear you`, error));
```

- A participant has `userId`, `streams`, `media`, `isSpeaking`, `connection` (`good`, `poor` or `lost`) and `hasKey`. Until `hasKey` is true, usually for less than a second, they are silent and black.
- Every participant needs an `<audio>` element for `streams.microphone`.
- `replaced` means that the user joined from another tab.
- `unreachable` comes with an `IdentityChangedError` if someone has new keys. They hear the user after `sdk.trustNewIdentity(userId)`.

### Show that there is a call

```typescript
calls.on('group-call', ({ groupId, participants }) => {
  showJoinButton(groupId, participants.length > 0);
});
// When the app starts
for (const { id } of await sdk.listGroups()) await calls.groupCallParticipants(id);
```

Group calls do not ring by themselves. The event comes when a member starts one, and while it goes on when someone comes or goes.

### Hands and reactions

```typescript
const groupCall = calls.activeGroupCall!;

groupCall.raiseHand();
groupCall.lowerHand();
groupCall.on('hands', () => showHands(groupCall.raisedHands)); // User IDs, the first one first

groupCall.react('🎉'); // One emoji, up to 4 times per second
groupCall.on('reaction', ({ userId, emoji }) => showForAMoment(userId, emoji));
```

They are end-to-end encrypted. Those who join later see which hands are raised, but no earlier reactions. The order of hands follows the clocks of the devices.

### Polls and questions

```typescript
const groupCall = calls.activeGroupCall!;

const pollId = groupCall.polls.create({ question: 'Lunch?', options: ['Pizza', 'Soup'] }); // Or isMultiple: true
groupCall.polls.vote(pollId, 1); // Soup. Voting again replaces the vote, and [] takes it back
groupCall.polls.close(pollId); // Only the one who started it can
groupCall.polls.on('changed', () => showPolls(groupCall.polls.all));

const questionId = groupCall.questions.ask('When do we ship?');
groupCall.questions.on('changed', () => showQuestions(groupCall.questions.all)); // Most votes first
// For questions of others: questions.upvote(questionId)
groupCall.questions.markAnswered(questionId);
```

- **Votes are not secret from the others in the call.** `counts` shows only numbers, but the vote of each person reaches every device, so a changed app can show who voted for what. The server sees neither polls nor votes, only that something was sent.
- Each person counts once, in polls and for questions. The one who closes a poll announces the final result, and could announce a wrong one. Until then every device counts by itself.
- Everyone can mark a question as answered, and `answeredBy` says who did. If only hosts should, show the button to them only.
- Nothing is saved. Polls and questions are gone when the call is over, and also for someone who leaves and comes back, unless the one who started them is still there. Save what you want to keep.

### Hosts

[Your server decides](./server.md#group-calls) who is a host. There can be several.

```typescript
const groupCall = calls.activeGroupCall!;

if (groupCall.isHost) {
  await groupCall.mute(userId); // Or mute(userId, 'camera'), or 'screen'
  await groupCall.muteEveryone(); // Except the hosts
  await groupCall.remove(userId); // They cannot come back until the call is over
  await groupCall.lock(); // Only hosts can join now. Undo it with lock(false)
  await groupCall.endForEveryone(); // endReason is 'closed'
}
groupCall.on('muted', (source) => tell(`A host turned off your ${source}`));
groupCall.on('locked', () => showLock(groupCall.isLocked));
```

- The server checks all of this. For everyone who is not a host, these methods reject.
- A host can turn off a microphone or camera, but never turn one on. Only the user can, also after a host muted them.
- When a call is locked, `joinGroupCall()` rejects with a `TransportError` whose `details.code` is `locked`.
- Someone who was removed from a call is still a member of the group, and gets its messages.

### Breakout rooms

A host can split a call into rooms, and bring everyone back:

```typescript
const { breakouts } = calls.activeGroupCall!;

await breakouts.open([
  { name: 'Design', userIds: [anna, ben] },
  { name: 'Launch', userIds: [carla, david] },
]);
await breakouts.move(ben, breakouts.rooms[1].id); // `undefined` instead of an ID: into no room
breakouts.announce('5 minutes left'); // To everyone, in all rooms
await breakouts.enter(breakouts.rooms[0].id); // Hosts can visit every room
await breakouts.close(60); // Everyone goes back in 60 seconds
```

Everyone's app shows the rooms, and goes there:

```typescript
breakouts.on('changed', async () => {
  showCountdown(breakouts.endsAt);
  if (breakouts.ownRoom && breakouts.ownRoom.id !== breakouts.current?.groupId) {
    const room = await breakouts.enter(); // A GroupCall, with its own participants, hands, polls and so on
    showCall(room);
  } else if (!breakouts.current) {
    showCall(calls.activeGroupCall!); // Back in the main call
  }
});
breakouts.on('announcement', ({ userId, text }) => showAnnouncement(userId, text));
```

- **Every room has keys of its own**, so people in other rooms cannot decrypt it. The server decides who gets into which room, but only people from the main call get keys, and everyone sees who is there.
- The microphone and camera go with the user: `room.local` is the same as in the main call. While someone is in a room, they send nothing to the main call and hear nothing of it. Their recording, captions and shared screen in the main call end; they can start new ones in the room.
- The SDK brings people back by itself when the time is over, when they are moved, or when the main call ends. `breakouts.leave()` does it before.
- In a room, hosts can `mute()`, `muteEveryone()` and `remove()`. Everything else they do with the main call. Whether recording is allowed there applies to all rooms.
- Up to 50 rooms and 500 people in them.

### Guests and the waiting room

A host can make a link for people who are not in the group:

```typescript
const groupCalls = serverGroupCalls(transport); // The same as for the CallManager

const link = await groupCalls.createLink(groupId, { lifetime: 24 * 3600_000 }); // Default: 7 days
showLink(`https://app.example.com/meet#${link.id}`); // After the #, so that web servers do not log it
await groupCalls.revokeLink(groupId, link.id); // links(groupId) lists those that are valid
```

The guest needs a temporary user of your app, [with a token for the server](./server.md#guests). They wait until a host lets them in:

```typescript
await sdk.publishKeys();
const groupCall = await calls.joinWithLink(linkId, {
  name: 'Gina',
  onStatus: (status) => showStatus(status), // 'not-started' while nobody is there, then 'waiting'
  signal: controller.signal, // An AbortController, for when they do not want to wait anymore
});
```

The host decides:

```typescript
const groupCall = calls.activeGroupCall!;

groupCall.on('waiting', () => showWaiting(groupCall.waitingGuests)); // userId and name
await groupCall.admit(userId);
await groupCall.refuse(userId); // They cannot ask again until the call is over
```

- Whoever waits gets no media and no keys, and does not learn who is in the call or which group it is.
- **Names of guests are not verified.** A guest can call themselves anything, also like someone you know. Always show `participant.isGuest` next to `participant.name`. To be sure who it is, compare `sdk.getSafetyNumber(userId)` with them.
- Whoever has the link can ask. A guest who was let in hears and sees everything from then on, and can stay when the link is revoked. `groupCall.remove(userId)` puts them out.
- A guest stays only while a member of the group is there. The messages of the group are not visible to them.
- Members can use the link too, and join as themselves.

### Captions

Captions are **off by default**. Each person's own device turns what they say into text, and sends only the text to the others, end-to-end encrypted. So nobody is captioned who did not agree.

```typescript
import { BrowserCaptions } from 'chatly-sdk/calls';

const { captions } = calls.activeGroupCall!;

// Whoever needs captions says so, and the app of the others asks them
captions.request();
captions.on('wanted', () => askToTurnOnCaptions(captions.wantedBy));

// The user agreed
if ((await BrowserCaptions.availability('en-US')) === 'downloadable') await BrowserCaptions.install('en-US');
await captions.start(new BrowserCaptions('en-US')); // Later: captions.stop()

// Show them. The text of one ID changes until it is final, and can become empty
captions.on('caption', ({ id, userId, text, isFinal }) => showCaption(id, userId, text, isFinal));
```

`BrowserCaptions` uses the speech recognition of the browser, **on the device only**. Chrome and Edge on computers have it from version 139, for some languages, each after a download. In other browsers `availability()` is `unavailable`, and `start()` rejects. It never uses the online service of the browser's maker, which would hear what the user says.

You can bring your own `Captioner`, for example with a model in WebAssembly. **If yours sends the sound to a service, that service hears everything the user says in the call.** Then the call is no longer end-to-end encrypted for them; tell the user before they turn it on.

Nobody is captioned while they are muted. Captions are not saved, are not part of a recording, and contain mistakes: do not use them as minutes without checking.

### Record

A server cannot record a call, because it never has the unencrypted sound and picture. A participant's device can:

```typescript
import { RecordingFile } from 'chatly-sdk/calls';

const groupCall = calls.activeGroupCall!;
const target = await RecordingFile.create(); // Before the click that starts it

const recording = await groupCall.startRecording({ to: target, nameOf: (userId) => names.get(userId) });
await recording.stop();

const { reason, error } = await recording.finished; // stopped, forbidden, call-ended or failed
const file = await target.file('meeting.webm', recording.mimeType); // To save or upload
await target.remove(); // Once it is saved elsewhere
```

**Tell the user when they are recorded.** Everyone's app hears of it before a recording starts, also those who join later:

```typescript
groupCall.on('recording', () => showRecordingNotice(groupCall.recordedBy)); // User IDs. Show it as long as it is not empty
```

In many places, recording someone without their consent is against the law.

- It is one video of 1280×720 with everyone's sound: a shared screen or what the user pinned, with 5 people next to it, or up to 25 people. `video: false` records only the sound.
- It contains what this device receives. Cameras with `setQuality(..., 'off')` are missing.
- `RecordingFile` writes to private storage of the browser while the call goes on, so a long call does not fill the memory. **The file is not encrypted.** If the page is closed, the recording is lost; `RecordingFile.removeAll()` removes what is left of it.
- Every object with `write(piece)` and `close()` works as `to`, for example what `showSaveFilePicker()` and `createWritable()` give you in Chrome.
- The file has no length in it, so some players cannot jump to a place. Tools such as `ffmpeg -i meeting.webm -c copy fixed.webm` add it.
- Firefox can record only on a computer that has a sound output.

A host can allow recording for hosts only, with `groupCall.allowRecording(false)`. That also stops recordings of others that run. `groupCall.mayRecord` and the event `recording-allowed` say how it is. **This is a request, not protection**: a changed app, or a program that records the screen, can still do it, and nobody would be told.

### Large calls

Tell the call which videos the app shows, and how large. This matters more than anything else for calls with many people:

```typescript
const groupCall = calls.activeGroupCall!;

groupCall.setQuality(userId, 'camera', 'low'); // A small tile. Or 'high', or 'off' if it is not visible
groupCall.on('speaker', (participant) => showLarge(participant));
groupCall.pin({ userId, source: 'screen' }); // Always in high quality, until it ends or pin(undefined)
```

Everyone sends their key to everyone else whenever someone comes or goes. We measured until all keys had arrived, with the limits of the server in place and all people on one computer:

| People | One more comes | Someone leaves | All join in the same second |
|---|---|---|---|
| 10 | 0.5 s | 0.4 s | 1 s |
| 25 | 0.9 s | 0.8 s | 6 s |
| 50 | 2.7 s | 1.9 s | 36 s |

Up to about 25 people work well, and up to about 50 if they do not all come at once. The picture and sound of more than three people were not measured. `node scripts/measure-group-calls.mjs` repeats the measurement.

### Strict Content Security Policy

Encryption runs in a worker that is made from a `blob:` address. If your policy does not allow `worker-src blob:`, serve the file `chatly-sdk/calls/livekit-worker` yourself:

```typescript
import { LiveKitMediaServer } from 'chatly-sdk/calls/livekit';

new LiveKitMediaServer({ createWorker: () => new Worker('/chatly/livekit-worker.js') });
```

It must come from the same version of the package.

## Not possible yet

Recording and captions in 1:1 calls are not possible yet, see the [roadmap](https://github.com/bharath-arch/chatly-sdk/issues/78). Safari is not tested. In React Native, calls do not work ([#11](https://github.com/bharath-arch/chatly-sdk/issues/11)).
