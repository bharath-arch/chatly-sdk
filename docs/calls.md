# Calls

1:1 audio and video calls with screen sharing, for Chrome and Firefox.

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

## Not possible yet

Group calls, recording, captions and other meeting features are on the [roadmap](https://github.com/bharath-arch/chatly-sdk/issues/78). Safari is not tested. In React Native, calls do not work ([#11](https://github.com/bharath-arch/chatly-sdk/issues/11)).
