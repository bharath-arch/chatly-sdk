# Video Call Example

1:1 video calls with screen sharing between two browser windows. Calls are experimental, see the [guide](../../docs/calls.md).

```bash
npm install
npm start
```

1. Open http://localhost:3000/?user=alice in one window.
2. Open http://localhost:3000/?user=bob in another one, in a private window or another browser.
3. Click **Call** in one, and **Accept** in the other.

`server.js` runs the chat server and serves the page. `app.js` is the page: one `CallManager`, and buttons for the microphone, camera and screen.

**This is not safe to publish.** Everyone can sign in as anyone, and the keys are kept in memory. It also has no TURN server, so it works only between devices in one network; [the server guide](../../docs/server.md#calls) shows how to add one.
