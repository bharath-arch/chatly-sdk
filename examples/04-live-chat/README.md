# Live Chat Example

Two users chat in real time through [`@chatly/server`](../../packages/server/README.md).

## What You'll Learn

- Running the server and checking who connects
- Signing in with a token
- Exchanging encryption keys through the server
- Receiving messages as events
- What happens to messages sent while someone is offline

## Running the Example

From the root of the repository, build both packages first:

```bash
npm ci
npm run build && npm run build:server
cd examples/04-live-chat
npm install
npm start
```

## Output

```
💬 Chatly SDK - Live Chat Example

🟢 alice connected
🟢 bob connected
📨 bob received: Hi Bob!
📨 alice received: Hi Alice!
🔴 bob disconnected
📤 alice sent a message; the server keeps it for bob
🟢 bob connected
📨 bob received: Sent while you were offline
🔴 alice disconnected
🔴 bob disconnected

✅ Done
```
