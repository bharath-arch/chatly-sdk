import {
  ChatSDK,
  ConnectionState,
  EVENTS,
  InMemoryGroupStore,
  InMemoryKeyDirectory,
  InMemoryKeyStore,
  InMemoryMessageStore,
  InMemoryUserStore,
  LogLevel,
  ServerKeyDirectory,
  WebSocketClient,
} from 'chatly-sdk';
import { ChatServer } from 'chatly-sdk/server';
import { randomUUID } from 'node:crypto';

// Two users on separate "devices", chatting through a real server. Everything runs in
// one process to keep the demo simple.

const userStore = new InMemoryUserStore();
const tokens = new Map(); // Token -> user ID. A real backend would sign short-lived JWTs.

async function startServer() {
  return ChatServer.start({
    port: 0,
    host: '127.0.0.1',
    keyDirectory: new InMemoryKeyDirectory(), // Public keys only. Use a database in a real app.
    authenticate: (token) => (tokens.has(token) ? { userId: tokens.get(token) } : undefined),
  });
}

async function createDevice(username, url) {
  const transport = new WebSocketClient(url, {
    // A real app would ask its backend, which knows who is signed in
    getToken: (userId) => {
      const token = randomUUID();
      tokens.set(token, userId);
      return token;
    },
  });
  const sdk = new ChatSDK({
    userStore,
    keyDirectory: new ServerKeyDirectory(transport),
    keyStore: new InMemoryKeyStore(), // Development only: keys are lost on exit
    messageStore: new InMemoryMessageStore(),
    groupStore: new InMemoryGroupStore(),
    transport,
    logLevel: LogLevel.NONE,
  });
  const user = await sdk.createUser(username);

  sdk.on(EVENTS.CONNECTION_STATE_CHANGED, (state) => {
    if (state === ConnectionState.CONNECTED) console.log(`🟢 ${username} connected`);
    if (state === ConnectionState.DISCONNECTED) console.log(`🔴 ${username} disconnected`);
  });
  sdk.on(EVENTS.MESSAGE_RECEIVED, async (message) => {
    console.log(`📨 ${username} received: ${await sdk.decryptMessage(message, user)}`);
  });
  await sdk.setCurrentUser(user); // Connects
  await sdk.publishKeys(); // So that others can start a chat with this user
  return { sdk, user };
}

const pause = () => new Promise((resolve) => setTimeout(resolve, 200));

async function main() {
  console.log('💬 Chatly SDK - Live Chat Example\n');
  const server = await startServer();
  const url = `ws://127.0.0.1:${server.port}`;
  const alice = await createDevice('alice', url);
  const bob = await createDevice('bob', url);

  const toBob = await alice.sdk.startSession(alice.user, bob.user);
  await alice.sdk.sendMessage(toBob, 'Hi Bob!');
  await pause();
  const toAlice = await bob.sdk.startSession(bob.user, alice.user);
  await bob.sdk.sendMessage(toAlice, 'Hi Alice!');
  await pause();

  await bob.sdk.disconnect();
  await alice.sdk.sendMessage(toBob, 'Sent while you were offline');
  console.log('📤 alice sent a message; the server keeps it for bob');
  await bob.sdk.reconnect();
  await pause();

  await alice.sdk.disconnect();
  await bob.sdk.disconnect();
  await server.close();
  console.log('\n✅ Done');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
