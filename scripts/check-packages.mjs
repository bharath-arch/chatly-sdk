// Installs both packages the way a user would, and exchanges a message with them. Catches
// files or dependencies that are missing from what gets published. Build first.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const root = join(import.meta.dirname, '..');
const directory = mkdtempSync(join(tmpdir(), 'chatly-packages-'));
const npm = (args, cwd) => execFileSync('npm', args, { cwd, stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8' });

const SCRIPT = `
import * as sdk from 'chatly-sdk';
import { ChatServer } from '@chatly/server';

const keyDirectory = new sdk.InMemoryKeyDirectory();
const userStore = new sdk.InMemoryUserStore();
const server = await ChatServer.start({
  port: 0, host: '127.0.0.1', keyDirectory, authenticate: (token) => ({ userId: token }),
});
const device = async (name) => {
  const transport = new sdk.WebSocketClient('ws://127.0.0.1:' + server.port, { getToken: (id) => id });
  const chat = new sdk.ChatSDK({
    userStore, transport, keyDirectory: new sdk.ServerKeyDirectory(transport), keyStore: new sdk.InMemoryKeyStore(),
    messageStore: new sdk.InMemoryMessageStore(), groupStore: new sdk.InMemoryGroupStore(), logLevel: sdk.LogLevel.NONE,
  });
  const user = await chat.createUser(name);
  await chat.setCurrentUser(user);
  await chat.publishKeys();
  return { chat, user };
};
const [alice, bob] = [await device('alice'), await device('bob')];
const received = new Promise((resolve) => bob.chat.once(sdk.EVENTS.MESSAGE_RECEIVED, resolve));
await alice.chat.sendMessage(await alice.chat.startSession(alice.user, bob.user), 'hello');
if ((await bob.chat.decryptMessage(await received, bob.user)) !== 'hello') throw new Error('Wrong text');
await alice.chat.disconnect();
await bob.chat.disconnect();
await server.close();
`;

try {
  for (const source of [root, join(root, 'packages', 'server')]) {
    npm(['pack', '--silent', '--pack-destination', directory], source);
  }
  const packages = readdirSync(directory).filter((name) => name.endsWith('.tgz'));
  writeFileSync(join(directory, 'package.json'), '{"private":true,"type":"module"}');
  npm(['install', '--no-audit', '--no-fund', ...packages.map((name) => `./${name}`)], directory);
  writeFileSync(join(directory, 'check.mjs'), SCRIPT);
  execFileSync('node', ['check.mjs'], { cwd: directory, stdio: 'inherit', timeout: 60_000 });
  console.log(`OK: ${packages.join(' and ')} work when installed`);
} finally {
  rmSync(directory, { recursive: true, force: true });
}
