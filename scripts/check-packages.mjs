// Installs the package the way a user would, and uses it: as ES modules, as CommonJS,
// from TypeScript and through a browser bundler. Catches files, exports or dependencies that
// are missing from what gets published. Build first.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { build } from 'esbuild';

const root = join(import.meta.dirname, '..');
const directory = mkdtempSync(join(tmpdir(), 'chatly-packages-'));
const npm = (args, cwd) => execFileSync('npm', args, { cwd, stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8' });

const SCRIPT = `
import * as sdk from 'chatly-sdk';
import { ChatServer } from 'chatly-sdk/server';
import { RedisQueue } from 'chatly-sdk/server/redis';
if (typeof RedisQueue !== 'function') throw new Error('No RedisQueue');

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

// Node-only and CommonJS parts must be the same classes as in the main entry point
const COMMON_JS = `
const sdk = require('chatly-sdk');
const { EncryptedFileKeyStore, LocalStorageProvider } = require('chatly-sdk/node');
if (typeof require('chatly-sdk/server').ChatServer.start !== 'function') throw new Error('No ChatServer');
if (typeof LocalStorageProvider !== 'function') throw new Error('No LocalStorageProvider');
try {
  new EncryptedFileKeyStore({ directory: '', passphrase: 'x' });
  throw new Error('Not refused');
} catch (error) {
  if (!(error instanceof sdk.ConfigError)) throw error;
}
if (typeof require('chatly-sdk/calls').CallManager !== 'function') throw new Error('No CallManager');
(async () => {
  const esm = await import('chatly-sdk');
  const { EncryptedFileKeyStore: FromEsm } = await import('chatly-sdk/node');
  try {
    new FromEsm({ directory: '', passphrase: 'x' });
  } catch (error) {
    if (!(error instanceof esm.ConfigError)) throw error;
  }
  const s3 = await import('chatly-sdk/s3').then(() => 'loaded', (error) => error.code);
  if (s3 !== 'ERR_MODULE_NOT_FOUND') throw new Error('S3 should need its own package: ' + s3);
})().catch((error) => { console.error(error); process.exit(1); });
`;

// Frameworks load browser code on the server too, to render pages, so every part must load there.
// Left out are parts that need a package of their own. Files that browsers run as a worker have
// no types, so their target is only a path
const LOADS = `
const targets = Object.entries(require('chatly-sdk/package.json').exports);
const parts = targets.filter(([part, target]) => typeof target === 'object' && !['./s3', './server/redis'].includes(part));
if (!parts.some(([part]) => part === './calls/livekit')) throw new Error('Group calls are not checked');
(async () => {
  for (const [part, target] of parts) {
    const name = 'chatly-sdk' + part.slice(1);
    // Without a target for require(), it would fail in some versions of Node.js 22
    const loaded = [await import(name), ...(target.require ? [require(name)] : [])];
    if (loaded.some((module) => Object.keys(module).length === 0)) throw new Error(name + ' is empty');
  }
})().catch((error) => { console.error(error); process.exit(1); });
`;

const TYPES = `
import { ChatSDK, IndexedDBKeyStore } from 'chatly-sdk';
import type { Message, StorageProvider } from 'chatly-sdk';
import { EncryptedFileKeyStore, LocalStorageProvider } from 'chatly-sdk/node';
import { ChatServer } from 'chatly-sdk/server';
import { CallManager } from 'chatly-sdk/calls';
import type { MediaServer } from 'chatly-sdk/calls';
import { LiveKitMediaServer } from 'chatly-sdk/calls/livekit';
import { NoiseRemoval } from 'chatly-sdk/calls/effects';
import { RedisQueue } from 'chatly-sdk/server/redis';
export const mediaServer: MediaServer = new LiveKitMediaServer();
export const callsOf = (sdk: ChatSDK): CallManager => new CallManager(sdk);
export const start = () => ChatServer.start({ port: 1, authenticate: () => undefined, queue: new RedisQueue({ sendCommand: async () => 1 }) });
export const storage: StorageProvider = new LocalStorageProvider('./files');
export const stores = [new EncryptedFileKeyStore({ directory: 'x', passphrase: 'y' }), new IndexedDBKeyStore()];
export const send = (sdk: ChatSDK, message: Message): Promise<string> => sdk.decryptMessage(message, sdk.getCurrentUser()!);
// @ts-expect-error Node-only, so not part of the main package
export type Missing = import('chatly-sdk').EncryptedFileKeyStore;
`;

try {
  npm(['pack', '--silent', '--pack-destination', directory], root);
  const [packed] = readdirSync(directory).filter((name) => name.endsWith('.tgz'));
  writeFileSync(join(directory, 'package.json'), '{"private":true,"type":"module"}');
  npm(['install', '--no-audit', '--no-fund', `./${packed}`], directory);
  // The server must use the installed ws, which gets security updates, and web apps must not
  const code = (file) => readFileSync(join(directory, 'node_modules/chatly-sdk/dist', file), 'utf8');
  if (!/from ["']ws["']/.test(code('server/index.js'))) throw new Error('The server has its own copy of ws');
  if (/["']ws["']/.test(code('index.js'))) throw new Error('The main package loads the server');
  if (/RTCPeerConnection/.test(code('index.js'))) throw new Error('The main package loads calls');
  if (/livekit/i.test(code('calls/index.js'))) throw new Error('1:1 calls load LiveKit');
  if (/chatly-noise/.test(code('calls/index.js'))) throw new Error('Calls load effects that nobody asked for');
  writeFileSync(join(directory, 'check.mjs'), SCRIPT);
  execFileSync('node', ['check.mjs'], { cwd: directory, stdio: 'inherit', timeout: 60_000 });

  writeFileSync(join(directory, 'check.cjs'), COMMON_JS);
  execFileSync('node', ['check.cjs'], { cwd: directory, stdio: 'inherit', timeout: 60_000 });

  writeFileSync(join(directory, 'loads.cjs'), LOADS);
  execFileSync('node', ['loads.cjs'], { cwd: directory, stdio: 'inherit', timeout: 60_000 });

  for (const extension of ['mts', 'cts']) writeFileSync(join(directory, `types.${extension}`), TYPES);
  const tsc = join(root, 'node_modules', 'typescript', 'bin', 'tsc');
  const options = ['--noEmit', '--strict', '--target', 'es2022', '--types', 'node', '--typeRoots', join(root, 'node_modules', '@types')];
  execFileSync('node', [tsc, ...options, '--module', 'nodenext', 'types.mts', 'types.cts'], { cwd: directory, stdio: 'inherit' });
  execFileSync('node', [tsc, ...options, '--module', 'esnext', '--moduleResolution', 'bundler', 'types.mts'], { cwd: directory, stdio: 'inherit' });

  writeFileSync(join(directory, 'app.js'), "import { ChatSDK } from 'chatly-sdk'; import { CallManager } from 'chatly-sdk/calls'; import { LiveKitMediaServer } from 'chatly-sdk/calls/livekit'; import { NoiseRemoval } from 'chatly-sdk/calls/effects'; console.log(ChatSDK, CallManager, LiveKitMediaServer, NoiseRemoval);");
  const { errors, warnings } = await build({
    absWorkingDir: directory, entryPoints: ['app.js'], bundle: true, platform: 'browser', format: 'esm', write: false,
  });
  if (errors.length + warnings.length > 0) throw new Error('The browser bundle has problems');

  console.log(`OK: ${packed} works when installed`);
} finally {
  rmSync(directory, { recursive: true, force: true });
}
