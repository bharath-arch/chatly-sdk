import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { DeviceKeys, Group, MediaAttachment, Message } from '../src/index.js';
import { memoryStorage, newDevice, newServer, newUser } from './helpers/devices.js';
import { directoryOf, loadDevice, saveDevice } from './helpers/snapshot.js';
import type { DeviceSnapshot, Users } from './helpers/snapshot.js';

/**
 * Messages and a device's saved state, recorded once. A change that makes them unreadable
 * would cost users their history when they update, even if all other tests pass.
 *
 * If the format changes on purpose, keep this file, and record another one next to it:
 * RECORD_VECTORS=1 npx jest vectors. The keys in it were made for it.
 */
const FILE = join(__dirname, 'fixtures/messages-v3.json');

interface Vectors {
  users: Users;
  group: Group;
  deviceKeys: DeviceKeys[];
  safetyNumber: string;
  files: [string, string][];
  /** Bob's device before he read anything, and after he read the first of each */
  before: DeviceSnapshot;
  after: DeviceSnapshot;
  messages: { message: Message; text: string; media?: { data: string; filename: string } }[];
}

async function record(): Promise<Vectors> {
  const server = newServer();
  const { files, provider } = memoryStorage();
  const alice = await newUser(server, 'alice', { storageProvider: provider });
  const bob = await newUser(server, 'bob');
  const before = await saveDevice(bob.keyStore, bob.profile.id);
  const direct = await alice.sdk.startSession(alice.profile, bob.profile);
  const group = await alice.sdk.createGroup('team', [alice.profile, bob.profile]);
  const media: MediaAttachment = {
    type: 'image' as MediaAttachment['type'], data: 'aGVsbG8=',
    metadata: { filename: 'photo.png', mimeType: 'image/png', size: 5 },
  };
  const messages: Vectors['messages'] = [];
  for (const [name, session] of [['1:1', direct], ['group', group]] as const) {
    for (const text of [`first ${name} 👋`, `second ${name}`]) {
      messages.push({ message: await alice.sdk.sendMessage(session, text), text });
    }
    const text = `file ${name}`;
    messages.push({
      message: await alice.sdk.sendMediaMessage(session, text, media), text, media: { data: 'aGVsbG8=', filename: 'photo.png' },
    });
  }
  for (const { message } of [messages[0]!, messages[3]!]) await bob.sdk.decryptMessage(message, bob.profile);
  const users = { alice: alice.profile, bob: bob.profile };
  return {
    users,
    group: group.group,
    deviceKeys: [(await server.keyDirectory.getDeviceKeys(users.alice.id))!, (await server.keyDirectory.getDeviceKeys(users.bob.id))!],
    safetyNumber: await alice.sdk.getSafetyNumber(users.bob.id),
    files: [...files].map(([name, { data }]) => [name, data]),
    before,
    after: await saveDevice(bob.keyStore, bob.profile.id),
    messages,
  };
}

let vectors: Vectors;
beforeAll(async () => {
  if (process.env.RECORD_VECTORS && !existsSync(FILE)) {
    writeFileSync(FILE, JSON.stringify(await record(), null, 1) + '\n');
  }
  vectors = JSON.parse(readFileSync(FILE, 'utf8'));
});

async function bobsDevice(snapshot: DeviceSnapshot) {
  const { users, group, files } = vectors;
  const server = { ...newServer(), keyDirectory: await directoryOf(vectors.deviceKeys) };
  for (const user of [users.alice, users.bob]) await server.userStore.create(user);
  await server.groupStore.create(group);
  for (const { message } of vectors.messages) await server.messageStore.create(message);
  const { provider } = memoryStorage();
  for (const [name, data] of files) await provider.upload(data, name, 'x');
  const { sdk } = newDevice(server, { keyStore: await loadDevice(snapshot), storageProvider: provider });
  await sdk.setCurrentUser(users.bob);
  return sdk;
}

describe.each(['before', 'after'] as const)('recorded messages, on a device saved %s reading', (when) => {
  it('can be read', async () => {
    const sdk = await bobsDevice(vectors[when]);
    for (const { message, text, media } of vectors.messages) {
      if (media) {
        const opened = await sdk.decryptMediaMessage(message, vectors.users.bob);
        expect(opened).toMatchObject({ text, media: { data: media.data, metadata: { filename: media.filename } } });
      } else {
        expect(await sdk.decryptMessage(message, vectors.users.bob)).toBe(text);
      }
    }
  });

  it('give the recorded safety number', async () => {
    const sdk = await bobsDevice(vectors[when]);
    expect(await sdk.getSafetyNumber(vectors.users.alice.id)).toBe(vectors.safetyNumber);
  });

  it('allow the chat to continue', async () => {
    const sdk = await bobsDevice(vectors[when]);
    await sdk.decryptMessage(vectors.messages[0]!.message, vectors.users.bob);
    const { alice, bob } = vectors.users;
    const reply = await sdk.sendMessage(await sdk.startSession(bob, alice), 'reply');
    expect(reply.ciphertext).toMatch(/^chatly3\.1\./); // In the same session, not a new one
  });
});
