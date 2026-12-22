import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { splitLegacyUser, toUserProfile } from '../src/index.js';
import type { Group, LegacyUser, Message } from '../src/index.js';
import { newDevice, newServer } from './helpers/devices.js';

/**
 * Follows docs/migration-v2-to-v3.md with data that chatly-sdk 2.0.0 from npm wrote: the rows
 * of its user store, a text, a photo and a group message. The keys were made for this file.
 */
const old = JSON.parse(readFileSync(join(__dirname, 'fixtures/data-v2.0.0.json'), 'utf8')) as {
  rows: LegacyUser[];
  messages: Message[];
  group: Group;
};

async function migrate() {
  const server = newServer();
  for (const message of old.messages) await server.messageStore.create(message);
  await server.groupStore.create({ ...old.group, members: old.group.members.map(toUserProfile) });
  const devices = [];
  for (const legacyUser of old.rows) {
    const device = newDevice(server, { readLegacyMessages: true });
    const { profile, identity } = splitLegacyUser(legacyUser);
    await device.sdk.importUser({ ...profile, createdAt: 1 }, identity);
    await device.sdk.setCurrentUser(profile);
    await device.sdk.publishKeys();
    devices.push({ ...device, profile });
  }
  const [alice, bob] = devices;
  return { server, alice: alice!, bob: bob! };
}

it('keeps the history of both users readable', async () => {
  const { alice, bob } = await migrate();
  const [text, photo, inGroup] = old.messages;
  for (const { sdk, profile } of [alice, bob]) {
    expect(await sdk.decryptMessage(text!, profile)).toBe('old hello');
    expect(await sdk.decryptMediaMessage(photo!, profile)).toMatchObject({
      text: 'old photo', media: { data: 'aGVsbG8=', metadata: { filename: 'p.png' } },
    });
    expect(await sdk.decryptMessage(inGroup!, profile)).toBe('old group hello');
  }
});

it('lets them go on chatting, out of reach of someone who copied the 2.x database', async () => {
  const { server, alice, bob } = await migrate();
  const direct = await alice.sdk.sendMessage(await alice.sdk.startSession(alice.profile, bob.profile), 'new');
  const inGroup = await alice.sdk.sendMessage(await alice.sdk.loadGroup(old.group.id), 'new in group');
  expect(await bob.sdk.decryptMessage(direct, bob.profile)).toBe('new');
  expect(await bob.sdk.decryptMessage(inGroup, bob.profile)).toBe('new in group');

  const thief = newDevice(server, { readLegacyMessages: true });
  for (const row of old.rows) await thief.keyStore.save(splitLegacyUser(row).identity);
  expect(await thief.sdk.decryptMessage(old.messages[0]!, bob.profile)).toBe('old hello');
  await expect(thief.sdk.decryptMessage(direct, bob.profile)).rejects.toThrow();
  await expect(thief.sdk.decryptMessage(inGroup, bob.profile)).rejects.toThrow();
});
