import { createHash } from 'node:crypto';
import { EVENTS, IdentityChangedError, ValidationError } from '../src/index.js';
import type { GroupMembersChange, UserProfile } from '../src/index.js';
import { newDevice, newServer, newUser, reinstall } from './helpers/devices.js';
import type { Server } from './helpers/devices.js';

async function twoUsers() {
  const server = newServer();
  const a = await newUser(server, 'alice');
  const b = await newUser(server, 'bob');
  return { server, a, b, alice: a.profile, bob: b.profile };
}

/** A second set of keys that the server passes off as someone's. */
async function impersonate(server: Server, victim: UserProfile) {
  const fake = newDevice({ ...newServer(), userStore: server.userStore });
  await fake.keyStore.save({ userId: victim.id, publicKey: 'x', privateKey: 'x' });
  await fake.sdk.setCurrentUser(victim);
  await fake.sdk.publishKeys();
  return fake;
}

describe('safety numbers', () => {
  it('are the same 60 digits on both devices, before and after chatting', async () => {
    const { a, b, alice, bob } = await twoUsers();
    const number = await a.sdk.getSafetyNumber(bob.id);
    expect(number).toMatch(/^(\d{5} ){11}\d{5}$/);
    expect(await b.sdk.getSafetyNumber(alice.id)).toBe(number);

    const message = await a.sdk.sendMessage(await a.sdk.startSession(alice, bob), 'hi');
    await b.sdk.decryptMessage(message, bob);
    expect(await a.sdk.getSafetyNumber(bob.id)).toBe(number);
    expect(await b.sdk.getSafetyNumber(alice.id)).toBe(number);
  });

  it('match a separate implementation of the documented calculation', async () => {
    const { server, a, alice, bob } = await twoUsers();
    const digits = await Promise.all(
      [alice, bob].map(async ({ id }) => {
        const keys = (await server.keyDirectory.getDeviceKeys(id))!;
        const content = Buffer.from(
          JSON.stringify(['chatly-safety-number', 1, id, keys.identityKey, keys.signingKey])
        );
        let hash = createHash('sha512').update(content).digest();
        for (let i = 1; i < 5200; i++) hash = createHash('sha512').update(hash).update(content).digest();
        return [0, 5, 10, 15, 20, 25]
          .map((at) => String(BigInt(hash.readUIntBE(at, 5)) % 100000n).padStart(5, '0'))
          .join(' ');
      })
    );
    expect(await a.sdk.getSafetyNumber(bob.id)).toBe(digits.sort().join(' '));
  });

  it('differ per contact, and need known keys', async () => {
    const { server, a, bob } = await twoUsers();
    const carol = await newUser(server, 'carol');
    expect(await a.sdk.getSafetyNumber(bob.id)).not.toBe(await a.sdk.getSafetyNumber(carol.profile.id));
    await expect(a.sdk.getSafetyNumber('nobody')).rejects.toThrow('No encryption keys');
  });

  it('reveal a server that put its own keys in between', async () => {
    const { server, a, b, alice, bob } = await twoUsers();
    const fakeBob = await impersonate(server, bob);
    const real = server.keyDirectory;
    const { keyDirectory: fake } = (fakeBob.sdk as any).config;
    const tampered = {
      putDeviceKeys: real.putDeviceKeys.bind(real),
      addOneTimeKeys: real.addOneTimeKeys.bind(real),
      countOneTimeKeys: real.countOneTimeKeys.bind(real),
      getDeviceKeys: (id: string) => (id === bob.id ? fake : real).getDeviceKeys(id),
      claimKeys: (id: string) => (id === bob.id ? fake : real).claimKeys(id),
    };
    (a.sdk as any).config.keyDirectory = tampered;
    await a.sdk.sendMessage(await a.sdk.startSession(alice, bob), 'read by the server');

    const onBobsScreen = await b.sdk.getSafetyNumber(alice.id);
    expect(await a.sdk.getSafetyNumber(bob.id)).not.toBe(onBobsScreen);
    await expect(a.sdk.verifyContact(bob.id, onBobsScreen)).rejects.toThrow(ValidationError);
    expect(await a.sdk.isContactVerified(bob.id)).toBe(false);

    // Once the server stops, the number accepts the real contact and drops the fake one
    (a.sdk as any).config.keyDirectory = real;
    await a.sdk.verifyContact(bob.id, onBobsScreen);
    expect(await a.sdk.isContactVerified(bob.id)).toBe(true);
    const message = await a.sdk.sendMessage(await a.sdk.startSession(alice, bob), 'private');
    expect(await b.sdk.decryptMessage(message, bob)).toBe('private');
  });
});

describe('verified contacts', () => {
  it('stay verified while chatting and after a restart', async () => {
    const { a, b, alice, bob } = await twoUsers();
    expect(await a.sdk.isContactVerified(bob.id)).toBe(false);
    const number = await b.sdk.getSafetyNumber(alice.id);
    await a.sdk.verifyContact(bob.id, ` ${number.replace(/ /g, '')}\n`); // Any spacing
    await b.sdk.verifyContact(alice.id, number);

    const hello = await a.sdk.sendMessage(await a.sdk.startSession(alice, bob), 'hi');
    await b.sdk.decryptMessage(hello, bob);
    const reply = await b.sdk.sendMessage(await b.sdk.startSession(bob, alice), 'hey');
    await a.sdk.decryptMessage(reply, alice);

    const restarted = a.restart();
    await restarted.setCurrentUser(alice);
    expect(await restarted.isContactVerified(bob.id)).toBe(true);
    expect(await b.sdk.isContactVerified(alice.id)).toBe(true);
    await restarted.clearVerification(bob.id);
    expect(await restarted.isContactVerified(bob.id)).toBe(false);
    await b.sdk.decryptMessage(await restarted.sendMessage(await restarted.startSession(alice, bob), 'ok'), bob);
  });

  it('are not verified by a wrong or empty number', async () => {
    const { a, b, alice, bob } = await twoUsers();
    const number = await b.sdk.getSafetyNumber(alice.id);
    const wrong = (number[0] === '1' ? '2' : '1') + number.slice(1);
    for (const value of ['', wrong, number.slice(0, -1), `${number} 1`, number.replace(/ /g, '-')]) {
      await expect(a.sdk.verifyContact(bob.id, value)).rejects.toThrow('do not match');
    }
    expect(await a.sdk.isContactVerified(bob.id)).toBe(false);
  });

  it('need verifying again after their identity changes', async () => {
    const { server, a, b, alice, bob } = await twoUsers();
    const oldNumber = await b.sdk.getSafetyNumber(alice.id);
    await a.sdk.verifyContact(bob.id, oldNumber);
    await reinstall(server, bob, b.keyStore);

    const change = await a.sdk.startSession(alice, bob).catch((error) => error);
    expect(change).toBeInstanceOf(IdentityChangedError);
    expect(change.wasVerified).toBe(true);
    expect(await a.sdk.getSafetyNumber(bob.id)).not.toBe(oldNumber);

    await a.sdk.trustNewIdentity(bob.id);
    expect(await a.sdk.isContactVerified(bob.id)).toBe(false);
    await expect(a.sdk.verifyContact(bob.id, oldNumber)).rejects.toThrow('do not match');
  });

  it('can be verified with their new identity, which accepts it', async () => {
    const { server, a, b, alice, bob } = await twoUsers();
    await a.sdk.sendMessage(await a.sdk.startSession(alice, bob), 'before');
    const b2 = await reinstall(server, bob, b.keyStore);
    await expect(a.sdk.startSession(alice, bob)).rejects.toMatchObject({ wasVerified: false });

    await a.sdk.verifyContact(bob.id, await b2.sdk.getSafetyNumber(alice.id));
    const message = await a.sdk.sendMessage(await a.sdk.startSession(alice, bob), 'after');
    expect(await b2.sdk.decryptMessage(message, bob)).toBe('after');
    expect(await a.sdk.isContactVerified(bob.id)).toBe(true);
  });

  it('can be verified while the directory cannot be reached', async () => {
    const { server, a, b, alice, bob } = await twoUsers();
    const number = await b.sdk.getSafetyNumber(alice.id);
    await a.sdk.sendMessage(await a.sdk.startSession(alice, bob), 'hi');
    server.keyDirectory.getDeviceKeys = async () => {
      throw new Error('offline');
    };
    expect(await a.sdk.getSafetyNumber(bob.id)).toBe(number);
    await a.sdk.verifyContact(bob.id, number);
    expect(await a.sdk.isContactVerified(bob.id)).toBe(true);
  });
});

describe('group members changed by the server', () => {
  async function group(confirmNewMembers?: (change: GroupMembersChange) => boolean | Promise<boolean>) {
    const server = newServer();
    const a = await newUser(server, 'alice', confirmNewMembers ? { confirmNewMembers } : {});
    const b = await newUser(server, 'bob');
    const mallory = await newUser(server, 'mallory');
    const session = await a.sdk.createGroup('friends', [a.profile, b.profile]);
    const changes: GroupMembersChange[] = [];
    a.sdk.on(EVENTS.GROUP_MEMBERS_CHANGED, (change) => changes.push(change));
    const setMembers = async (...members: UserProfile[]) =>
      server.groupStore.save({ ...(await server.groupStore.findById(session.group.id))!, members });
    return { server, a, b, mallory, session, changes, setMembers, id: session.group.id };
  }

  it('are reported once, with who joined and left', async () => {
    const { a, b, mallory, session, changes, setMembers, id } = await group();
    await a.sdk.sendMessage(session, 'just us');
    expect(changes).toEqual([]);

    await setMembers(a.profile, mallory.profile);
    await Promise.all([a.sdk.sendMessage(session, '1'), a.sdk.sendMessage(session, '2')]);
    await a.sdk.sendMessage(session, '3');
    expect(changes).toEqual([{ groupId: id, added: [mallory.profile.id], removed: [b.profile.id] }]);
  });

  it('can be refused before they get any key', async () => {
    const asked: GroupMembersChange[] = [];
    let answer = false;
    const { a, b, mallory, session, changes, setMembers, id } = await group(async (change) => {
      asked.push(change);
      return answer;
    });
    const first = await a.sdk.sendMessage(session, 'just us');
    await setMembers(a.profile, b.profile, mallory.profile);

    await expect(a.sdk.sendMessage(session, 'secret')).rejects.toThrow('not accepted');
    const restarted = a.restart();
    await restarted.setCurrentUser(a.profile);
    await expect(restarted.sendMessage(await restarted.loadGroup(id), 'secret')).rejects.toThrow('not accepted');
    expect(asked).toHaveLength(2);
    expect(asked[0]).toEqual({ groupId: id, added: [mallory.profile.id], removed: [] });
    expect(changes).toEqual([]);
    await expect(mallory.sdk.decryptMessage(first, mallory.profile)).rejects.toThrow();

    answer = true;
    const accepted = await a.sdk.sendMessage(session, 'welcome');
    expect(await mallory.sdk.decryptMessage(accepted, mallory.profile)).toBe('welcome');
    await a.sdk.sendMessage(session, 'again');
    expect(asked).toHaveLength(3);
  });

  it('do not hide behind a change that this user makes', async () => {
    const asked: GroupMembersChange[] = [];
    const { server, a, b, mallory, setMembers, id } = await group((change) => {
      asked.push(change);
      return false;
    });
    const carol = await newUser(server, 'carol');
    await setMembers(a.profile, b.profile, mallory.profile);
    const session = await a.sdk.addGroupMember(id, carol.profile);
    await expect(a.sdk.sendMessage(session, 'hi')).rejects.toThrow('not accepted');
    expect(asked).toEqual([{ groupId: id, added: [mallory.profile.id], removed: [] }]);
  });

  it('are not reported for this user\'s own changes', async () => {
    const confirm = jest.fn(() => false);
    const { a, b, mallory, changes, id } = await group(confirm);
    await a.sdk.sendMessage(await a.sdk.addGroupMember(id, mallory.profile), 'hi');
    await a.sdk.sendMessage(await a.sdk.removeGroupMember(id, b.profile.id), 'bye');
    expect(confirm).not.toHaveBeenCalled();
    expect(changes).toEqual([]);
  });

  it('are compared with the first message in a group that someone else made', async () => {
    const { b, a, mallory, setMembers, id } = await group();
    const changes: GroupMembersChange[] = [];
    b.sdk.on(EVENTS.GROUP_MEMBERS_CHANGED, (change) => changes.push(change));
    const session = await b.sdk.loadGroup(id);
    await b.sdk.sendMessage(session, 'hi');
    await setMembers(a.profile, b.profile, mallory.profile);
    await b.sdk.sendMessage(session, 'hi');
    expect(changes).toEqual([{ groupId: id, added: [mallory.profile.id], removed: [] }]);
  });

  it('are asked about before media too', async () => {
    const { a, b, mallory, session, setMembers } = await group(() => false);
    await setMembers(a.profile, b.profile, mallory.profile);
    const media = { type: 'image' as any, data: 'AAAA', metadata: { filename: 'a.png', mimeType: 'image/png', size: 3 } };
    await expect(a.sdk.sendMediaMessage(session, 'x', media)).rejects.toThrow('not accepted');
  });
});
