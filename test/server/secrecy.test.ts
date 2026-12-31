import { ChatServer } from '../../src/server/index.js';
import { ServerKeyDirectory, EVENTS, InMemoryKeyStore, WebSocketClient } from '../../src/index.js';
import type { ChatSDKConfig, MediaAttachment, Message } from '../../src/index.js';
import { memoryStorage, newServer, newUser } from '../helpers/devices.js';

/**
 * Records everything that leaves the devices of three users during a full conversation, and
 * looks for what must not be in there: texts, file names and contents, and every private key
 * that was ever on a device.
 */

/** Finds bytes in data, also inside any depth of JSON, base64 and hex */
function find(data: unknown, needles: Map<string, Buffer>): string[] {
  const found = new Set<string>();
  const seen = new Set<string>();
  const search = (bytes: Buffer) => {
    for (const [name, needle] of needles) if (bytes.includes(needle)) found.add(name);
    const text = bytes.toString('latin1');
    if (seen.has(text)) return;
    seen.add(text);
    for (const [encoded] of text.matchAll(/[A-Za-z0-9+/_-]{8,}/g)) {
      search(Buffer.from(encoded, 'base64'));
      if (/^([0-9a-f]{2})+$/i.test(encoded)) search(Buffer.from(encoded, 'hex'));
    }
    for (const [list] of text.matchAll(/\[\d{1,3}(,\d{1,3})+\]/g)) search(Buffer.from(JSON.parse(list)));
  };
  search(Buffer.from(typeof data === 'string' ? data : JSON.stringify(data), 'utf8'));
  return [...found].sort();
}

/** Remembers every private key it was ever given, also ones that were replaced later. */
class RecordingKeyStore extends InMemoryKeyStore {
  readonly keys = new Map<string, Buffer>();

  override async save(identity: Parameters<InMemoryKeyStore['save']>[0]) {
    this.keys.set('identity', Buffer.from(identity.privateKey, 'base64'));
    return super.save(identity);
  }

  override async saveSecret(userId: string, name: string, secret: Uint8Array) {
    this.collect(JSON.parse(Buffer.from(secret).toString('utf8')), name);
    return super.saveSecret(userId, name, secret);
  }

  /** vodozemac writes keys as lists of numbers, inside JSON that is inside our JSON */
  private collect(value: unknown, path: string): void {
    // Public halves, which the protocol sends along. A group session's ID is its public key,
    // and a "parent" key is the other person's. The private signing key is in megolm-out.
    if (/session_keys|\.(parent_)?ratchet_key$|public_keys|^\["megolm-in".*\.session\.signing_key$/.test(path)) return;
    if (/^\["outbox/.test(path)) return; // Already encrypted
    if (typeof value === 'string' && value.startsWith('{')) return this.collect(JSON.parse(value), path);
    if (Array.isArray(value) && value.length >= 32 && value.every((item) => typeof item === 'number')) {
      // Longer ones consist of several keys
      for (let at = 0; at + 32 <= value.length; at += 32) {
        this.keys.set(`${path}@${at}:${value.slice(at, at + 4)}`, Buffer.from(value.slice(at, at + 32)));
      }
    } else if (typeof value === 'object' && value !== null) {
      for (const [key, child] of Object.entries(value)) this.collect(child, `${path}.${key}`);
    }
  }
}

const TEXTS = new Map(
  ['text-to-bob', 'text-to-group', 'caption-secret', 'filename-secret', 'reply-secret', 'image/x-secret', 'c2VjcmV0LXRodW1i']
    .map((text) => [text, Buffer.from(text)])
);
TEXTS.set('file contents', Buffer.from('contents of the secret file'));

const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Record the arguments of every call */
function record<T extends object>(target: T, log: unknown[]): T {
  return new Proxy(target, {
    get(object, name) {
      const value = Reflect.get(object, name);
      if (typeof value !== 'function') return value;
      return (...args: unknown[]) => {
        log.push(...args);
        return value.apply(object, args);
      };
    },
  });
}

it('the search finds planted secrets, however they are wrapped', () => {
  const key = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 37) % 256));
  const needles = new Map([...TEXTS, ['key', key]]);
  const base64 = (value: string | Buffer) => Buffer.from(value).toString('base64');
  for (const wrapped of [
    { a: { b: 'xx text-to-bob xx' } },
    { ciphertext: `chatly3.0.${base64('..text-to-bob')}` },
    { ciphertext: base64(JSON.stringify({ keys: { u: base64('.text-to-bob') } })) },
    { hex: Buffer.from('text-to-bob').toString('hex') },
  ]) expect(find(wrapped, needles)).toEqual(['text-to-bob']);
  for (const wrapped of [
    [...key], { k: base64(key) }, { k: base64(Buffer.concat([Buffer.from('a'), key])) }, { k: key.toString('base64url') },
    { k: base64(JSON.stringify({ state: [...key] })) },
  ]) expect(find(wrapped, needles)).toEqual(['key']);
  expect(find({ harmless: base64('nothing here') }, needles)).toEqual([]);
});

it('nothing secret reaches the server, the shared stores or the file storage', async () => {
  const sent: unknown[] = [];
  const original = WebSocket.prototype.send;
  jest.spyOn(WebSocket.prototype, 'send').mockImplementation(function (this: WebSocket, data) {
    sent.push(data);
    return original.call(this, data);
  });

  const shared = newServer();
  const server = await ChatServer.start({
    port: 0, host: '127.0.0.1', authenticate: (userId) => ({ userId }), keyDirectory: shared.keyDirectory,
    getGroupMembers: async (id) => (await shared.groupStore.findById(id))?.members.map((m) => m.id),
  });
  const { files, provider } = memoryStorage();
  const keys = new Map<string, Buffer>();
  try {
    const user = async (name: string) => {
      const transport = new WebSocketClient(`ws://127.0.0.1:${server.port}`, { getToken: (id) => id });
      const keyStore = new RecordingKeyStore();
      const options: Partial<ChatSDKConfig> = {
        transport, keyStore, keyDirectory: new ServerKeyDirectory(transport), storageProvider: record(provider, sent),
        // Everything that an app would usually put on its server
        userStore: record(shared.userStore, sent), messageStore: record(shared.messageStore, sent), groupStore: record(shared.groupStore, sent),
      };
      const device = await newUser(shared, name, options);
      await device.sdk.publishKeys();
      // In the order in which they arrived. Decrypting a file takes longer than a text
      const arrived: Array<string | undefined> = [];
      device.sdk.on(EVENTS.MESSAGE_RECEIVED, async (message: Message) => {
        const place = arrived.push(undefined) - 1;
        const text = message.media
          ? await device.sdk.decryptMediaMessage(message, device.profile).then(({ text, media }) => `${text} ${media.metadata.filename}`)
          : await device.sdk.decryptMessage(message, device.profile);
        device.sdk.markAsRead(message);
        arrived[place] = text;
      });
      return { ...device, keyStore, get read() { return arrived.filter((text) => text !== undefined); } };
    };
    const [alice, bob, carol] = [await user('alice'), await user('bob'), await user('carol')];
    const all = [alice, bob, carol];
    const media: MediaAttachment = {
      type: 'image' as MediaAttachment['type'],
      data: Buffer.from('contents of the secret file').toString('base64'),
      metadata: { filename: 'filename-secret', mimeType: 'image/x-secret', size: 27, thumbnail: 'c2VjcmV0LXRodW1i' },
    };

    const direct = await alice.sdk.startSession(alice.profile, bob.profile);
    for (let i = 0; i < 5; i++) await alice.sdk.sendMessage(direct, 'text-to-bob');
    await alice.sdk.sendMediaMessage(direct, 'caption-secret', media);
    await bob.sdk.sendMessage(await bob.sdk.startSession(bob.profile, alice.profile), 'reply-secret');
    const group = await alice.sdk.createGroup('group', all.map((u) => u.profile));
    for (let i = 0; i < 3; i++) await alice.sdk.sendMessage(group, 'text-to-group');
    await alice.sdk.sendMediaMessage(group, 'caption-secret', media);
    await alice.sdk.sendMessage(await alice.sdk.removeGroupMember(group.group.id, carol.profile.id), 'text-to-group');
    const end = Date.now() + 5000;
    while (bob.read.length < 11 && Date.now() < end) await pause(5);
    await pause(400); // Receipts
    expect(bob.read).toEqual([
      ...Array(5).fill('text-to-bob'), 'caption-secret filename-secret', ...Array(3).fill('text-to-group'), 'caption-secret filename-secret', 'text-to-group',
    ]);
    expect(alice.read).toEqual(['reply-secret']);
    for (const { sdk } of all) await sdk.disconnect();
    all.forEach(({ keyStore }, i) => keyStore.keys.forEach((key, name) => keys.set(`${i} ${name}`, key)));
  } finally {
    await server.close();
    jest.restoreAllMocks();
  }

  // Enough was recorded for this to mean something
  expect(files.size).toBe(2);
  expect(sent.length).toBeGreaterThan(60);
  expect(keys.size).toBeGreaterThan(200);
  expect([...keys.keys()].join()).toMatch(/identity.*olm-account.*olm-peer/s);
  expect([...keys.keys()].join()).toMatch(/megolm-out/);

  expect(find(sent, TEXTS)).toEqual([]);
  expect(find(sent, keys)).toEqual([]);
  // The same search does find what may be sent: public keys
  const published = (await shared.keyDirectory.getDeviceKeys((await shared.userStore.list())[0]!.id))!;
  expect(find(sent, new Map([['public', Buffer.from(published.identityKey, 'base64')]]))).toEqual(['public']);
});
