import { ConnectionState, EVENTS, Logger, logger, LogLevel, StorageError } from '../src/index.js';
import type { MediaAttachment, Message, TransportAdapter } from '../src/index.js';
import { memoryStorage, newServer, newUser } from './helpers/devices.js';

let lines: string[];

beforeEach(() => {
  lines = [];
  for (const method of ['debug', 'info', 'warn', 'error', 'log'] as const) {
    jest.spyOn(console, method).mockImplementation((...args) => void lines.push(args.map(String).join(' ')));
  }
});
afterEach(() => {
  jest.restoreAllMocks();
  logger.setLevel(LogLevel.NONE);
});

const output = () => lines.join('\n');

describe('Logger', () => {
  const log = new Logger({ level: LogLevel.DEBUG });

  test('is quiet by default, apart from problems', () => {
    const byDefault = new Logger();
    byDefault.debug('a');
    byDefault.info('b');
    expect(lines).toEqual([]);
    byDefault.warn('c');
    expect(lines).toHaveLength(1);
  });

  test('writes IDs, numbers, booleans and states', () => {
    log.info('x', { userId: 'u1', userIds: ['u1', 'u2'], count: 3, uploaded: true, state: 'connected' });
    expect(JSON.parse(output().slice(output().indexOf('{')))).toEqual({
      userId: 'u1',
      userIds: ['u1', 'u2'],
      count: 3,
      uploaded: true,
      state: 'connected',
    });
  });

  test.each<[string, unknown]>([
    ['text under an unknown name', { text: 'SECRET' }],
    ['text on its own', 'SECRET'],
    ['a list of text', ['SECRET']],
    ['nested data', { message: { id: 'm1', text: 'SECRET' } }],
    ['nested data under a safe name', { userId: { text: 'SECRET' }, userIds: [{ text: 'SECRET' }] }],
    ['an error inside data', { error: new Error('SECRET') }],
    ['an error from elsewhere', new Error('SECRET')],
    ['an error of several lines', new Error('failed\n    at SECRET:1:1')],
  ])('leaves out %s, at every level', (_name, data) => {
    log.debug('x', data);
    log.info('x', data);
    log.warn('x', data);
    log.error('x', data);
    expect(lines).toHaveLength(4);
    expect(output()).not.toContain('SECRET');
  });

  test('leaves out bytes', () => {
    const key = new Uint8Array([171, 205, 239]);
    log.info('x', key);
    log.info('x', { key, list: [...key] });
    expect(output()).not.toMatch(/171|205|239/);
  });

  test('says what kind of error it was, and where', () => {
    log.error('x', Object.assign(new TypeError('SECRET'), { code: 'ECONNREFUSED' }));
    expect(output()).toContain('TypeError');
    expect(output()).toContain('ECONNREFUSED');
    expect(output()).toContain('logging.test.ts');

    log.error('y', new StorageError('Failed to create user', true, { error: 'SECRET' }));
    expect(output()).toContain('Failed to create user');
    expect(output()).not.toContain('SECRET');
  });
});

describe('ChatSDK', () => {
  const SECRETS = {
    username: 'username-7f3a',
    group: 'groupname-7f3a',
    text: 'plaintext-7f3a',
    caption: 'caption-7f3a',
    filename: 'filename-7f3a.png',
    file: Buffer.from('filedata-7f3a').toString('base64'),
    adapter: 'adaptererror-7f3a',
  };

  /** Fails on demand, with an error that quotes what it was handling */
  class FailingTransport implements TransportAdapter {
    failing = false;
    receive: ((message: Message) => unknown) | undefined;
    changeState: ((state: ConnectionState) => void) | undefined;
    fail: ((error: Error) => void) | undefined;
    async connect() {
      if (this.failing) throw new Error(SECRETS.adapter);
    }
    async disconnect() {}
    async reconnect() {}
    async send() {
      if (this.failing) throw new Error(SECRETS.adapter);
    }
    onMessage(handler: (message: Message) => unknown) {
      this.receive = handler;
    }
    onConnectionStateChange(handler: (state: ConnectionState) => void) {
      this.changeState = handler;
    }
    onError(handler: (error: Error) => void) {
      this.fail = handler;
    }
    getConnectionState() {
      return ConnectionState.CONNECTED;
    }
    isConnected() {
      return true;
    }
  }

  test('writes no keys, messages, names or adapter errors, even at DEBUG level', async () => {
    const server = newServer();
    const { provider } = memoryStorage();
    const transport = new FailingTransport();
    const options = { logLevel: LogLevel.DEBUG, storageProvider: provider, transport };
    const alice = await newUser(server, SECRETS.username, options);
    const bob = await newUser(server, `${SECRETS.username}-bob`, options);
    const carol = await newUser(server, `${SECRETS.username}-carol`, options);
    const media: MediaAttachment = {
      type: 'image' as MediaAttachment['type'],
      data: SECRETS.file,
      metadata: { filename: SECRETS.filename, mimeType: 'image/png', size: 13 },
    };

    const chat = async () => {
      const session = await alice.sdk.startSession(alice.profile, bob.profile);
      const message = await alice.sdk.sendMessage(session, SECRETS.text);
      expect(await bob.sdk.decryptMessage(message, bob.profile)).toBe(SECRETS.text);
      const file = await alice.sdk.sendMediaMessage(session, SECRETS.caption, media);
      await bob.sdk.decryptMediaMessage(file, bob.profile);
      const members = [alice.profile, bob.profile, carol.profile];
      const group = await alice.sdk.createGroup(SECRETS.group, members);
      const inGroup = await alice.sdk.sendMessage(await alice.sdk.loadGroup(group.group.id), SECRETS.text);
      expect(await bob.sdk.decryptMessage(inGroup, bob.profile)).toBe(SECRETS.text);
      await alice.sdk.removeGroupMember(group.group.id, carol.profile.id);
      await expect(
        bob.sdk.decryptMessage({ ...inGroup, ciphertext: message.ciphertext }, bob.profile)
      ).rejects.toThrow();
      return message;
    };
    const received = await chat();
    transport.failing = true;
    await chat();
    transport.fail!(new Error(SECRETS.adapter));
    transport.changeState!(ConnectionState.CONNECTED);
    await new Promise((resolve) => setTimeout(resolve, 20));

    // Every store fails, quoting the row
    const failure = async () => {
      throw new Error(SECRETS.adapter);
    };
    for (const store of [server.userStore, server.messageStore, server.groupStore] as any[]) {
      for (const method of ['create', 'save', 'findById', 'list', 'listByUser', 'listByGroup']) {
        if (method in store) store[method] = failure;
      }
    }
    for (const call of [
      () => alice.sdk.createUser(SECRETS.username),
      () => alice.sdk.createGroup(SECRETS.group, [alice.profile, bob.profile]),
      () => alice.sdk.loadGroup('g1'),
      () => alice.sdk.getMessagesForUser(alice.profile.id),
      () => alice.sdk.getMessagesForGroup('g1'),
      () => alice.sdk.listUsers(),
      () => alice.sdk.getUserById('u1'),
      () => alice.sdk.listGroups(),
      () => alice.sdk.setCurrentUser(alice.profile),
    ]) {
      await expect(call()).rejects.toThrow();
    }
    await transport.receive!(received);
    for (const { sdk } of [alice, bob, carol]) await sdk.disconnect();

    // Enough was logged for this to mean something
    for (const text of ['User created', 'Group created', 'Message sent', 'Transport error', 'Failed to store']) {
      expect(output()).toContain(text);
    }
    for (const secret of Object.values(SECRETS)) expect(output()).not.toContain(secret);

    const identity = (await alice.keyStore.load(alice.profile.id))!;
    expect(identity.privateKey.length).toBeGreaterThan(20);
    for (const secret of [identity.privateKey, received.ciphertext, received.ciphertext.slice(12, 60)]) {
      expect(output()).not.toContain(secret);
    }
  });

  test('the error event still has the full error', async () => {
    const transport = new FailingTransport();
    const { sdk } = await newUser(newServer(), 'alice', { transport });
    const errors: Error[] = [];
    sdk.on(EVENTS.ERROR, (error) => errors.push(error));
    transport.fail!(new Error(SECRETS.adapter));
    expect(errors[0]!.message).toBe(SECRETS.adapter);
  });
});
