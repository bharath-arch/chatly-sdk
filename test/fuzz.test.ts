import fc from 'fast-check';
import { ConnectionState, InMemoryKeyDirectory, InMemoryKeyStore, SDKError } from '../src/index.js';
import type { Message, MessageHandler, TransportAdapter } from '../src/index.js';
import { parseCallSignal } from '../src/calls/signals.js';
import { DeviceKeyManager } from '../src/crypto/deviceKeyManager.js';
import {
  loadVodozemac, MegolmInboundSession, MegolmOutboundSession, OlmAccount, OlmSession,
} from '../src/crypto/vodozemac/index.js';
import { base64ToBytes, bytesToBase64 } from '../src/crypto/utils.js';
import { InvalidFrame, parseClientFrame } from '../src/server/protocol.js';
import { newServer, newUser } from './helpers/devices.js';

/**
 * Feeds broken input to everything that reads data from the server or other users. It must
 * fail with one of our errors, never return something wrong, and never damage the state.
 *
 * Runs are repeatable by default. CI also runs it weekly with new input and more runs:
 * FUZZ_RUNS=5000 npx jest fuzz. A failure prints the seed to repeat it with.
 */
const runs = Number(process.env.FUZZ_RUNS ?? 0);
const settings = (normal: number) => (runs > 0 ? { numRuns: runs } : { numRuns: normal, seed: 19 });
if (runs > 0) jest.setTimeout(20 * 60_000);

/** Changes to bytes: flip, cut, repeat, insert, or something else entirely */
const bytes = fc.uint8Array({ maxLength: 300 });
const change = fc.oneof(
  { weight: 5, arbitrary: fc.record({ kind: fc.constant('flip' as const), at: fc.nat(), bit: fc.nat(7) }) },
  { weight: 2, arbitrary: fc.record({ kind: fc.constant('cut' as const), at: fc.nat() }) },
  { weight: 2, arbitrary: fc.record({ kind: fc.constant('insert' as const), at: fc.nat(), bytes }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant('replace' as const), bytes }) }
);
type Change = typeof change extends fc.Arbitrary<infer T> ? T : never;

function apply(input: Uint8Array, change: Change): Uint8Array<ArrayBuffer> {
  const at = 'at' in change ? change.at % Math.max(1, input.length) : 0;
  switch (change.kind) {
    case 'flip': {
      const copy = new Uint8Array(input);
      if (copy.length > 0) copy[at]! ^= 1 << change.bit;
      return copy;
    }
    case 'cut':
      return new Uint8Array(input.slice(0, at));
    case 'insert':
      return new Uint8Array([...input.slice(0, at), ...change.bytes, ...input.slice(at)]);
    case 'replace':
      return new Uint8Array(change.bytes);
  }
}

/** Change the bytes inside a ciphertext field, keeping its form valid */
function changeCiphertext(ciphertext: string, by: Change): string {
  const [, prefix, body] = /^(chatly3g\.|chatly3\.[01]\.)(.*)$/s.exec(ciphertext)!;
  return prefix + bytesToBase64(apply(base64ToBytes(body!), by));
}

/** Text, and values of the wrong kind */
const junk = fc.oneof(fc.string(), fc.string({ unit: 'binary' }), fc.jsonValue(), fc.constantFrom('', 'chatly3.', 'chatly3.0.', 'chatly3.1.AAAA', 'chatly3g.', 'chatly3g.e30=', 'constructor', '__proto__', undefined));

/** Returns whether the input was accepted, which it may only be with the `allowed` result. */
async function failsCleanly(run: () => Promise<unknown>, allowed?: string): Promise<boolean> {
  let result;
  try {
    result = await run();
  } catch (error) {
    if (!(error instanceof SDKError)) throw new Error(`Not our error: ${String(error)}`, { cause: error });
    // A crash inside WebAssembly can leave its memory broken
    if (JSON.stringify(error).includes('unreachable')) throw new Error('The WebAssembly code crashed', { cause: error });
    return false;
  }
  if (allowed === undefined || result !== allowed) throw new Error(`Accepted, with ${JSON.stringify(result)}`);
  return true;
}

async function chat() {
  const server = newServer();
  const [alice, bob] = [await newUser(server, 'alice'), await newUser(server, 'bob')];
  const direct = await alice.sdk.startSession(alice.profile, bob.profile);
  const group = await alice.sdk.createGroup('team', [alice.profile, bob.profile]);
  const read = (message: unknown) => bob.sdk.decryptMessage(message as unknown as Message, bob.profile);
  return { server, alice, bob, direct, group, read };
}

describe.each(['direct', 'group'] as const)('a damaged %s message', (kind) => {
  it.each(['first', 'later'])('is refused, and does not spoil the real one (%s message)', async (position) => {
    const { alice, read, ...sessions } = await chat();
    const session = sessions[kind];
    if (position === 'later') {
      const earlier = await alice.sdk.sendMessage(session, 'earlier');
      await alice.sdk.sendMessage(session, 'lost');
      await read(earlier);
    }
    const message = await alice.sdk.sendMessage(session, 'the real text');
    let first: string | undefined;
    await fc.assert(
      fc.asyncProperty(change, async (by) => {
        const ciphertext = changeCiphertext(message.ciphertext, by);
        // Some bytes are only packaging, or say where the key is. The text stays the same.
        if (await failsCleanly(() => read({ ...message, ciphertext }), 'the real text')) first ??= ciphertext;
      }),
      settings(300)
    );
    // A 1:1 message stays tied to the bytes that it was first read from
    const ciphertext = (kind === 'direct' && first) || message.ciphertext;
    expect(await read({ ...message, ciphertext })).toBe('the real text');
  });

  it('with any other field changed is refused', async () => {
    const { alice, read, ...sessions } = await chat();
    const message = await alice.sdk.sendMessage(sessions[kind], 'the real text');
    const field = fc.constantFrom('id', 'senderId', 'receiverId', 'groupId', 'timestamp', 'type', 'ciphertext');
    await fc.assert(
      fc.asyncProperty(field, junk, (name, value) => {
        const changed = { ...message, [name]: value };
        // Databases may lose the type or return numbers as text; both are repaired
        const same = JSON.stringify(changed) === JSON.stringify(message);
        const harmless = same || (name === 'type' && value == null) || (typeof value !== 'object' && Number(value) === message.timestamp) ||
          (name === 'groupId' && kind === 'direct' && !value) || (name === 'receiverId' && kind === 'group');
        return failsCleanly(() => read(changed), harmless ? 'the real text' : undefined).then(() => {});
      }),
      settings(300)
    );
    expect(await read(message)).toBe('the real text');
  });
});

it('nothing that a server sends can crash the client or show up as a message', async () => {
  class Socket implements TransportAdapter {
    handler!: MessageHandler;
    connect = async () => {};
    disconnect = async () => {};
    reconnect = async () => {};
    send = async () => {};
    onMessage = (handler: MessageHandler) => void (this.handler = handler);
    getConnectionState = () => ConnectionState.CONNECTED;
    isConnected = () => true;
  }
  const server = newServer();
  const transport = new Socket();
  const alice = await newUser(server, 'alice');
  const bob = await newUser(server, 'bob', { transport });
  const envelope = fc.record({
    id: junk, senderId: fc.oneof(junk, fc.constant(alice.profile.id)), receiverId: fc.oneof(junk, fc.constant(bob.profile.id)),
    groupId: junk, ciphertext: junk, iv: junk, timestamp: fc.oneof(junk, fc.double()), type: fc.constantFrom('text', 'media', 'system', 'x', undefined), media: junk,
  }, { requiredKeys: [] });
  await fc.assert(
    fc.asyncProperty(envelope, async (message) => {
      expect(typeof (await transport.handler(message as unknown as Message))).toBe('boolean');
      await failsCleanly(() => bob.sdk.decryptMessage(message as unknown as Message, bob.profile));
      await failsCleanly(() => bob.sdk.decryptMediaMessage(message as unknown as Message, bob.profile));
    }),
    settings(500)
  );
  const stored = (server.messageStore as unknown as { messages: Message[] }).messages;
  for (const { id, senderId, ciphertext } of stored) {
    expect([typeof id, typeof senderId, typeof ciphertext]).toEqual(['string', 'string', 'string']);
  }
  const real = await alice.sdk.sendMessage(await alice.sdk.startSession(alice.profile, bob.profile), 'still works');
  await transport.handler(real);
  expect(await bob.sdk.decryptMessage(real, bob.profile)).toBe('still works');
  await bob.sdk.disconnect();
});

it('keys that a server made up or changed are refused', async () => {
  const directory = new InMemoryKeyDirectory();
  const keyStore = new InMemoryKeyStore();
  await new DeviceKeyManager(keyStore, directory).publish('alice');
  const real = (await directory.claimKeys('alice'))!;
  const paths = fc.constantFrom(
    ['deviceKeys'], ['deviceKeys', 'userId'], ['deviceKeys', 'identityKey'], ['deviceKeys', 'signingKey'], ['deviceKeys', 'signature'],
    ['oneTimeKey', 'key'], ['oneTimeKey', 'signature']
  );
  const text = fc.oneof(junk, fc.base64String({ minLength: 40, maxLength: 88 }));
  await fc.assert(
    fc.asyncProperty(paths, text, async (path, value) => {
      const claimed = structuredClone(real) as any;
      const last = path.at(-1)!;
      const parent = path.slice(0, -1).reduce((object, key) => object[key], claimed);
      parent[last] = value;
      const manager = new DeviceKeyManager(keyStore, { ...directory, claimKeys: async () => claimed } as never);
      await failsCleanly(() => manager.claim('alice'));
    }),
    settings(300)
  );
});

describe('the boundary to vodozemac', () => {
  beforeAll(loadVodozemac);

  it('refuses damaged messages and saved state without crashing', async () => {
    const account = OlmAccount.create();
    const [key] = account.generateOneTimeKeys(1);
    const sender = OlmAccount.create();
    const session = sender.createOutboundSession(account.identityKey, key!);
    const { ciphertext } = session.encrypt(new TextEncoder().encode('x'));
    const outbound = MegolmOutboundSession.create();
    const inbound = MegolmInboundSession.fromSessionKey(outbound.exportSessionKey());
    const groupMessage = outbound.encrypt(new TextEncoder().encode('x'));

    await fc.assert(
      fc.asyncProperty(change, fc.constantFrom<0 | 1>(0, 1), async (by, type) => {
        const attempts: [Uint8Array, (input: Uint8Array<ArrayBuffer>) => { plaintext: Uint8Array }][] = [
          [ciphertext, (input) => account.createInboundSession(sender.identityKey, { type, ciphertext: input })],
          [ciphertext, (input) => ({ plaintext: session.decrypt({ type, ciphertext: input }) })],
          [groupMessage, (input) => inbound.decrypt(input)],
        ];
        for (const [original, attempt] of attempts) {
          const input = apply(original, by);
          if (Buffer.from(input).equals(original)) continue;
          await failsCleanly(async () => new TextDecoder().decode(attempt(input).plaintext), 'x');
        }
        // Changed state may still be valid. It must only not crash.
        for (const [original, restore] of [
          [account.exportSecretState(), OlmAccount.fromSecretState],
          [session.exportSecretState(), OlmSession.fromSecretState],
          [outbound.exportSecretState(), MegolmOutboundSession.fromSecretState],
          [inbound.exportSecretState(), MegolmInboundSession.fromSecretState],
        ] as const) {
          let restored: { free(): void } | undefined;
          await failsCleanly(async () => {
            restored = restore(apply(original, by));
          }).catch((error: Error) => {
            if (!error.message.startsWith('Accepted')) throw error;
          });
          restored?.free();
        }
      }),
      settings(300)
    );
    expect(new TextDecoder().decode(inbound.decrypt(groupMessage).plaintext)).toBe('x');
  });
});

describe('frames that a client sends to the server', () => {
  const message = {
    id: 'm1', senderId: 'alice', receiverId: 'bob', ciphertext: 'chatly3.0.AAAA', iv: '', timestamp: 1, type: 'media',
    media: { type: 'image', data: 'x', metadata: { filename: 'encrypted', mimeType: 'x', size: 1 } },
  };
  const parse = (text: string) => {
    try {
      return parseClientFrame(text);
    } catch (error) {
      if (!(error instanceof InvalidFrame)) throw error;
      return undefined;
    }
  };

  it('are parsed or refused, whatever they contain', () => {
    const type = fc.constantFrom('auth', 'message', 'received', 'watch', 'request', 'ping');
    const frame = fc.record({ type, id: junk, token: junk, senderId: junk, userIds: fc.oneof(junk, fc.array(junk)), request: junk, message: junk }, { requiredKeys: ['type'] });
    fc.assert(fc.property(fc.oneof(fc.string(), fc.json(), frame.map((f) => JSON.stringify(f))), (text) => void parse(text)), settings(2000));
  });

  it('lose every field that is not known, so that nothing unexpected is stored', () => {
    const known = JSON.stringify(parse(JSON.stringify({ type: 'message', message })));
    fc.assert(
      fc.property(fc.string({ minLength: 1 }), fc.jsonValue(), fc.constantFrom('message', 'media', 'metadata'), (name, value, where) => {
        const copy = structuredClone(message) as any;
        const target = { message: copy, media: copy.media, metadata: copy.media.metadata }[where];
        if (name in target || ['groupId', 'data', 'storage', 'storageKey', 'url'].includes(name)) return;
        Object.defineProperty(target, name, { value, enumerable: true });
        expect(JSON.stringify(parse(JSON.stringify({ type: 'message', message: copy })))).toBe(known);
      }),
      settings(1000)
    );
  });
});

describe('call signals', () => {
  const action = fc.constantFrom('invite', 'received', 'ring', 'accept', 'decline', 'end', 'description', 'candidates');
  const candidate = fc.oneof(junk, fc.record(
    { candidate: junk, sdpMid: junk, sdpMLineIndex: fc.oneof(fc.double(), junk), usernameFragment: junk },
    { requiredKeys: [] }
  ));
  const signal = fc.oneof(junk, fc.record(
    {
      action: fc.oneof(action, junk), video: fc.oneof(fc.boolean(), junk),
      reason: fc.oneof(fc.constantFrom('declined', 'busy'), junk),
      type: fc.oneof(fc.constantFrom('offer', 'answer'), junk), sdp: junk,
      candidates: fc.oneof(fc.array(candidate, { maxLength: 5 }), junk),
    },
    { requiredKeys: [] }
  ));

  it('are refused without an error, or accepted in a form that is stable', () => {
    let accepted = 0;
    fc.assert(
      fc.property(signal, (value) => {
        const parsed = parseCallSignal(value);
        if (parsed === undefined) return;
        accepted++;
        // What was accepted survives being sent, and is accepted again as it is
        expect(parseCallSignal(JSON.parse(JSON.stringify(parsed)))).toEqual(parsed);
      }),
      settings(2000)
    );
    expect(accepted).toBeGreaterThan(0);
  });
});
