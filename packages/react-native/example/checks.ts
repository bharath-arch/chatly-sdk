import type { NativeCrypto } from 'chatly-sdk/native';
import fixture from './fixture.json';

const bytes = (base64: string) => Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));
const base64 = (value: Uint8Array) => btoa(Array.from(value, (byte) => String.fromCharCode(byte)).join(''));
const ascii = (text: string) => Uint8Array.from(text, (char) => char.charCodeAt(0));
const text = (value: Uint8Array) => String.fromCharCode(...value);

function equal(actual: unknown, expected: unknown, what: string) {
  if (actual !== expected) throw new Error(`${what}: got ${String(actual)}, not ${String(expected)}`);
}

function fails(run: () => unknown, what: string) {
  try {
    run();
  } catch {
    return;
  }
  throw new Error(`${what} did not fail`);
}

/** Talks to what the web version made in `fixture.json`, and leaves answers for it. */
function encryption() {
  const crypto = (globalThis as Record<symbol, NativeCrypto>)[Symbol.for('chatly-sdk.native-crypto')]!;
  const { web } = fixture;

  crypto.verifySignature(web.signingKey, ascii('signed on the web'), web.signature);
  fails(() => crypto.verifySignature(web.signingKey, ascii('changed'), web.signature), 'A wrong signature');

  const account = new crypto.Account();
  const session = account.createOutboundSession(web.identityKey, web.oneTimeKey);
  const identityKey = account.identityKey;
  const toWeb = session.encrypt(ascii('hello from the phone'));

  const moved = crypto.Session.fromSecretState(bytes(fixture.savedSession));
  equal(text(moved.decrypt(fixture.toSavedSession.type, bytes(fixture.toSavedSession.ciphertext))), 'hello from the web', '1:1 message');
  fails(() => moved.decrypt(fixture.toSavedSession.type, bytes(fixture.toSavedSession.ciphertext)), 'A repeated message');
  const answer = moved.encrypt(ascii('continued on the phone'));

  const inbound = new crypto.InboundGroupSession(fixture.group.sessionKey);
  equal(text(inbound.decrypt(bytes(fixture.group.message)).plaintext), 'hello group', 'Group message');
  const outbound = new crypto.OutboundGroupSession();
  const sessionKey = outbound.sessionKey();

  const started = Date.now();
  const megabyte = new Uint8Array(1_000_000).fill(7);
  const receiver = new crypto.InboundGroupSession(sessionKey);
  equal(receiver.decrypt(outbound.encrypt(megabyte)).plaintext.length, megabyte.length, 'A large message');
  const largeMessageMs = Date.now() - started;

  // Random numbers must not repeat
  equal(new Set(Array.from({ length: 50 }, () => new crypto.Account().identityKey)).size, 50, 'Different keys');
  account.free();
  fails(() => account.sign(ascii('a')), 'A wiped account');

  return {
    identityKey,
    toWeb: { type: toWeb.messageType, ciphertext: base64(toWeb.ciphertext) },
    answer: { type: answer.messageType, ciphertext: base64(answer.ciphertext) },
    group: { sessionKey, message: base64(outbound.encrypt(ascii('hello from the phone, group'))) },
    largeMessageMs,
  };
}

export async function runAll() {
  try {
    return { encryption: encryption() };
  } catch (error) {
    return { error: error instanceof Error ? `${error.message}\n${error.stack}` : String(error) };
  }
}
