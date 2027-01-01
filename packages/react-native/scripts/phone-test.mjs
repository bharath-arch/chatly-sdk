// Tests messages between a phone and the web version.
//   prepare         writes messages from the web version into the app in example/
//   complete <log>  succeeds once the app has logged its whole result
//   verify <log> <start>  reads what the app logged, and answers it with the web version
// Run scripts/node-bindings.mjs first.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const here = join(import.meta.dirname, '..');
const secretFile = join(here, 'build/phone-test.json');
const fixtureFile = join(here, 'example/fixture.json');
const base64 = (bytes) => Buffer.from(bytes).toString('base64');
const bytes = (text) => new Uint8Array(Buffer.from(text, 'base64'));
const utf8 = (text) => new TextEncoder().encode(text);
const text = (value) => new TextDecoder().decode(value);
const message = ({ type, ciphertext }) => ({ type, ciphertext: base64(ciphertext) });
const decode = ({ type, ciphertext }) => ({ type, ciphertext: bytes(ciphertext) });

/** The pieces of the result in the log, or nothing while some are missing. */
function readResult() {
  const pieces = new Map();
  let count = Infinity;
  for (const [, i, n, piece] of readFileSync(log, 'utf8').matchAll(/CHATLY-RESULT (\d+)\/(\d+) ([\w+/=]+)/g)) {
    pieces.set(Number(i), piece);
    count = Number(n);
  }
  if (pieces.size !== count) return undefined;
  const joined = Array.from({ length: count }, (_, i) => pieces.get(i + 1)).join('');
  return JSON.parse(decodeURIComponent(Buffer.from(joined, 'base64').toString()));
}

const [command, log, start] = process.argv.slice(2);
if (command === 'complete') process.exit(readResult() ? 0 : 1);

// Imported here, because "complete" runs often
const { vodozemac: web } = await import('../build/node/sdk-web.mjs');
await web.loadVodozemac();

if (command === 'prepare') {
  const bob = web.OlmAccount.create();
  const [forPhone, forCarol] = bob.generateOneTimeKeys(2);
  bob.markKeysAsPublished();
  const carol = web.OlmAccount.create();
  const saved = carol.createOutboundSession(bob.identityKey, forCarol);
  const { session } = bob.createInboundSession(carol.identityKey, saved.encrypt(utf8('first')));
  const toSavedSession = message(session.encrypt(utf8('hello from the web')));
  const group = web.MegolmOutboundSession.create();
  const sessionKey = group.exportSessionKey();
  writeFileSync(fixtureFile, JSON.stringify({
    web: { identityKey: bob.identityKey, signingKey: bob.signingKey, oneTimeKey: forPhone, signature: bob.sign(utf8('signed on the web')) },
    savedSession: base64(saved.exportSecretState()),
    toSavedSession,
    group: { sessionKey, message: base64(group.encrypt(utf8('hello group'))) },
  }));
  writeFileSync(secretFile, JSON.stringify({ account: base64(bob.exportSecretState()), session: base64(session.exportSecretState()) }));
  console.log('Wrote example/fixture.json');
} else if (command === 'verify') {
  const result = readResult();
  if (!result) throw new Error('The app did not log its whole result');
  if (result.error) throw new Error(`On the phone: ${result.error}`);

  const secret = JSON.parse(readFileSync(secretFile, 'utf8'));
  const { identityKey, toWeb, answer, group, largeMessageMs } = result.encryption;
  const bob = web.OlmAccount.fromSecretState(bytes(secret.account));
  assert.equal(text(bob.createInboundSession(identityKey, decode(toWeb)).plaintext), 'hello from the phone');
  const session = web.OlmSession.fromSecretState(bytes(secret.session));
  assert.equal(text(session.decrypt(decode(answer))), 'continued on the phone');
  const receiver = web.MegolmInboundSession.fromSessionKey(group.sessionKey);
  assert.equal(receiver.firstKnownIndex, 0);
  assert.equal(text(receiver.decrypt(bytes(group.message)).plaintext), 'hello from the phone, group');
  assert.equal(result.keyStore.start, Number(start), 'The app did not find what it had saved, or found too much');
  if (result.keyStore.writeMs) console.log(`One write to the key store: ${result.keyStore.writeMs} ms`);
  console.log(`OK, start ${start}: the phone and the web version read each other's messages (1 MB on the phone: ${largeMessageMs} ms)`);
} else {
  console.error('Use "prepare", "complete <log>" or "verify <log> <start>"');
  process.exit(1);
}
