import { alwaysEncrypted } from '../src/calls/livekit/alwaysEncrypted.js';

describe('what the worker is told', () => {
  it.each(['decode', 'setEncrypted', 'updateCodec'])('%s always says that media is encrypted', (kind) => {
    for (const encrypted of [false, true, undefined]) {
      expect(alwaysEncrypted({ kind, data: { trackId: 't', encrypted } })).toEqual({ kind, data: { trackId: 't', encrypted: true } });
    }
  });

  it('never turns encryption off for what the user sends', () => {
    expect(alwaysEncrypted({ kind: 'enable', data: { local: true, enabled: false } })).toEqual({ kind: 'enable', data: { local: true, enabled: true } });
  });

  it('does not accept pictures of the server', () => {
    expect(alwaysEncrypted({ kind: 'setSifTrailer', data: { trailer: new Uint8Array(4) } })).toBeUndefined();
  });

  it('leaves the rest as it is', () => {
    const message = { kind: 'setKey', data: { participantIdentity: 'alice', keyIndex: 1 } };
    expect(alwaysEncrypted(message)).toBe(message);
  });
});

it('LiveKit has no other way to say that media is not encrypted', async () => {
  const { readFileSync } = await import('node:fs');
  const source = readFileSync('node_modules/livekit-client/src/e2ee/worker/e2ee.worker.ts', 'utf8');
  // If this fails after an update, read where the new use gets its value, and extend alwaysEncrypted()
  const uses = source.match(/setEncrypted\([^)]*\)|setLocalEncryptionEnabled\([^)]*\)/g);
  expect(uses).toEqual([
    'setLocalEncryptionEnabled(data.enabled)',
    'setEncrypted(data.encrypted)',
    'setEncrypted(data.encrypted)',
    'setEncrypted(\n          data.encrypted,\n        )',
    'setEncrypted(options.encrypted)',
  ]);
});
