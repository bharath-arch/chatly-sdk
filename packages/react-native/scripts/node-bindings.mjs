// Builds the Rust code for this computer, and makes it usable in Node.js, so that the tests
// run the code that phones run. Needs Rust.
import { execFileSync } from 'node:child_process';
import { mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { build } from 'esbuild';

const here = join(import.meta.dirname, '..');
const sdk = join(here, '../..');
const crate = join(sdk, 'crates/chatly-crypto-native');
const out = join(here, 'build/node');
const run = (command, args, cwd) => execFileSync(command, args, { cwd, stdio: 'inherit' });

run('cargo', ['build', '--release', '--locked'], crate);
const file = { darwin: 'libchatly_crypto.dylib', win32: 'chatly_crypto.dll' }[process.platform] ?? 'libchatly_crypto.so';
const library = join(crate, 'target/release', file);

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
// From the crate, where it finds uniffi.toml
run(join(here, 'node_modules/.bin/ubrn'), ['generate', 'napi', 'bindings', '--library', '--lib-absolute', '--no-format', '--ts-dir', join(out, 'ts'), library], crate);

const options = { bundle: true, platform: 'node', target: 'node22', logLevel: 'error', nodePaths: [join(here, 'node_modules')] };
await build({
  ...options, format: 'cjs', outfile: join(out, 'native.cjs'), external: ['@ubjs/node'],
  alias: { 'chatly-sdk/native': join(sdk, 'src/native.ts') },
  stdin: {
    resolveDir: out, loader: 'ts',
    contents: `import * as bindings from './ts/chatly_crypto';
import { createNativeCrypto } from '../../src/nativeCrypto';
import { createKeyStoreClass } from '../../src/keyStore';
bindings.default.initialize();
export const crypto = createNativeCrypto(bindings as any);
export const keyStoreClass = (keys: any) => createKeyStoreClass(bindings as any, keys);
export { ConfigError, EncryptionError, StorageError } from 'chatly-sdk/native';`,
  },
});
// The SDK twice: each copy decides on its own whether it uses native code
for (const name of ['web', 'native']) {
  await build({
    ...options, format: 'esm', outfile: join(out, `sdk-${name}.mjs`), external: ['ws', 'events'],
    stdin: { resolveDir: sdk, loader: 'ts', contents: `export * from './src/index.ts'; export * as vodozemac from './src/crypto/vodozemac/index.ts';` },
  });
}
