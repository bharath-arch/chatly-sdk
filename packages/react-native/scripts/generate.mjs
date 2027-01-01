// Writes src/generated from the Rust code. Run it after changing crates/chatly-crypto-native,
// and commit the result.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const here = join(import.meta.dirname, '..');
const crate = join(here, '../../crates/chatly-crypto-native');
const target = join(here, 'src/generated');
const check = process.argv.includes('--check');
const out = check ? mkdtempSync(join(tmpdir(), 'chatly-generated-')) : target;

execFileSync('cargo', ['build', '--release', '--locked'], { cwd: crate, stdio: 'inherit' });
const file = { darwin: 'libchatly_crypto.dylib', win32: 'chatly_crypto.dll' }[process.platform] ?? 'libchatly_crypto.so';
if (!check) rmSync(out, { recursive: true, force: true });
execFileSync(
  join(here, 'node_modules/.bin/ubrn'),
  ['generate', 'jsi2', 'bindings', '--library', '--no-format', '--lib-name', 'chatly_crypto', '--ts-dir', out, join(crate, 'target/release', file)],
  { cwd: crate, stdio: 'inherit' }
);
for (const name of readdirSync(out)) {
  const code = readFileSync(join(out, name), 'utf8').replace(/[ \t]+$/gm, '');
  if (check && code !== readFileSync(join(target, name), 'utf8')) {
    console.error(`src/generated/${name} does not match the Rust code: run "npm run generate"`);
    process.exit(1);
  }
  if (!check) writeFileSync(join(out, name), code);
}
console.log(check ? 'OK: src/generated matches the Rust code' : 'Wrote src/generated');
