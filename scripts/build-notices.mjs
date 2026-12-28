// Collects the licenses of the packages inside dist/calls/livekit.js. Run after updating
// livekit-client: node scripts/build-notices.mjs
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { build } from 'esbuild';

const root = join(import.meta.dirname, '..');
const { metafile } = await build({
  stdin: { contents: "import * as client from 'livekit-client'; import 'livekit-client/e2ee-worker'; console.log(client);", resolveDir: root },
  absWorkingDir: root, bundle: true, write: false, metafile: true, platform: 'browser', format: 'esm',
});
const files = Object.keys(metafile.inputs).flatMap((file) => {
  // LiveKit's files contain its dependencies already, so take what their source maps list
  const map = `${join(root, file)}.map`;
  return existsSync(map) ? [file, ...JSON.parse(readFileSync(map, 'utf8')).sources] : [file];
});
const names = new Set(files.flatMap((file) => {
  const inModules = file.split('node_modules/').pop();
  if (!file.includes('node_modules/') || inModules.startsWith('.pnpm')) return [];
  return [inModules.split('/').slice(0, inModules.startsWith('@') ? 2 : 1).join('/')];
}));

names.add('@livekit/protocol'); // Compiled in, but not listed in the source maps

const notices = [];
for (const name of [...names].sort()) {
  const directory = [join(root, 'node_modules', name), join(root, 'node_modules/livekit-client/node_modules', name)].find(existsSync);
  if (!directory) {
    notices.push(`${name}\n\n(Not installed here. See https://www.npmjs.com/package/${name})`);
    continue;
  }
  const { version, license } = JSON.parse(readFileSync(join(directory, 'package.json'), 'utf8'));
  const file = readdirSync(directory).find((entry) => /^(licen[sc]e|copying)/i.test(entry));
  notices.push(`${name} ${version} (${license})\n\n${file ? readFileSync(join(directory, file), 'utf8').trim() : ''}`);
}
writeFileSync(
  join(root, 'src/calls/livekit/THIRD_PARTY_NOTICES.txt'),
  `chatly-sdk/calls/livekit contains code of these packages.\n\n${notices.join(`\n\n${'-'.repeat(80)}\n\n`)}\n`
);
console.log(`OK: ${[...names].sort().join(', ')}`);
