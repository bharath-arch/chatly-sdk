// Checks the documentation: every TypeScript example must compile against the built packages,
// links to files and headings must work, docs/api must match the code, and the programs in
// examples/ must run, except those that need a database. Build first.
import { execFileSync, spawnSync } from 'node:child_process';
import {
  existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { dirname, join, relative } from 'node:path';

const root = join(import.meta.dirname, '..');
const problems = [];
const directory = mkdtempSync(join(root, 'node_modules', '.docs-'));

/** Examples continue one another, so names that an earlier one made are allowed to be missing */
const UNKNOWN_NAME = /error TS(2304|2552|2503|18004|2307|2580|2593|2874):/;

/** The anchors that GitHub makes: from headings, with a number if one repeats, and from IDs */
function anchors(path) {
  const text = readFileSync(path, 'utf8').replace(/^```.*?^```/gms, '');
  const result = new Set([...text.matchAll(/ id="([^"]+)"/g)].map(([, id]) => id));
  const counts = new Map();
  for (const [, title] of text.matchAll(/^#{1,6} (.+)$/gm)) {
    const plain = title.toLowerCase().replace(/\[([^\]]*)\]\([^)]*\)/g, '$1');
    const slug = plain.replace(/\uFE0F/g, '').replace(/[^\p{L}\p{N}_\- ]/gu, '').replace(/ /g, '-');
    const count = counts.get(slug) ?? 0;
    counts.set(slug, count + 1);
    result.add(count === 0 ? slug : `${slug}-${count}`);
  }
  return result;
}

try {
  const tracked = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard', '*.md'], { cwd: root, encoding: 'utf8' });
  const files = tracked.split('\n').filter((file) => file && existsSync(join(root, file)));

  const origins = new Map();
  for (const file of files.filter((name) => /^(README|docs\/migration.*|docs\/server|docs\/calls|SECURITY)\.md$/.test(name))) {
    const text = readFileSync(join(root, file), 'utf8');
    for (const match of text.matchAll(/^( *)```(?:typescript|tsx)\n(.*?)^ *```/gms)) {
      const line = text.slice(0, match.index).split('\n').length;
      const name = `${file.replace(/\W/g, '_')}_${line}.tsx`;
      origins.set(name, { file, line });
      writeFileSync(join(directory, name), `${match[2]}\nexport {};\n`);
    }
  }
  // What examples use without making it, so that wrong calls are noticed
  writeFileSync(join(directory, 'globals.d.ts'), `
    import type * as C from 'chatly-sdk';
    import type { Call, CallManager } from 'chatly-sdk/calls';
    declare global {
      const sdk: C.ChatSDK, transport: C.WebSocketClient, options: any;
      const session: C.ChatSession, groupSession: C.GroupSession, message: C.Message;
      const user: C.UserProfile, currentUser: C.UserProfile, contact: C.UserProfile;
      const keyStore: C.KeyStore, keyDirectory: C.KeyDirectoryAdapter, storage: C.StorageProvider;
      const calls: CallManager, call: Call;
      const file: File, legacyUser: C.LegacyUser & { createdAt: number }, visibleMessages: C.Message[];
      const getToken: () => Promise<string>;
    }
  `);
  writeFileSync(join(directory, 'package.json'), '{"type":"module"}');
  writeFileSync(join(directory, 'tsconfig.json'), JSON.stringify({
    compilerOptions: {
      noEmit: true, strict: true, noImplicitAny: false, target: 'es2022', module: 'esnext', moduleResolution: 'bundler', jsx: 'react',
      skipLibCheck: true, types: ['node'], lib: ['es2023', 'dom'],
      paths: {
        'chatly-sdk': [join(root, 'dist/index.d.ts')], 'chatly-sdk/*': [join(root, 'dist/*.d.ts')],
        'chatly-sdk/calls': [join(root, 'dist/calls/index.d.ts')],
        'chatly-sdk/calls/livekit': [join(root, 'dist/calls/livekit.d.ts')],
        'chatly-sdk/calls/effects': [join(root, 'dist/calls/effects.d.ts')],
        'chatly-sdk/server': [join(root, 'dist/server/index.d.ts')],
      },
    },
    include: ['*.tsx', 'globals.d.ts'],
  }));
  const { stdout } = spawnSync('node', [join(root, 'node_modules/typescript/bin/tsc'), '-p', directory], { cwd: directory, encoding: 'utf8' });
  for (const output of stdout.split('\n')) {
    const match = /^(?:.*\/)?([^/(]+\.tsx)\((\d+),\d+\): (.*)$/.exec(output);
    if (!match || UNKNOWN_NAME.test(output)) continue;
    const { file, line } = origins.get(match[1]);
    problems.push(`${file}:${line + Number(match[2])}: ${match[3]}`);
  }

  for (const file of files) {
    const path = join(root, file);
    const text = readFileSync(path, 'utf8').replace(/^ *```.*?^ *```/gms, (code) => code.replace(/[^\n]/g, ''));
    for (const { 1: link, index } of text.matchAll(/\]\(([^)\s]+)\)/g)) {
      if (/^[a-z]+:/.test(link)) continue;
      const [target, anchor] = link.split('#');
      const linked = target ? join(dirname(path), decodeURI(target)) : path;
      const where = `${file}:${text.slice(0, index).split('\n').length}`;
      if (!existsSync(linked)) problems.push(`${where}: ${link} does not exist`);
      else if (anchor && statSync(linked).isFile() && linked.endsWith('.md') && !anchors(linked).has(decodeURIComponent(anchor))) {
        problems.push(`${where}: ${relative(root, linked)} has no heading #${anchor}`);
      }
    }
  }

  const generated = join(directory, 'api');
  const typedoc = spawnSync('node', [join(root, 'node_modules/typedoc/bin/typedoc'), '--out', generated], { cwd: root, encoding: 'utf8' });
  if (typedoc.status !== 0) problems.push(typedoc.stdout + typedoc.stderr);
  const pages = (path) => existsSync(path) ? readdirSync(path, { recursive: true }).filter((name) => name.endsWith('.md')).sort() : [];
  const published = join(root, 'docs/api');
  const same = JSON.stringify(pages(generated)) === JSON.stringify(pages(published)) &&
    pages(generated).every((name) => readFileSync(join(generated, name), 'utf8') === readFileSync(join(published, name), 'utf8'));
  if (!same) problems.push('docs/api does not match the code. Run: npm run docs');

  mkdirSync(join(directory, 'node_modules'), { recursive: true });
  symlinkSync(root, join(directory, 'node_modules/chatly-sdk'), 'dir');
  const programs = readdirSync(join(root, 'examples')).filter((name) => existsSync(join(root, 'examples', name, 'index.js')));
  let ran = 0;
  for (const name of programs) {
    const source = readFileSync(join(root, 'examples', name, 'index.js'), 'utf8');
    if (/from 'pg'/.test(source)) continue;
    writeFileSync(join(directory, `${name}.mjs`), source);
    const run = spawnSync('node', [`${name}.mjs`], { cwd: directory, encoding: 'utf8', timeout: 30_000 });
    // The examples print errors instead of ending with one
    if (run.status !== 0 || run.stderr) problems.push(`examples/${name}: ${(run.stderr || `ended with ${run.status}`).slice(0, 500)}`);
    ran++;
  }

  if (problems.length > 0) {
    console.error(problems.join('\n'));
    process.exitCode = 1;
  } else {
    console.log(`OK: ${origins.size} examples compile, ${ran} programs run, links work, and docs/api is up to date`);
  }
} finally {
  rmSync(directory, { recursive: true, force: true });
}
