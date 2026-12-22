// Checks that a release tag matches a package, and prints what the publish workflow needs.
//
//   v3.0.0            chatly-sdk 3.0.0, as "latest"
//   v3.0.0-beta.1     chatly-sdk 3.0.0-beta.1, as "beta"
//   server-v0.1.0     @chatly/server 0.1.0, as "latest"
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const fail = (message) => {
  console.error(message);
  process.exit(1);
};

const root = join(import.meta.dirname, '..');
const read = (path) => JSON.parse(readFileSync(join(root, path), 'utf8'));

const match = /^(server-)?v(\d+\.\d+\.\d+(?:-([a-z]+)(?:\.\d+)?)?)$/.exec(process.argv[2] ?? '');
if (!match) fail(`"${process.argv[2]}" is not a release tag, such as v3.0.0 or server-v0.1.0`);
const [, server, version, prerelease] = match;

const directory = server ? 'packages/server' : '.';
const actual = read(join(directory, 'package.json')).version;
if (actual !== version) fail(`The tag says ${version}, but ${directory}/package.json says ${actual}`);

const heading = `## ${server ? '@chatly/server' : 'chatly-sdk'} ${version} `;
if (!readFileSync(join(root, 'CHANGELOG.md'), 'utf8').split('\n').some((line) => `${line} `.startsWith(heading))) {
  fail(`CHANGELOG.md has no "${heading.trim()}" section`);
}

console.log(`directory=${directory}`);
console.log(`dist-tag=${prerelease ?? 'latest'}`);
