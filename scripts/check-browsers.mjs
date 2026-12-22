// Two people chat in real browsers, through the real server, with the built browser file.
// Build first, and install the browsers: npx playwright install chromium firefox
//
//   node scripts/check-browsers.mjs [chromium|firefox|webkit ...]
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import * as playwright from 'playwright';
import { InMemoryKeyDirectory } from '../dist/index.js';
import { ChatServer } from '../packages/server/dist/index.js';

const root = join(import.meta.dirname, '..');
const browsers = process.argv.length > 2 ? process.argv.slice(2) : ['chromium', 'firefox'];
const samples = JSON.parse(readFileSync(join(root, 'test/fixtures/legacy-messages.json'), 'utf8'));

/** Runs in the page. Keeps the user in localStorage and the keys in IndexedDB. */
const PAGE = `
import * as sdk from '/chatly.browser.js';
const port = new URLSearchParams(location.search).get('port');
const messageStore = new sdk.InMemoryMessageStore();
const transport = new sdk.WebSocketClient('ws://127.0.0.1:' + port, { getToken: (id) => id });
const groupStore = new sdk.InMemoryGroupStore();
const userStore = new sdk.InMemoryUserStore();
const chat = new sdk.ChatSDK({
  userStore, messageStore, groupStore, transport, readLegacyMessages: true,
  keyStore: new sdk.IndexedDBKeyStore(), keyDirectory: new sdk.ServerKeyDirectory(transport),
  logLevel: sdk.LogLevel.NONE,
});
chat.on('error', () => {});
const received = [];
const events = [];
chat.on('message:received', async (message) => {
  received.push(message.media
    ? await chat.decryptMediaMessage(message, chat.getCurrentUser()).then(({ text, media }) => text + ' ' + media.metadata.filename + ' ' + media.data)
    : await chat.decryptMessage(message, chat.getCurrentUser()));
});
for (const event of ['message:delivered', 'message:read']) chat.on(event, () => events.push(event));
Object.assign(window, { sdk, chat, received, events, userStore, groupStore,
  async start(name) {
    const saved = localStorage.getItem('user');
    const user = saved ? JSON.parse(saved) : await chat.createUser(name);
    localStorage.setItem('user', JSON.stringify(user));
    await chat.setCurrentUser(user);
    await chat.publishKeys();
    return user;
  },
  async open(contact) {
    await userStore.save(contact);
    return chat.startSession(chat.getCurrentUser(), contact);
  },
});
window.ready = true;
`;

const web = createServer((request, response) => {
  const { pathname } = new URL(request.url, 'http://localhost');
  // As strict as an app can be: only this origin, and compiling WebAssembly
  response.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' ws://127.0.0.1:*; img-src 'self'");
  const file = {
    '/': ['text/html', '<!doctype html><script type="module" src="/page.js"></script>'],
    '/favicon.ico': ['image/x-icon', ''], // Browsers ask for it by themselves
    '/page.js': ['text/javascript', PAGE],
    '/chatly.browser.js': ['text/javascript', readFileSync(join(root, 'dist/chatly.browser.js'))],
  }[pathname];
  response.writeHead(file ? 200 : 404, { 'Content-Type': file?.[0] ?? 'text/plain' }).end(file?.[1]);
});
await new Promise((resolve) => web.listen(0, '127.0.0.1', resolve));

function equal(actual, expected, what) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`${what}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

async function check(name) {
  const groups = new Map();
  const server = await ChatServer.start({
    port: 0, host: '127.0.0.1', keyDirectory: new InMemoryKeyDirectory(),
    authenticate: (token) => ({ userId: token }),
    getGroupMembers: async (id) => groups.get(id),
  });
  const executablePath = process.env[`${name.toUpperCase()}_PATH`];
  const browser = await playwright[name].launch(executablePath ? { executablePath } : {});
  try {
    const problems = [];
    const open = async () => {
      const page = await (await browser.newContext()).newPage(); // Separate storage, like two devices
      page.on('pageerror', (error) => problems.push(String(error)));
      page.on('console', (message) => message.type() === 'error' && problems.push(message.text()));
      const visit = async () => {
        await page.goto(`http://127.0.0.1:${web.address().port}/?port=${server.port}`);
        await page.waitForFunction('window.ready');
      };
      await visit();
      return { page, visit };
    };
    const waitFor = (page, list, length) =>
      page.waitForFunction(([list, length]) => window[list].length >= length, [list, length], { timeout: 15_000 });
    const send = (page, contact, text) =>
      page.evaluate(async ([contact, text]) => void (await chat.sendMessage(await window.open(contact), text)), [contact, text]);

    const [{ page: a, visit }, { page: b }] = [await open(), await open()];
    const alice = await a.evaluate(() => start('alice'));
    const bob = await b.evaluate(() => start('bob'));
    await b.evaluate((contact) => window.open(contact), alice);

    await send(a, bob, 'hi 👋');
    await waitFor(b, 'received', 1);
    await waitFor(a, 'events', 1);
    equal(await a.evaluate(() => events), ['message:delivered'], 'receipts');
    equal(
      await a.evaluate((id) => chat.getSafetyNumber(id), bob.id),
      await b.evaluate((id) => chat.getSafetyNumber(id), alice.id),
      'safety numbers'
    );

    // Alice uses two tabs at once, which share her keys
    const tab = await a.context().newPage();
    await tab.goto(a.url());
    await tab.waitForFunction('window.ready');
    await tab.evaluate(() => start('nobody'));
    const sendMany = (page, prefix) =>
      page.evaluate(async ([bob, prefix]) => {
        const session = await window.open(bob);
        await Promise.all(Array.from({ length: 20 }, (_, i) => chat.sendMessage(session, prefix + i)));
      }, [bob, prefix]);
    await Promise.all([sendMany(a, 'first '), sendMany(tab, 'second ')]);
    await waitFor(b, 'received', 41);
    const many = await b.evaluate(() => received.splice(1, 40));
    equal(new Set(many).size, 40, 'messages from two tabs');
    const inOrder = Array.from({ length: 20 }, (_, i) => i);
    for (const prefix of ['first ', 'second ']) {
      const numbers = many.filter((text) => text.startsWith(prefix)).map((text) => Number(text.slice(prefix.length)));
      equal(numbers, inOrder, `order of ${prefix}`);
    }
    await tab.close();

    // Alice reloads the page: her keys must still be there
    await visit();
    equal((await a.evaluate(() => start('nobody'))).id, alice.id, 'user after a reload');
    await send(a, bob, 'after a reload');
    await waitFor(b, 'received', 2);

    const group = await a.evaluate(async (bob) => {
      const session = await chat.createGroup('team', [chat.getCurrentUser(), bob]);
      return session.group;
    }, bob);
    groups.set(group.id, group.members.map(({ id }) => id));
    await b.evaluate((group) => groupStore.create(group), group);
    await a.evaluate(async (id) => {
      const session = await chat.loadGroup(id);
      const media = { type: 'image', data: 'AAAA', metadata: { filename: 'photo.png', mimeType: 'image/png', size: 3 } };
      await chat.sendMessage(session, 'to the team');
      await chat.sendMediaMessage(session, 'look', media);
    }, group.id);
    await waitFor(b, 'received', 4);
    equal(await b.evaluate(() => received), ['hi 👋', 'after a reload', 'to the team', 'look photo.png AAAA'], 'messages');

    // History from 2.x
    const texts = await a.evaluate(async ({ direct, groups }) => {
      const texts = [];
      const keyStore = new sdk.InMemoryKeyStore();
      const options = { keyStore, keyDirectory: new sdk.InMemoryKeyDirectory(), readLegacyMessages: true };
      const profile = (id, { publicKey }) => ({ id, username: id, identityKey: publicKey, publicKey });
      for (const { a, b, ciphertext, iv } of direct) {
        await keyStore.save({ userId: 'a', ...a });
        const session = new sdk.ChatSession('a-b', profile('a', a), profile('b', b), options);
        texts.push(await session.decrypt({ id: 'm', senderId: 'b', receiverId: 'a', type: 'text', timestamp: 1, ciphertext, iv }, session.userA));
      }
      for (const { id, ciphertext, iv } of groups) {
        const session = new sdk.GroupSession({ id, name: 'x', members: [], createdAt: 1 }, options);
        texts.push(await session.decrypt({ id: 'm', senderId: 'b', groupId: id, type: 'text', timestamp: 1, ciphertext, iv }, profile('a', direct[0].a)));
      }
      return texts;
    }, samples);
    equal(texts, [...samples.direct, ...samples.groups].map(({ text }) => text), '2.x messages');
    equal(problems, [], 'errors in the console');
    console.log(`OK: ${name} ${browser.version()}`);
  } finally {
    await browser.close();
    await server.close();
  }
}

try {
  for (const name of browsers) await check(name);
} finally {
  web.close();
}
