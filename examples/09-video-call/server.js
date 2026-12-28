import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { build } from 'esbuild';
import { InMemoryKeyDirectory } from 'chatly-sdk';
import { ChatServer } from 'chatly-sdk/server';

const read = (name) => readFileSync(new URL(name, import.meta.url));
const { outputFiles } = await build({
  entryPoints: [new URL('app.js', import.meta.url).pathname],
  bundle: true, format: 'esm', target: 'es2022', write: false,
});

const port = Number(process.env.PORT ?? 3000);
/** DEMO ONLY: who is here. A real app has a list of users */
const users = new Map();

const web = createServer(async (request, response) => {
  const name = /^\/users\/(alice|bob)$/.exec(request.url)?.[1];
  if (name && request.method === 'PUT') {
    let id = '';
    for await (const chunk of request) id += chunk;
    users.set(name, id);
    return response.writeHead(204).end();
  }
  if (name) return response.writeHead(users.has(name) ? 200 : 404).end(users.get(name));
  const isScript = request.url === '/app.js';
  response.writeHead(200, { 'Content-Type': isScript ? 'text/javascript' : 'text/html; charset=utf-8' });
  response.end(isScript ? outputFiles[0].contents : read('index.html'));
});

await ChatServer.start({
  server: web,
  keyDirectory: new InMemoryKeyDirectory(),
  authenticate: (token) => ({ userId: token }), // DEMO ONLY: check a real token here
});
web.listen(port, () => console.log(`Open http://localhost:${port}/?user=alice and /?user=bob`));
