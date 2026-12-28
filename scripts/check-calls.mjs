// Two people call each other in real browsers, through the real server, with fake cameras.
// Build first, and install the browsers: npx playwright install chromium firefox
//
// With coturn installed (apt install coturn), one call also goes through a TURN server.
//
//   node scripts/check-calls.mjs [chromium|firefox ...]
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { build } from 'esbuild';
import * as playwright from 'playwright';
import { InMemoryKeyDirectory } from '../dist/index.js';
import { ChatServer, createTurnServer } from '../dist/server/index.js';

const root = join(import.meta.dirname, '..');
const browsers = process.argv.length > 2 ? process.argv.slice(2) : ['chromium', 'firefox'];

const PAGE = `
import * as sdk from 'chatly-sdk';
import * as media from 'chatly-sdk/calls';
const { CallManager } = media;
const port = new URLSearchParams(location.search).get('port');
const transport = new sdk.WebSocketClient('ws://127.0.0.1:' + port, { getToken: (id) => id });
const chat = new sdk.ChatSDK({
  transport, keyStore: new sdk.IndexedDBKeyStore(), keyDirectory: new sdk.ServerKeyDirectory(transport),
  userStore: new sdk.InMemoryUserStore(), messageStore: new sdk.InMemoryMessageStore(), groupStore: new sdk.InMemoryGroupStore(),
  logLevel: sdk.LogLevel.NONE,
});
chat.on('error', () => {});
Object.assign(window, {
  chat, media, transport, incoming: [], missed: [],
  async start(name) {
    const saved = localStorage.getItem('user');
    const user = saved ? JSON.parse(saved) : await chat.createUser(name);
    localStorage.setItem('user', JSON.stringify(user));
    await chat.setCurrentUser(user);
    await chat.publishKeys();
    window.calls = new CallManager(chat, {
      iceServers: sdk.serverIceServers(transport), relayOnly: new URLSearchParams(location.search).has('relay'),
    });
    calls.on('incoming', (call) => { incoming.push(call); window.call = call; });
    calls.on('missed', (call) => missed.push(call));
    return user.id;
  },
  /** Whether pictures arrive: plays the stream, and waits until the time moves on */
  async plays(source) {
    const video = document.createElement('video');
    Object.assign(video, { muted: true, playsInline: true, srcObject: call.remoteStreams[source] });
    document.body.append(video);
    await video.play();
    const start = video.currentTime;
    for (let i = 0; i < 100; i++) {
      if (video.currentTime > start && video.videoWidth > 0) return video.videoWidth;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    throw new Error('No picture from ' + source);
  },
  /** What kind of address this side of the connection uses: "relay" is a TURN server */
  async route() {
    const report = await call.connection.peer.getStats();
    const all = [...report.values()];
    const pair = report.get(all.find(({ type }) => type === 'transport')?.selectedCandidatePairId)
      ?? all.find(({ type, selected }) => type === 'candidate-pair' && selected);
    return report.get(pair.localCandidateId).candidateType;
  },
  /** Whether sound arrives that is not silence. Machines without speakers cannot play it, so this asks WebRTC */
  async hears() {
    const audio = new Audio(); // Browsers decode remote sound only for an element that plays it
    audio.srcObject = call.remoteStreams.microphone;
    await audio.play();
    const [track] = call.remoteStreams.microphone.getAudioTracks();
    let stats;
    for (let i = 0; i < 100; i++) {
      const report = await call.connection.peer.getReceivers().find((receiver) => receiver.track === track).getStats();
      stats = [...report.values()].find(({ type }) => type === 'inbound-rtp');
      if (stats?.totalAudioEnergy > 0) return true;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    throw new Error('Silence: ' + JSON.stringify({ stats, muted: track.muted, played: audio.currentTime }));
  },
});
window.ready = true;
`;

const bundle = await build({
  stdin: { contents: PAGE, resolveDir: root, loader: 'ts' },
  bundle: true, write: false, format: 'esm', platform: 'browser', target: 'es2022',
});
const web = createServer((request, response) => {
  const isScript = request.url === '/page.js';
  response.writeHead(200, { 'Content-Type': isScript ? 'text/javascript' : 'text/html' });
  response.end(isScript ? bundle.outputFiles[0].text : '<!doctype html><title>Calls</title><link rel="icon" href="data:,"><script type="module" src="/page.js"></script>');
});
await new Promise((resolve) => web.listen(0, '127.0.0.1', resolve));

const TURN = { port: 34780, secret: 'only for this check' };
const hasTurn = !spawnSync('turnserver', ['--version']).error;
if (!hasTurn && process.env.CI) throw new Error('coturn is not installed');
const turn = hasTurn && spawn('turnserver', [
  '-n', '--use-auth-secret', `--static-auth-secret=${TURN.secret}`, '--realm=example.com', `--listening-port=${TURN.port}`,
  '--listening-ip=127.0.0.1', '--relay-ip=127.0.0.1', '--allow-loopback-peers', '--no-tls', '--no-dtls', '--no-cli',
  '--min-port=50000', '--max-port=50100', '--log-file=stdout', '--pidfile=/tmp/chatly-turn.pid', '--userdb=/tmp/chatly-turn.db',
], { stdio: 'ignore' });

const OPTIONS = {
  chromium: { args: ['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream', '--autoplay-policy=no-user-gesture-required',
    '--auto-select-desktop-capture-source=Calls'] },
  firefox: {
    firefoxUserPrefs: {
      'media.navigator.streams.fake': true, 'media.navigator.permission.disabled': true, 'media.autoplay.default': 0,
      // Otherwise it hides local addresses behind names that a test machine cannot resolve
      'media.peerconnection.ice.obfuscate_host_addresses': false, 'media.peerconnection.ice.loopback': true,
    },
  },
};

function equal(actual, expected, what) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`${what}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

async function check(name) {
  const server = await ChatServer.start({
    port: 0, host: '127.0.0.1', keyDirectory: new InMemoryKeyDirectory(), authenticate: (token) => ({ userId: token }),
    getIceServers: () => (hasTurn ? [createTurnServer({ urls: `turn:127.0.0.1:${TURN.port}?transport=udp`, secret: TURN.secret })] : []),
  });
  const executablePath = process.env[`${name.toUpperCase()}_PATH`];
  const browser = await playwright[name].launch({ ...OPTIONS[name], ...(executablePath && { executablePath }) });
  try {
    const problems = [];
    const open = async (context, user, query = '') => {
      const page = await context.newPage();
      page.on('pageerror', (error) => problems.push(String(error)));
      // Playwright waits forever for a promise in the page. Say which one it is instead
      const evaluate = page.evaluate.bind(page);
      page.evaluate = (code, ...rest) => {
        let timer;
        const late = new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error(`Takes too long: ${code}`)), 30_000);
        });
        return Promise.race([evaluate(code, ...rest), late]).finally(() => clearTimeout(timer));
      };
      await page.goto(`http://127.0.0.1:${web.address().port}/?port=${server.port}${query}`);
      await page.waitForFunction('window.ready');
      return { page, id: await page.evaluate((user) => start(user), user) };
    };
    const until = (page, condition) => page.waitForFunction(condition, null, { timeout: 20_000 });
    const [contextA, contextB] = [await browser.newContext(), await browser.newContext()];
    const [{ page: a }, { page: b, id: bob }] = [await open(contextA, 'alice'), await open(contextB, 'bob')];
    // Bob has a second tab, which must ring too, and stop
    const { page: tab } = await open(contextB, 'nobody');

    await a.evaluate(async (bob) => { window.call = await calls.call(bob, { video: true }); }, bob);
    await Promise.all([until(b, 'incoming.length === 1'), until(tab, 'incoming.length === 1')]);
    equal(await a.evaluate(() => call.state), 'ringing', 'the caller hears that it rings');
    await b.evaluate(() => call.accept());
    await Promise.all([a, b].map((page) => until(page, 'call.state === "connected"')));
    await until(tab, 'call.endReason === "answered-elsewhere"');

    for (const page of [a, b]) {
      await page.evaluate(async () => {
        await Promise.all([call.local.turnOnMicrophone(), call.local.turnOnCamera()]);
      });
    }
    for (const page of [a, b]) {
      await until(page, 'call.remoteMedia.camera && call.remoteMedia.microphone');
      if (!((await page.evaluate(() => plays('camera'))) > 0)) throw new Error('No picture');
      equal(await page.evaluate(() => hears()), true, 'sound arrives');
    }

    // Switching the camera, muting, and turning the camera off, as the other side sees it
    await a.bringToFront(); // Firefox lists devices only for a page that the user looks at
    const cameras = await a.evaluate(async () => (await media.listDevices()).cameras.map(({ deviceId }) => deviceId));
    await a.evaluate((deviceId) => call.local.useCamera({ deviceId, width: 640, height: 480 }), cameras.at(-1));
    await until(b, `document.querySelector('video').videoWidth === 640`);
    await a.evaluate(() => Promise.all([call.local.mute(), call.local.turnOffCamera()]));
    await until(b, '!call.remoteMedia.camera && !call.remoteMedia.microphone');
    await a.evaluate(() => call.local.turnOnMicrophone());
    await until(b, 'call.remoteMedia.microphone');
    const reason = await a.evaluate(() => call.local.useMicrophone({ deviceId: 'missing' }).catch((error) => error.reason));
    equal(reason, 'not-found', 'a microphone that does not exist');
    equal(await a.evaluate(() => call.local.isMicrophoneOn), true, 'the old microphone stays on');

    // Both share a screen at the same time. That needs a click
    for (const page of [a, b]) {
      // Without a display, Firefox has no screen to choose, so it shares a drawing instead
      if (name === 'firefox') {
        await page.evaluate(() => {
          navigator.mediaDevices.getDisplayMedia = async () => {
            const canvas = Object.assign(document.createElement('canvas'), { width: 640, height: 360 });
            const context = canvas.getContext('2d');
            setInterval(() => {
              context.fillStyle = `hsl(${performance.now() / 10} 80% 50%)`;
              context.fillRect(0, 0, 640, 360);
            }, 50);
            return canvas.captureStream();
          };
        });
      }
      await page.evaluate(() => {
        const button = Object.assign(document.createElement('button'), { textContent: 'Share' });
        button.onclick = () => call.screen.start().then(() => { window.shared = true; }, (error) => { window.shared = String(error); });
        document.body.prepend(button);
      });
    }
    await Promise.all([a, b].map((page) => page.click('button')));
    for (const page of [a, b]) {
      await until(page, 'window.shared');
      equal(await page.evaluate(() => window.shared), true, 'sharing a screen');
      await until(page, 'call.remoteMedia.screen');
      if (!((await page.evaluate(() => plays('screen'))) > 0)) throw new Error('No screen');
    }
    await a.evaluate(() => call.screen.stop());
    await until(b, '!call.remoteMedia.screen');

    const microphone = await a.evaluateHandle(() => call.local.microphoneTrack);
    await a.evaluate(() => call.end());
    await until(b, 'call.state === "ended"');
    equal(await microphone.evaluate(({ readyState }) => readyState), 'ended', 'microphone after the call');
    equal(await b.evaluate(() => [call.endReason, missed.length]), ['hung-up', 0], 'end');

    if (hasTurn) {
      const [{ page: c }, { page: d, id }] = [
        await open(await browser.newContext(), 'carol', '&relay'), await open(await browser.newContext(), 'dave'),
      ];
      await c.evaluate(async (id) => { window.call = await calls.call(id); }, id);
      await until(d, 'incoming.length === 1');
      await d.evaluate(() => call.accept());
      await Promise.all([c, d].map((page) => until(page, 'call.state === "connected"')));
      equal(await c.evaluate(() => route()), 'relay', 'way of a call that may only use a relay');
      await d.evaluate(() => call.end());
      await until(c, 'call.endReason === "hung-up"');
    }
    equal(problems, [], 'errors in the page');
    console.log(`OK: calls in ${name} ${browser.version()}${hasTurn ? ', also through a TURN server' : ''}`);
  } finally {
    await browser.close();
    await server.close();
  }
}

try {
  for (const name of browsers) await check(name);
} finally {
  web.close();
  if (turn) turn.kill();
}
