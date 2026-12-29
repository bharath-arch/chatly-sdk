// Checks the effects for the microphone and camera in real browsers. Build first, and install
// the browsers: npx playwright install chromium firefox
//
//   node scripts/check-effects.mjs [chromium|firefox ...]
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { build } from 'esbuild';
import * as playwright from 'playwright';

const root = join(import.meta.dirname, '..');
const browsers = process.argv.length > 2 ? process.argv.slice(2) : ['chromium', 'firefox'];

const PAGE = `
import { LocalMedia } from 'chatly-sdk/calls';
import { BackgroundEffect, NoiseRemoval } from 'chatly-sdk/calls/effects';
import { base64ToBytes } from './src/crypto/utils.ts';
import { WASM_BASE64 } from './src/calls/effects/generated/wasm.ts';

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const loudness = (sound) => 10 * Math.log10(sound.reduce((sum, x) => sum + x * x, 0) / sound.length + 1e-12);
const [WIDTH, HEIGHT] = [320, 180];

/** A red person on the left, in front of stripes that could be a text */
function camera() {
  const canvas = Object.assign(document.createElement('canvas'), { width: WIDTH, height: HEIGHT });
  const context = canvas.getContext('2d');
  const draw = () => {
    for (let x = 0; x < WIDTH; x += 4) {
      context.fillStyle = x % 8 ? 'white' : 'black';
      context.fillRect(x, 0, 4, HEIGHT);
    }
    context.fillStyle = 'red';
    context.fillRect(0, 0, WIDTH / 2, HEIGHT);
  };
  draw();
  setInterval(draw, 40);
  return canvas.captureStream(25).getVideoTracks()[0];
}
/** Knows where the person is */
const segment = () => ({ width: 32, height: 18, data: Float32Array.from({ length: 32 * 18 }, (_, i) => (i % 32 < 16 ? 1 : 0)) });

/** What someone else would see: the colour on the left, and the darkest and lightest on the right */
async function look(track) {
  const video = Object.assign(document.createElement('video'), { muted: true, srcObject: new MediaStream([track]) });
  await video.play();
  await wait(500);
  const canvas = Object.assign(document.createElement('canvas'), { width: WIDTH, height: HEIGHT });
  const context = canvas.getContext('2d');
  context.drawImage(video, 0, 0);
  const at = (x, y) => [...context.getImageData(x, y, 1, 1).data.slice(0, 3)];
  const right = Array.from({ length: 80 }, (_, i) => at(220 + i, 90));
  const all = right.flat();
  return { size: [video.videoWidth, video.videoHeight], left: at(60, 90), right: right[0], contrast: Math.max(...all) - Math.min(...all) };
}

Object.assign(window, {
  /** How many dB of noise the worklet removes, as it is in the package */
  async noise() {
    const context = new OfflineAudioContext(1, 5 * 48000, 48000);
    await context.audioWorklet.addModule('/noise-worklet.js');
    const buffer = context.createBuffer(1, 5 * 48000, 48000);
    const sound = buffer.getChannelData(0);
    for (let i = 0, air = 0; i < sound.length; i++) { // A fan
      air = 0.9 * air + 0.3 * (Math.random() * 2 - 1);
      sound[i] = (0.8 * air + 0.3 * Math.sin(2 * Math.PI * 120 * i / 48000)) * 0.03;
    }
    const before = loudness(sound.subarray(48000)); // Firefox takes the buffer away when it starts
    const source = Object.assign(context.createBufferSource(), { buffer });
    const node = new AudioWorkletNode(context, 'chatly-noise', { processorOptions: { wasm: base64ToBytes(WASM_BASE64).buffer } });
    const error = new Promise((_, reject) => (node.onprocessorerror = () => reject(new Error('The worklet failed'))));
    source.connect(node).connect(context.destination);
    source.start();
    const result = (await Promise.race([context.startRendering(), error])).getChannelData(0);
    return before - loudness(result.subarray(48000));
  },
  async microphone() {
    const local = new LocalMedia();
    const failed = [];
    local.on('processor-failed', (_, error) => failed.push(String(error)));
    await local.useProcessor('microphone', new NoiseRemoval());
    await local.turnOnMicrophone();
    const first = local.microphoneTrack;
    await local.useMicrophone({ noiseSuppression: false });
    await wait(1000);
    const result = { failed, isNew: local.microphoneTrack !== first, state: local.microphoneTrack.readyState, isOn: local.isMicrophoneOn };
    local.stop();
    return result;
  },
  async missingWorklet() {
    const local = new LocalMedia();
    let failed = 0;
    local.on('processor-failed', () => failed++);
    await local.useProcessor('microphone', new NoiseRemoval({ workletUrl: '/missing.js' }));
    await local.turnOnMicrophone();
    const result = [failed, local.isMicrophoneOn];
    local.stop();
    return result;
  },
  original: () => look(camera()),
  async background(withImage) {
    const image = Object.assign(document.createElement('canvas'), { width: 10, height: 10 });
    image.getContext('2d').fillStyle = 'rgb(0, 0, 255)';
    image.getContext('2d').fillRect(0, 0, 10, 10);
    const effect = new BackgroundEffect({ segment, ...(withImage && { image }) });
    const result = await look(await effect.start(camera(), () => {}));
    effect.stop();
    return result;
  },
  /** With a model that breaks, or is slow, after some pictures. Returns the error */
  async failing(isSlow) {
    let count = 0;
    let failed;
    const failure = new Promise((resolve) => (failed = resolve));
    const effect = new BackgroundEffect({
      segment: async () => {
        if (++count > 5) {
          if (!isSlow) throw new Error('broken');
          await wait(110);
        }
        return segment();
      },
    });
    await effect.start(camera(), failed);
    return Promise.race([failure.then(({ message, reason }) => [message, reason]), wait(30_000)]);
  },
  /** A model that never answers. No picture may come out */
  async brokenFromTheStart() {
    const effect = new BackgroundEffect({ segment: () => { throw new Error('no model'); } });
    return effect.start(camera(), () => {}).then(() => 'started', (error) => error.message);
  },
});
window.ready = true;
`;

const { outputFiles: [page] } = await build({
  stdin: { contents: PAGE, resolveDir: root, loader: 'ts' },
  bundle: true, write: false, format: 'esm', platform: 'browser', target: 'es2022', logLevel: 'error',
});
const files = { '/page.js': page.contents, '/noise-worklet.js': readFileSync(join(root, 'dist/calls/noise-worklet.js')) };
const web = createServer(({ url }, response) => {
  const isPage = url === '/';
  response.writeHead(isPage || files[url] ? 200 : 404, { 'Content-Type': isPage ? 'text/html' : 'text/javascript' });
  response.end(isPage ? '<!doctype html><link rel="icon" href="data:,"><script type="module" src="/page.js"></script>' : files[url]);
});
await new Promise((resolve) => web.listen(0, '127.0.0.1', resolve));

const OPTIONS = {
  chromium: { args: ['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream', '--autoplay-policy=no-user-gesture-required'] },
  firefox: { firefoxUserPrefs: { 'media.navigator.streams.fake': true, 'media.navigator.permission.disabled': true, 'media.autoplay.default': 0, 'media.autoplay.blocking_policy': 0 } },
};
function check(isRight, what, actual) {
  if (!isRight) throw new Error(`${what}: ${JSON.stringify(actual)}`);
}

async function run(name) {
  const executablePath = process.env[`${name.toUpperCase()}_PATH`];
  const browser = await playwright[name].launch({ ...OPTIONS[name], ...(executablePath && { executablePath }) });
  try {
    const page = await (await browser.newContext()).newPage();
    await page.goto(`http://127.0.0.1:${web.address().port}/`);
    await page.bringToFront();
    await page.waitForFunction('window.ready');

    const removed = await page.evaluate(() => noise());
    check(removed > 20, 'dB of noise that the worklet removes', removed);
    const microphone = await page.evaluate(() => microphone());
    check(microphone.isNew && microphone.state === 'live' && microphone.isOn && microphone.failed.length === 0, 'a microphone without noise', microphone);
    const missing = await page.evaluate(() => missingWorklet());
    check(missing.join() === '1,true', 'the microphone works without the worklet', missing);

    const isNear = (actual, expected) => actual.every((value, i) => Math.abs(value - expected[i]) < 40);
    // The first shows that this check would notice a background
    const original = await page.evaluate(() => original());
    check(original.contrast > 180, 'the stripes are there', original);
    const blurred = await page.evaluate(() => background(false));
    check(isNear(blurred.left, [255, 0, 0]) && blurred.contrast < 40 && blurred.size.join() === '320,180', 'a blurred background', blurred);
    const replaced = await page.evaluate(() => background(true));
    check(isNear(replaced.left, [255, 0, 0]) && isNear(replaced.right, [0, 0, 255]) && replaced.contrast < 256, 'another background', replaced);
    const broken = await page.evaluate(() => failing(false));
    check(broken?.[1] === 'not-supported', 'a model that breaks', broken);
    const slow = await page.evaluate(() => failing(true));
    check(slow?.[1] === 'too-slow', 'a model that is too slow', slow);
    const never = await page.evaluate(() => brokenFromTheStart());
    check(never === 'no model', 'a model that does not work at all', never);
    console.log(`OK: effects in ${name} ${browser.version()}, ${Math.round(removed)} dB of noise removed`);
  } finally {
    await browser.close();
  }
}

try {
  for (const name of browsers) await run(name);
} finally {
  web.close();
}
