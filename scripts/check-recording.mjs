// Records in real browsers, plays the file, and looks at it. Build first, and install
// the browsers: npx playwright install chromium firefox
//
//   node scripts/check-recording.mjs [chromium|firefox ...]
import { createServer } from 'node:http';
import { join } from 'node:path';
import { build } from 'esbuild';
import * as playwright from 'playwright';

const root = join(import.meta.dirname, '..');
const browsers = process.argv.length > 2 ? process.argv.slice(2) : ['chromium', 'firefox'];

const PAGE = `
import { Recording } from './src/calls/recording.ts';
import { RecordingFile } from 'chatly-sdk/calls';

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
function picture(color) {
  const canvas = Object.assign(document.createElement('canvas'), { width: 320, height: 240 });
  const context = canvas.getContext('2d');
  setInterval(() => { context.fillStyle = color; context.fillRect(0, 0, 320, 240); }, 40);
  return canvas.captureStream(25).getVideoTracks()[0];
}
const person = (userId, color, sound) => ({
  userId, name: undefined, media: { camera: true, screen: false },
  streams: { microphone: new MediaStream(sound ? [sound] : []), camera: new MediaStream([picture(color)]), screen: new MediaStream() },
});

Object.assign(window, {
  async record() {
    await RecordingFile.removeAll();
    const sound = (await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: false, noiseSuppression: false, autoGainControl: false } })).getAudioTracks()[0];
    // Four people in a grid: me, and three others
    const call = {
      participants: [person('green', '#0f0', sound), person('blue', '#00f'), person('white', '#fff')],
      activeSpeaker: undefined, pinned: undefined, local: { cameraTrack: picture('#f00'), microphoneTrack: undefined }, screen: { localStream: undefined },
    };
    const target = await RecordingFile.create();
    let pieces = 0;
    const recording = new Recording(call, 'me', { to: { write: (piece) => { pieces++; return target.write(piece); }, close: () => target.close() }, nameOf: (id) => id });
    const clock = [];
    const begin = performance.now();
    await recording.start();
    const ticks = setInterval(() => clock.push([Math.round(performance.now() - begin), Math.round(recording.mixer.currentTime * 1000)]), 500);
    await wait(4000);
    // Then one shares a screen
    const [green] = call.participants;
    green.streams.screen = new MediaStream([picture('#ff0')]);
    green.media.screen = true;
    await wait(4000);
    clearInterval(ticks);
    const end = await recording.stop();
    const file = await target.file('call.webm', recording.mimeType);

    const video = Object.assign(document.createElement('video'), { muted: true, src: URL.createObjectURL(file) });
    await video.play();
    const canvas = Object.assign(document.createElement('canvas'), { width: 1280, height: 720 });
    const context = canvas.getContext('2d');
    const at = (x, y) => [...context.getImageData(x, y, 1, 1).data.slice(0, 3)].map((value) => (value > 128 ? 1 : 0)).join('');
    const look = (...places) => { context.drawImage(video, 0, 0); return places.map(([x, y]) => at(x, y)); };
    await wait(2500);
    const grid = look([320, 180], [960, 180], [320, 540], [960, 540]);
    await new Promise((resolve) => (video.onended = resolve));
    const shared = look([512, 360], [1150, 72], [1150, 216], [1150, 360], [1150, 504]);
    const seconds = video.currentTime;

    const decoded = await new OfflineAudioContext(1, 48000, 48000).decodeAudioData(await file.arrayBuffer());
    const samples = decoded.getChannelData(0);
    const loudness = 10 * Math.log10(samples.reduce((sum, x) => sum + x * x, 0) / samples.length + 1e-12);
    await target.remove();
    return { clock: clock.join(' '), end, type: file.type, size: file.size, pieces, size2: [video.videoWidth, video.videoHeight], grid, shared, seconds, loudness, soundSeconds: decoded.duration };
  },
});
window.ready = true;
`;

const { outputFiles: [page] } = await build({
  stdin: { contents: PAGE, resolveDir: root, loader: 'ts' },
  bundle: true, write: false, format: 'esm', platform: 'browser', target: 'es2022', logLevel: 'error',
});
const files = { '/page.js': page.contents };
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

    const result = await page.evaluate(() => record());
    console.log(JSON.stringify(result));
    check(result.end.reason === 'stopped' && result.pieces >= 5 && result.size > 10_000, 'it is written in pieces', result);
    check(result.size2.join() === '1280,720' && Math.abs(result.seconds - 8) < 1.5 && Math.abs(result.soundSeconds - 8) < 1.5, 'its size and length', result);
    check(result.grid.join() === '100,010,001,111', 'me, green, blue and white in a grid', result);
    check(result.shared.join() === '110,100,010,001,111', 'the yellow screen, and people next to it', result);
    check(result.loudness > -60, 'sound', result);
    console.log(`OK: a recording in ${name} ${browser.version()}, ${result.type}, ${result.seconds.toFixed(1)} s`);
  } finally {
    await browser.close();
  }
}

try {
  for (const name of browsers) await run(name);
} finally {
  web.close();
}
