import {
  ChatSDK, InMemoryGroupStore, InMemoryKeyStore, InMemoryMessageStore, InMemoryUserStore,
  serverIceServers, ServerKeyDirectory, WebSocketClient,
} from 'chatly-sdk';
import { CallManager, canShareScreen, MediaError } from 'chatly-sdk/calls';

const $ = (id) => document.getElementById(id);
const show = (id, isVisible) => { $(id).hidden = !isVisible; };
const say = (text) => { $('status').textContent = text; };

// DEMO ONLY: the name in the address decides who you are
const me = new URLSearchParams(location.search).get('user') === 'bob' ? 'bob' : 'alice';
const other = me === 'alice' ? 'bob' : 'alice';

const transport = new WebSocketClient(location.origin.replace(/^http/, 'ws'), { getToken: (userId) => userId });
const sdk = new ChatSDK({
  transport,
  keyDirectory: new ServerKeyDirectory(transport),
  keyStore: new InMemoryKeyStore(), // DEMO ONLY: use IndexedDBKeyStore, so that keys survive a reload
  userStore: new InMemoryUserStore(),
  messageStore: new InMemoryMessageStore(),
  groupStore: new InMemoryGroupStore(),
});
sdk.on('error', (error) => console.warn(error));

let current;

function render() {
  const state = current?.state ?? 'ended';
  const isOver = state === 'ended';
  const rings = state === 'ringing' && current.direction === 'incoming';
  show('call', isOver);
  show('accept', rings);
  show('end', !isOver);
  $('end').textContent = rings ? 'Decline' : 'End';
  for (const button of document.querySelectorAll('.in-call')) button.hidden = !current?.isAccepted;
  if (!canShareScreen()) show('screen', false);

  $('microphone').textContent = current?.local.isMicrophoneOn ? 'Mute' : 'Unmute';
  $('camera').textContent = current?.local.isCameraOn ? 'Turn camera off' : 'Turn camera on';
  $('screen').textContent = current?.screen.isOn ? 'Stop sharing' : 'Share screen';

  const own = !isOver && current.local.cameraTrack;
  const ownVideo = $('own').querySelector('video');
  if (own && ownVideo.srcObject?.getTracks()[0] !== own) ownVideo.srcObject = new MediaStream([own]);
  show('own', Boolean(own));

  const streams = current?.remoteStreams;
  if (streams && $('sound').srcObject !== streams.microphone) {
    $('sound').srcObject = streams.microphone;
    $('their-camera').querySelector('video').srcObject = streams.camera;
    $('their-screen').querySelector('video').srcObject = streams.screen;
  }
  show('their-camera', !isOver && current.remoteMedia.camera);
  show('their-screen', !isOver && current.remoteMedia.screen);
  say(isOver ? (current ? `The call is over (${current.endReason})` : `You are ${me}`) : `${other}: ${state}`);
}

function follow(call) {
  current = call;
  for (const event of ['state', 'remote-media']) call.on(event, render);
  call.local.on('change', render);
  call.screen.on('change', render);
  render();
}

/** Runs an action, and says why it did not work */
const attempt = (action) => async () => {
  try {
    await action();
  } catch (error) {
    if (!(error instanceof MediaError) || error.reason !== 'cancelled') say(error.message);
  }
};
const turnOnDevices = async (call) => {
  await call.local.turnOnMicrophone();
  await call.local.turnOnCamera();
};

async function main() {
  const user = await sdk.createUser(me);
  await sdk.setCurrentUser(user);
  await sdk.publishKeys();
  await fetch(`/users/${me}`, { method: 'PUT', body: user.id }); // So that the other window finds us

  const calls = new CallManager(sdk, { iceServers: serverIceServers(transport) });
  calls.on('incoming', follow);
  calls.on('missed', () => say(`You missed a call from ${other}`));

  $('call').onclick = attempt(async () => {
    const response = await fetch(`/users/${other}`);
    if (!response.ok) return say(`Open this page as ${other} first`);
    follow(await calls.call(await response.text(), { video: true }));
    await turnOnDevices(current);
  });
  $('accept').onclick = attempt(async () => {
    await current.accept();
    await turnOnDevices(current);
  });
  $('end').onclick = () => current.end();
  $('microphone').onclick = attempt(() =>
    current.local.isMicrophoneOn ? current.local.mute() : current.local.turnOnMicrophone());
  $('camera').onclick = attempt(() =>
    current.local.isCameraOn ? current.local.turnOffCamera() : current.local.turnOnCamera());
  $('screen').onclick = attempt(() => (current.screen.isOn ? current.screen.stop() : current.screen.start()));
  render();
}

main().catch((error) => say(error.message));
