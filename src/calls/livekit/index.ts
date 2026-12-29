/**
 * Group calls through [LiveKit](https://livekit.io), which you can run yourself.
 * Experimental, and not independently audited.
 *
 * LiveKit's client is part of this file, in the one version that its encryption was checked
 * with.
 *
 * @module chatly-sdk/calls/livekit
 */
import {
  BaseKeyProvider,
  ConnectionQuality as LiveKitQuality,
  createKeyMaterialFromBuffer,
  DisconnectReason,
  isE2EESupported,
  LocalAudioTrack,
  LocalVideoTrack,
  LogLevel,
  ParticipantEvent,
  Room,
  RoomEvent,
  setLogLevel,
  Track,
  TrackEvent,
  VideoQuality as LiveKitVideoQuality,
} from "livekit-client";
import type { RemoteParticipant, RemoteTrackPublication } from "livekit-client";
import type { MediaSource } from "../connection.js";
import { NOTHING } from "../connection.js";
import { KEY_SLOTS } from "../mediaServer.js";
import type {
  ConnectionQuality,
  JoinRoomOptions,
  MediaRoom,
  MediaServer,
  RemoteMedia,
  RoomEndReason,
  VideoQuality,
  VideoSource,
} from "../mediaServer.js";
import type { GuardedConfiguration } from "./guardedPeerConnection.js";
import workerCode from "./worker.js?inline";

const SOURCES: Record<MediaSource, Track.Source> = {
  microphone: Track.Source.Microphone,
  camera: Track.Source.Camera,
  screen: Track.Source.ScreenShare,
  screenAudio: Track.Source.ScreenShareAudio,
};
const sourceOf = (source: Track.Source) =>
  (Object.keys(SOURCES) as MediaSource[]).find((name) => SOURCES[name] === source);

export interface LiveKitOptions {
  /**
   * Makes the worker that encrypts media. Needed only if the page's Content Security Policy
   * forbids workers from `blob:`. Then serve the file `chatly-sdk/calls/livekit-worker`, and
   * return `new Worker(url)`. It must be from the same version of this package.
   */
  createWorker?: () => Worker;
}

/** Passes the keys on. Chatly decides about them, so nothing is derived from old ones. */
class Keys extends BaseKeyProvider {
  constructor() {
    super({ sharedKey: false, ratchetWindowSize: 0, failureTolerance: -1, keyringSize: KEY_SLOTS, keySize: 256 });
  }

  async set(userId: string, index: number, key: Uint8Array): Promise<void> {
    // A copy, because the view can be part of something larger
    this.onSetEncryptionKey(await createKeyMaterialFromBuffer(new Uint8Array(key).buffer), userId, index);
  }
}

/** Connects group calls to LiveKit. */
export class LiveKitMediaServer implements MediaServer {
  constructor(private readonly options: LiveKitOptions = {}) {}

  isSupported(): boolean {
    return isE2EESupported();
  }

  async join(options: JoinRoomOptions): Promise<MediaRoom> {
    // Its messages can contain user IDs. This is our own copy, so the app's is not affected
    setLogLevel(LogLevel.silent);
    const room = new LiveKitRoom(this.options.createWorker?.() ?? createWorker(), options);
    await room.connect();
    return room;
  }
}

function createWorker(): Worker {
  const url = URL.createObjectURL(new Blob([workerCode], { type: "text/javascript" }));
  try {
    return new Worker(url);
  } finally {
    URL.revokeObjectURL(url);
  }
}

class LiveKitRoom implements MediaRoom {
  private readonly room: Room;
  private readonly keys = new Keys();
  private readonly published = new Map<MediaSource, LocalAudioTrack | LocalVideoTrack>();
  private readonly followed = new WeakSet<RemoteParticipant>();
  /** What the app asked for, by user ID and source */
  private readonly qualities = new Map<string, VideoQuality>();
  /** What the user is turning on or off now. All other changes come from the server */
  private readonly changing = new Set<MediaSource>();
  private work: Promise<unknown> = Promise.resolve();
  private isOver = false;

  constructor(
    private readonly worker: Worker,
    private readonly options: JoinRoomOptions
  ) {
    const { handlers } = options;
    this.room = new Room({
      encryption: { keyProvider: this.keys, worker },
      adaptiveStream: false,
      dynacast: true, // Do not send a quality that nobody watches
      stopLocalTrackOnUnpublish: false,
      publishDefaults: { stopMicTrackOnMute: false },
    });
    const changed = (participant: RemoteParticipant) => {
      if (this.room.remoteParticipants.has(participant.identity)) {
        handlers.media(participant.identity, mediaOf(participant));
      }
    };
    this.room
      .on(RoomEvent.ParticipantConnected, (participant) => this.follow(participant))
      .on(RoomEvent.ParticipantDisconnected, ({ identity }) => handlers.left(identity))
      .on(RoomEvent.TrackSubscribed, (_track, publication, participant) => {
        this.applyQuality(publication, participant.identity);
        changed(participant);
      })
      .on(RoomEvent.DataReceived, (data, participant) => {
        if (participant) handlers.data(participant.identity, data);
      })
      .on(RoomEvent.ActiveSpeakersChanged, (speakers) => handlers.speaking(speakers.map(({ identity }) => identity)))
      .on(RoomEvent.ConnectionQualityChanged, (quality, { identity }) => {
        const known = qualityOf(quality);
        if (known) handlers.connection(identity, known);
      })
      .on(RoomEvent.TrackUnsubscribed, (_track, _publication, participant) => changed(participant))
      .on(RoomEvent.TrackUnpublished, (_publication, participant) => changed(participant))
      .on(RoomEvent.RoomMetadataChanged, (note) => handlers.note(note))
      .on(RoomEvent.Reconnecting, () => handlers.connected(false))
      .on(RoomEvent.Reconnected, () => handlers.connected(true))
      .on(RoomEvent.Disconnected, (reason) => this.disconnected(reason));
  }

  async connect(): Promise<void> {
    const { url, token, iceServers, relayOnly } = this.options;
    try {
      // Before anything can be sent
      await this.room.setE2EEEnabled(true);
      await this.room.connect(url, token, {
        rtcConfig: {
          ...(iceServers.length > 0 && { iceServers }),
          iceTransportPolicy: relayOnly ? "relay" : "all",
          guardWorker: this.worker,
        } as GuardedConfiguration,
      });
    } catch (error) {
      this.isOver = true;
      await this.close();
      throw error;
    }
    for (const participant of this.room.remoteParticipants.values()) this.follow(participant);
    if (this.room.metadata) this.options.handlers.note(this.room.metadata);
    this.options.handlers.connected(true);
  }

  private follow(participant: RemoteParticipant): void {
    if (this.followed.has(participant)) return;
    this.followed.add(participant);
    const { handlers } = this.options;
    handlers.joined(participant.identity);
    const changed = () => handlers.media(participant.identity, mediaOf(participant));
    participant.on(ParticipantEvent.TrackMuted, changed).on(ParticipantEvent.TrackUnmuted, changed);
    changed();
  }

  setKey(userId: string, index: number, key: Uint8Array): Promise<void> {
    return this.keys.set(userId, index, key);
  }

  async sendData(data: Uint8Array): Promise<void> {
    if (!this.isOver) await this.room.localParticipant.publishData(new Uint8Array(data), { reliable: true });
  }

  setQuality(userId: string, source: VideoSource, quality: VideoQuality): void {
    this.qualities.set(JSON.stringify([userId, source]), quality);
    const publication = this.room.remoteParticipants.get(userId)?.getTrackPublication(SOURCES[source]);
    if (publication) this.applyQuality(publication as RemoteTrackPublication, userId);
  }

  private applyQuality(publication: RemoteTrackPublication, userId: string): void {
    const source = sourceOf(publication.source);
    const quality = this.qualities.get(JSON.stringify([userId, source]));
    if (!quality) return;
    publication.setEnabled(quality !== "off");
    if (quality !== "off") {
      publication.setVideoQuality(quality === "high" ? LiveKitVideoQuality.HIGH : LiveKitVideoQuality.LOW);
    }
  }

  setTrack(source: MediaSource, track: MediaStreamTrack | null): Promise<void> {
    const result = this.work.then(async () => {
      if (this.isOver) return;
      this.changing.add(source);
      try {
        await this.publish(source, track);
      } finally {
        this.changing.delete(source);
      }
    });
    this.work = result.catch(() => {});
    return result;
  }

  private async publish(source: MediaSource, track: MediaStreamTrack | null): Promise<void> {
    const { localParticipant } = this.room;
    const published = this.published.get(source);
    if (!track) {
      if (!published) return;
      if (published instanceof LocalAudioTrack) {
        // Not unpublished: when a line for sound is closed and opened again, Firefox sometimes
        // receives nothing on it anymore. First another track, because muting turns the track
        // itself off, and the user can be using it in a breakout room
        const nothing = published.mediaStreamTrack.clone();
        nothing.enabled = false;
        nothing.stop();
        await published.replaceTrack(nothing, { userProvidedTrack: true });
        await published.mute();
        return;
      }
      this.published.delete(source);
      await localParticipant.unpublishTrack(published, false);
      return;
    }
    const isOn = track.enabled;
    if (published) {
      // In this order, so that LiveKit never turns on a track that is muted
      if (!isOn) await published.mute();
      if (published.mediaStreamTrack !== track) await published.replaceTrack(track, { userProvidedTrack: true });
      if (isOn) await published.unmute();
      return;
    }
    const local = track.kind === "audio"
      ? new LocalAudioTrack(track, undefined, true)
      : new LocalVideoTrack(track, undefined, true);
    if (!isOn) await local.mute();
    // LiveKit's client turns a microphone on if its server says so. Only the user may do that
    const unmute = local.unmute.bind(local);
    Object.assign(local, { unmute: async () => (this.changing.has(source) ? unmute() : local) });
    local.on(TrackEvent.Muted, () => {
      if (!this.changing.has(source)) this.options.handlers.muted(source);
    });
    this.published.set(source, local);
    try {
      await localParticipant.publishTrack(local, { source: SOURCES[source] });
    } catch (error) {
      this.published.delete(source);
      throw error;
    }
  }

  async leave(): Promise<void> {
    if (this.isOver) return;
    this.isOver = true;
    await this.close();
  }

  private disconnected(reason: DisconnectReason | undefined): void {
    if (this.isOver) return;
    this.isOver = true;
    void this.close();
    this.options.handlers.ended(endReason(reason));
  }

  private async close(): Promise<void> {
    try {
      await this.room.disconnect(false); // Our tracks belong to the app
    } finally {
      this.room.removeAllListeners();
      this.worker.terminate();
    }
  }
}

function endReason(reason: DisconnectReason | undefined): RoomEndReason {
  switch (reason) {
    case DisconnectReason.DUPLICATE_IDENTITY:
      return "replaced";
    case DisconnectReason.PARTICIPANT_REMOVED:
      return "removed";
    case DisconnectReason.ROOM_DELETED:
      return "closed";
    default:
      return "failed";
  }
}

function qualityOf(quality: LiveKitQuality): ConnectionQuality | undefined {
  switch (quality) {
    case LiveKitQuality.Excellent:
    case LiveKitQuality.Good:
      return "good";
    case LiveKitQuality.Poor:
      return "poor";
    case LiveKitQuality.Lost:
      return "lost";
    default:
      return undefined;
  }
}

function mediaOf(participant: RemoteParticipant): RemoteMedia {
  const media: RemoteMedia = { state: { ...NOTHING }, tracks: {} };
  for (const { source, track, isMuted } of participant.trackPublications.values()) {
    const name = sourceOf(source);
    if (!name || !track) continue;
    media.tracks[name] = track.mediaStreamTrack;
    media.state[name] = !isMuted;
  }
  return media;
}
