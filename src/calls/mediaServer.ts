import type { MediaSource, MediaState } from "./connection.js";

/**
 * A media server passes on the sound and pictures of a group call, so that nobody has to
 * send them to everyone. It must not be trusted: it never gets the keys, and what it says
 * about participants can be wrong.
 *
 * `LiveKitMediaServer` from `chatly-sdk/calls/livekit` is one. Implement this to use another.
 */
export interface MediaServer {
  /** Whether this browser can encrypt media end-to-end. If not, joining fails. */
  isSupported(): boolean;
  /** Connect to a room. Rejects if that is not possible. */
  join(options: JoinRoomOptions): Promise<MediaRoom>;
}

/** What the chat server gives a member who wants to join. */
export interface RoomAccess {
  url: string;
  token: string;
}

export interface JoinRoomOptions extends RoomAccess {
  /** The user who joins */
  userId: string;
  iceServers: RTCIceServer[];
  relayOnly: boolean;
  handlers: MediaRoomHandlers;
}

/** `lost` is while someone is being connected again. */
export type ConnectionQuality = "good" | "poor" | "lost";

/**
 * How well a video is needed: `high` for one that fills the screen, `low` for a small one,
 * and `off` for one that nobody looks at, which is then not downloaded.
 */
export type VideoQuality = "high" | "low" | "off";
export type VideoSource = "camera" | "screen";

/** What someone in the room sends. */
export interface RemoteMedia {
  state: MediaState;
  /** Their tracks, already decrypted. Silent or black until their key is known */
  tracks: Partial<Record<MediaSource, MediaStreamTrack>>;
}

/** - `replaced`: the user joined from another tab or device
 *  - `removed`: the server put the user out
 *  - `closed`: the call was ended for everyone
 *  - `failed`: the connection was lost and could not be restored */
export type RoomEndReason = "replaced" | "removed" | "closed" | "failed";

export interface MediaRoomHandlers {
  /** Also called for those who were there before */
  joined(userId: string): void;
  left(userId: string): void;
  media(userId: string, media: RemoteMedia): void;
  connected(isConnected: boolean): void;
  /** Who is speaking now, the loudest first. Can contain the user */
  speaking(userIds: string[]): void;
  /** Someone sent this with `sendData()`, says the media server. It is encrypted */
  data(userId: string, data: Uint8Array): void;
  /** How well someone is connected, or the user */
  connection(userId: string, quality: ConnectionQuality): void;
  /**
   * The server stopped something that the user sent, because a host wanted it. The server must
   * have no way to turn something on
   */
  muted(source: MediaSource): void;
  /** What the chat server saved with the room. Everyone in it gets the same */
  note(note: string): void;
  /** Not called after `leave()` */
  ended(reason: RoomEndReason): void;
}

/** How many keys of one person can be known at a time. */
export const KEY_SLOTS = 16;

export interface MediaRoom {
  /**
   * Send a track, or stop with `null`. Called again with the same track when it was muted
   * or unmuted. Must not stop the track itself, and must not send before there is a key.
   */
  setTrack(source: MediaSource, track: MediaStreamTrack | null): Promise<void>;
  /**
   * Set the key of a person, which is 32 random bytes. The user's own key is used for
   * sending from then on. Keys of others are kept by `index`, from 0 to `KEY_SLOTS - 1`.
   */
  setKey(userId: string, index: number, key: Uint8Array): Promise<void>;
  /** Say how well a video is needed. Holds for videos that start later too. Default: `high` */
  setQuality(userId: string, source: VideoSource, quality: VideoQuality): void;
  /** Send something small to everyone in the room, reliably. It is encrypted already */
  sendData(data: Uint8Array): Promise<void>;
  leave(): Promise<void>;
}
