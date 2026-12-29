import { createHmac } from "node:crypto";
import type { CallRooms, CallSource, RoomAccess } from "./groupCalls.js";

export interface LiveKitRoomsOptions {
  /** The address of the LiveKit server for clients, such as `wss://livekit.example.com` */
  url: string;
  /** Its address for this server, if that is another one. Default: from `url` */
  apiUrl?: string;
  apiKey: string;
  /** Never send it to clients */
  apiSecret: string;
}

/** A client connects at once. LiveKit gives those in a room new tokens by itself. */
const TOKEN_LIFETIME = 60;
const REQUEST_TIMEOUT = 5_000;

/** How LiveKit calls what someone sends. */
const SOURCES: Record<CallSource, string[]> = {
  microphone: ["MICROPHONE"],
  camera: ["CAMERA"],
  screen: ["SCREEN_SHARE", "SCREEN_SHARE_AUDIO"],
};

interface Participant {
  identity: string;
  state?: string;
  tracks?: Array<{ sid: string; source?: string; muted?: boolean }>;
}

type Grant = Record<string, string | boolean>;

/** Rooms on a LiveKit server, for the option `groupCalls` of `ChatServer`. */
export class LiveKitRooms implements CallRooms {
  private readonly apiUrl: string;

  constructor(private readonly options: LiveKitRoomsOptions) {
    const { url, apiUrl, apiKey, apiSecret } = options;
    if (!/^wss?:\/\//.test(url)) throw new TypeError("The url of LiveKit must start with wss:// or ws://");
    if (!apiKey || !apiSecret) throw new TypeError("LiveKitRooms needs an apiKey and apiSecret");
    this.apiUrl = (apiUrl ?? url.replace(/^ws/, "http")).replace(/\/+$/, "");
  }

  createAccess(room: string, userId: string): RoomAccess {
    const token = this.token(
      {
        room,
        roomJoin: true,
        canPublish: true,
        canSubscribe: true,
        canPublishData: true, // Raised hands and the like, which Chatly encrypts

        canUpdateOwnMetadata: false,
      },
      userId
    );
    return { url: this.options.url, token };
  }

  async participants(room: string): Promise<string[]> {
    return (await this.list(room)).map(({ identity }) => identity);
  }

  private async list(room: string): Promise<Participant[]> {
    const result = (await this.request("ListParticipants", { room })) as { participants?: Participant[] } | undefined;
    return (result?.participants ?? []).filter(({ state }) => state !== "DISCONNECTED");
  }

  async mute(room: string, userId: string, source: CallSource): Promise<void> {
    const person = (await this.list(room)).find(({ identity }) => identity === userId);
    const tracks = (person?.tracks ?? []).filter((track) => !track.muted && SOURCES[source].includes(track.source ?? ""));
    await Promise.all(
      tracks.map(({ sid }) => this.request("MutePublishedTrack", { room, identity: userId, track_sid: sid, muted: true }))
    );
  }

  async close(room: string): Promise<void> {
    await this.request("DeleteRoom", { room }, { roomCreate: true });
  }

  async note(room: string): Promise<string | undefined> {
    const result = await this.request("ListRooms", { names: [room] }, { roomList: true });
    return (result as { rooms?: Array<{ metadata?: string }> } | undefined)?.rooms?.[0]?.metadata || undefined;
  }

  async setNote(room: string, note: string): Promise<void> {
    await this.request("UpdateRoomMetadata", { room, metadata: note });
  }

  async remove(room: string, userId: string): Promise<void> {
    await this.request("RemoveParticipant", { room, identity: userId });
  }

  /** `undefined` if the room or the person is not there. */
  private async request(method: string, body: Record<string, unknown> & { room?: string }, grant?: Grant): Promise<unknown> {
    const response = await fetch(`${this.apiUrl}/twirp/livekit.RoomService/${method}`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.token(grant ?? { room: body.room!, roomAdmin: true })}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT),
    });
    if (response.ok) return response.json();
    const { code } = (await response.json().catch(() => ({}))) as { code?: string };
    if (code === "not_found") return undefined;
    throw new Error(`LiveKit refused ${method} with status ${response.status}`);
  }

  /** A JSON Web Token, signed with HMAC-SHA256. */
  private token(video: Grant, userId?: string): string {
    const { apiKey, apiSecret } = this.options;
    const now = Math.floor(Date.now() / 1000);
    const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const claims = {
      iss: apiKey,
      ...(userId !== undefined && { sub: userId }),
      nbf: now - 10, // The clock of LiveKit can be a little behind
      exp: now + TOKEN_LIFETIME,
      video,
    };
    const content = `${encode({ alg: "HS256", typ: "JWT" })}.${encode(claims)}`;
    return `${content}.${createHmac("sha256", apiSecret).update(content).digest("base64url")}`;
  }
}
