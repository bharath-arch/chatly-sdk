import { NetworkError } from "../utils/errors.js";
import type { WebSocketClient } from "./websocketClient.js";

/** What a host can do in the call of a group. */
export type GroupCallControl =
  /** Without `userId`: everyone who is not a host */
  /** With `roomId`, in a breakout room */
  | { type: "mute"; userId?: string; source: "microphone" | "camera" | "screen"; roomId?: string }
  | { type: "open-breakouts"; rooms: Array<{ name: string; userIds: string[] }> }
  /** `null` for the main call */
  | { type: "move"; userId: string; roomId: string | null }
  /** After `delay` ms */
  | { type: "close-breakouts"; delay: number }
  | { type: "remove"; userId: string }
  | { type: "lock"; isLocked: boolean }
  | { type: "recording"; isAllowed: boolean }
  | { type: "admit" | "refuse"; userId: string }
  | { type: "end" };

/** Whoever has it can ask to join the call of a group. */
export interface GroupCallLink {
  /** Put it into the address of your page, after the `#`, so that it is not sent to web servers */
  id: string;
  groupId: string;
  createdBy: string;
  createdAt: number;
  expiresAt: number;
}

export type GroupCallKnock =
  | { status: "not-started" | "waiting" }
  | { status: "member"; groupId: string }
  | { status: "admitted"; groupId: string; introducerId: string; url: string; token: string; serverTime?: number };

/** Asks a server about the calls of groups. */
export interface GroupCallDirectory {
  /** What is needed to join the call of a group. Rejects if the user is not a member. */
  join(groupId: string): Promise<{ url: string; token: string; isHost?: boolean; serverTime?: number }>;
  /** Get access to a breakout room. Rejects if a host did not put the user there. */
  joinBreakout(groupId: string, roomId: string): Promise<{ url: string; token: string }>;
  /** Make a link for guests. For hosts. `lifetime` is in ms. Default: 7 days */
  createLink(groupId: string, options?: { lifetime?: number }): Promise<GroupCallLink>;
  /** The links that are still valid. For hosts. */
  links(groupId: string): Promise<GroupCallLink[]>;
  /** Nobody can ask with it anymore. Those who are in the call stay. For hosts. */
  revokeLink(groupId: string, linkId: string): Promise<void>;
  /** Ask to come in. `CallManager.joinWithLink()` does it, and repeats it. */
  knock(linkId: string, name: string): Promise<GroupCallKnock>;
  /** Mute, remove, lock, admit, refuse, allow recording or end. Rejects if the user is not a host. */
  control(groupId: string, control: GroupCallControl): Promise<void>;
  /** Who is in the call of a group. Empty if there is none. */
  participants(groupId: string): Promise<string[]>;
}

/**
 * Asks a `chatly-sdk/server` with the option `groupCalls`, over the connection of a
 * `WebSocketClient`. Pass the result as `groupCalls` to a `CallManager`.
 */
export function serverGroupCalls(client: Pick<WebSocketClient, "request">): GroupCallDirectory {
  return {
    async join(groupId) {
      const access = (await client.request({ action: "join-group-call", groupId })) as
        | Partial<{ url: unknown; token: unknown; isHost: unknown; serverTime: unknown }>
        | undefined;
      return { ...roomAccess(access), isHost: access?.isHost === true };
    },
    async joinBreakout(groupId, roomId) {
      const { url, token } = roomAccess((await client.request({ action: "join-breakout", groupId, roomId })) as Partial<Record<string, unknown>> | undefined);
      return { url, token };
    },
    async createLink(groupId, options = {}) {
      return (await client.request({ action: "create-call-link", groupId, ...options })) as GroupCallLink;
    },
    async links(groupId) {
      return ((await client.request({ action: "get-call-links", groupId })) as { links: GroupCallLink[] }).links;
    },
    async revokeLink(groupId, linkId) {
      await client.request({ action: "revoke-call-link", groupId, linkId });
    },
    async knock(linkId, name) {
      const answer = (await client.request({ action: "knock", linkId, name })) as Record<string, unknown> | undefined;
      const { status, groupId, introducerId } = answer ?? {};
      if (status === "not-started" || status === "waiting") return { status };
      if (status === "member" && typeof groupId === "string") return { status, groupId };
      if (status === "admitted" && typeof groupId === "string" && typeof introducerId === "string") {
        return { status, groupId, introducerId, ...roomAccess(answer) };
      }
      throw new NetworkError("The server sent an answer that this version does not know");
    },
    async control(groupId, control) {
      await client.request({ action: "control-group-call", groupId, control });
    },
    async participants(groupId) {
      const call = (await client.request({ action: "get-group-call", groupId })) as { participants?: unknown } | undefined;
      const participants = Array.isArray(call?.participants) ? (call.participants as unknown[]) : [];
      return participants.filter((id): id is string => typeof id === "string");
    },
  };
}

function roomAccess(access: { url?: unknown; token?: unknown; serverTime?: unknown } | undefined): { url: string; token: string; serverTime?: number } {
  const { url, token, serverTime } = access ?? {};
  if (typeof url !== "string" || !/^wss?:\/\//.test(url) || typeof token !== "string") {
    throw new NetworkError("The server sent no access to the call");
  }
  return { url, token, ...(typeof serverTime === "number" && { serverTime }) };
}
