import { NetworkError } from "../utils/errors.js";
import type { WebSocketClient } from "./websocketClient.js";

/** What a host can do in the call of a group. */
export type GroupCallControl =
  /** Without `userId`: everyone who is not a host */
  | { type: "mute"; userId?: string; source: "microphone" | "camera" | "screen" }
  | { type: "remove"; userId: string }
  | { type: "lock"; isLocked: boolean }
  | { type: "end" };

/** Asks a server about the calls of groups. */
export interface GroupCallDirectory {
  /** What is needed to join the call of a group. Rejects if the user is not a member. */
  join(groupId: string): Promise<{ url: string; token: string; isHost?: boolean }>;
  /** Mute, remove, lock or end. Rejects if the user is not a host. */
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
        | Partial<{ url: unknown; token: unknown; isHost: unknown }>
        | undefined;
      const { url, token, isHost } = access ?? {};
      if (typeof url !== "string" || !/^wss?:\/\//.test(url) || typeof token !== "string") {
        throw new NetworkError("The server sent no access to the call");
      }
      return { url, token, isHost: isHost === true };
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
