import { NetworkError } from "../utils/errors.js";
import type { WebSocketClient } from "./websocketClient.js";

/** Asks a server about the calls of groups. */
export interface GroupCallDirectory {
  /** What is needed to join the call of a group. Rejects if the user is not a member. */
  join(groupId: string): Promise<{ url: string; token: string }>;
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
        | Partial<{ url: unknown; token: unknown }>
        | undefined;
      const { url, token } = access ?? {};
      if (typeof url !== "string" || !/^wss?:\/\//.test(url) || typeof token !== "string") {
        throw new NetworkError("The server sent no access to the call");
      }
      return { url, token };
    },
    async participants(groupId) {
      const call = (await client.request({ action: "get-group-call", groupId })) as { participants?: unknown } | undefined;
      const participants = Array.isArray(call?.participants) ? (call.participants as unknown[]) : [];
      return participants.filter((id): id is string => typeof id === "string");
    },
  };
}
