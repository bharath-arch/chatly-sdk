import type { WebSocketClient } from "./websocketClient.js";

/**
 * Asks a `chatly-sdk/server` for STUN and TURN servers, over the connection of a
 * `WebSocketClient`. Pass the result as `iceServers` to a `CallManager`.
 */
export function serverIceServers(client: Pick<WebSocketClient, "request">): () => Promise<RTCIceServer[]> {
  return async () => {
    const servers = await client.request({ action: "get-ice-servers" });
    return Array.isArray(servers) ? (servers as RTCIceServer[]) : [];
  };
}
