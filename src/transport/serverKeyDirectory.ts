import type { ClaimedKeys, DeviceKeys, SignedKey } from "../models/deviceKeys.js";
import type { KeyDirectoryAdapter } from "../stores/adapters.js";
import type { WebSocketClient } from "./websocketClient.js";

/**
 * Exchanges public encryption keys through a `chatly-sdk/server`, over the connection of a
 * `WebSocketClient`. Use the same client as the SDK's `transport`.
 *
 * It needs that connection, so `createUser()` cannot publish a new user's keys yet. That
 * happens after `setCurrentUser()`, by itself or with `publishKeys()`.
 */
export class ServerKeyDirectory implements KeyDirectoryAdapter {
  constructor(private readonly client: Pick<WebSocketClient, "request">) {}

  async getDeviceKeys(userId: string): Promise<DeviceKeys | undefined> {
    return this.ask<DeviceKeys>({ action: "get-keys", userId });
  }

  async putDeviceKeys(keys: DeviceKeys): Promise<void> {
    await this.client.request({ action: "put-keys", keys });
  }

  /** The server adds them for the signed-in user, whatever `_userId` says. */
  async addOneTimeKeys(_userId: string, identityKey: string, keys: SignedKey[]): Promise<void> {
    await this.client.request({ action: "add-one-time-keys", identityKey, keys });
  }

  /** The server counts them for the signed-in user, whatever `_userId` says. */
  async countOneTimeKeys(_userId: string): Promise<number> {
    return Number(await this.client.request({ action: "count-one-time-keys" }));
  }

  async claimKeys(userId: string): Promise<ClaimedKeys | undefined> {
    return this.ask<ClaimedKeys>({ action: "claim-keys", userId });
  }

  /** What comes back is checked by the caller, which verifies every signature. */
  private async ask<T>(request: { action: string; userId: string }): Promise<T | undefined> {
    return ((await this.client.request(request)) ?? undefined) as T | undefined;
  }
}
