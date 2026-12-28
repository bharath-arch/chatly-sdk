import type { ReceivedCallSignal } from "../index.js";

export type TabMessage =
  | { kind: "signal"; received: ReceivedCallSignal }
  /** One tab accepted, declined or refused a call. `missed` if the user could not answer it */
  | { kind: "answered"; callId: string; missed: boolean };

/**
 * Connects the tabs that share a key store. Only pages of the same origin can listen, and
 * those can read the key store as well.
 */
export class TabChannel {
  private readonly channel: BroadcastChannel;

  constructor(lockName: string, userId: string, onMessage: (message: TabMessage) => void) {
    this.channel = new BroadcastChannel(JSON.stringify(["chatly-calls", lockName, userId]));
    this.channel.onmessage = ({ data }) => onMessage(data as TabMessage);
  }

  post(message: TabMessage): void {
    this.channel.postMessage(message);
  }

  close(): void {
    this.channel.close();
  }
}
