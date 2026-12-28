import { ConnectionState, NetworkError } from '../../src/index.js';
import type { Message, MessageHandler, TransportAdapter } from '../../src/index.js';

/**
 * Connects the devices of a test. Delivers at once, or once the user connects, and lets a
 * test decide what is refused. With several tabs of a user, every one gets each message.
 */
export class Network {
  readonly tabs = new Map<string, Set<MessageHandler>>();
  private readonly waiting = new Map<string, Message[]>();
  readonly sent: Message[] = [];
  readonly results: unknown[] = [];
  refuse: (message: Message) => boolean = () => false;

  async deliver(userId: string, message: Message): Promise<unknown> {
    const handlers = [...(this.tabs.get(userId) ?? [])];
    const results = await Promise.all(handlers.map(async (handler) => handler(structuredClone(message))));
    return results.every((result) => result === true);
  }

  transport(): TransportAdapter & { online: boolean } {
    let handler: MessageHandler;
    let changed: ((state: ConnectionState) => void) | undefined;
    let user: string | undefined;
    const connect = async () => {
      transport.online = true;
      this.tabs.set(user!, (this.tabs.get(user!) ?? new Set()).add(handler));
      changed?.(ConnectionState.CONNECTED);
      const waiting = this.waiting.get(user!) ?? [];
      this.waiting.delete(user!);
      for (const message of waiting) await this.deliver(user!, message);
    };
    const transport: ReturnType<Network['transport']> = {
      online: false,
      connect: async (userId) => {
        user = userId;
        await connect();
      },
      disconnect: async () => {
        transport.online = false;
        this.tabs.get(user!)?.delete(handler);
        changed?.(ConnectionState.DISCONNECTED);
      },
      reconnect: connect,
      send: async (message) => {
        if (this.refuse(message)) throw new NetworkError('refused');
        const to = message.receiverId!;
        this.sent.push(message);
        if (this.tabs.get(to)?.size) this.results.push(await this.deliver(to, message));
        else this.waiting.set(to, [...(this.waiting.get(to) ?? []), message]);
      },
      onMessage: (given) => void (handler = given),
      onConnectionStateChange: (given) => void (changed = given),
      getConnectionState: () => (transport.online ? ConnectionState.CONNECTED : ConnectionState.DISCONNECTED),
      isConnected: () => transport.online,
    };
    return transport;
  }
}
