import type { IncomingMessage, Server as HttpServer } from "node:http";
import type { Server as HttpsServer } from "node:https";
import type { AddressInfo } from "node:net";
import { randomUUID } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { WebSocket, WebSocketServer } from "ws";
import type { RawData } from "ws";
import { Reconciler } from "./cluster.js";
import type { Cluster } from "./cluster.js";
import { InMemoryCallLinks } from "./callLinks.js";
import type { CallLinkStore } from "./callLinks.js";
import { GroupCallService } from "./groupCalls.js";
import type { CallRooms } from "./groupCalls.js";
import { IceService } from "./ice.js";
import type { IceServer } from "./ice.js";
import { KeyService, RequestRefused } from "./keys.js";
import type { KeyDirectory } from "./keys.js";
import { addressKey, Buckets, isLocalAddress, resolveLimits, TokenBucket } from "./limits.js";
import type { RateLimits } from "./limits.js";
import {
  CLOSE_INVALID,
  CLOSE_TOO_MANY_CONNECTIONS,
  CLOSE_UNAUTHORIZED,
  InvalidFrame,
  isKeyRequest,
  parseClientFrame,
} from "./protocol.js";
import type { ClientFrame, ErrorCode, RelayMessage, ServerFrame, ServerRequest } from "./protocol.js";
import { InMemoryQueue, keyOf, QueueFullError, sizeOf } from "./queue.js";
import type { MessageQueue } from "./queue.js";

/** Who a token belongs to. */
export interface Authenticated {
  userId: string;
  /** When the connection must sign in again, in milliseconds since 1970 */
  expiresAt?: number;
}

export interface ChatServerOptions {
  /** Port to listen on. Use this or `server`. */
  port?: number;
  host?: string;
  /** An existing HTTP(S) server to attach to. */
  server?: HttpServer | HttpsServer;
  /** Only accept connections on this path, such as "/ws" */
  path?: string;

  /**
   * Check a token and say who it belongs to. Return `undefined`, or throw, to refuse it.
   * The token comes from the client's `getToken` option.
   */
  authenticate: (token: string) => Promise<Authenticated | undefined> | Authenticated | undefined;

  /**
   * The current members of a group, or `undefined` if it does not exist. Decides who may
   * send to a group and who receives it. Without this, group messages are refused.
   */
  getGroupMembers?: (groupId: string) => Promise<string[] | undefined>;

  /**
   * Where users' public encryption keys are stored. Lets clients use `ServerKeyDirectory`.
   * Without this, they need another way to exchange keys.
   */
  keyDirectory?: KeyDirectory;

  /**
   * The STUN and TURN servers that a user should use for calls, such as from
   * `createTurnServer()`. Without this, calls work only where a direct connection does.
   */
  getIceServers?: (userId: string) => IceServer[] | Promise<IceServer[]>;

  /**
   * The media server for group calls, such as `LiveKitRooms`. Members of a group may join
   * its call. Needs `getGroupMembers`. Without this, there are no group calls.
   */
  groupCalls?: CallRooms;

  /**
   * Who may mute and remove people in the call of a group, lock it, and end it for everyone.
   * Several people can be hosts. Default: nobody.
   */
  isCallHost?: (groupId: string, userId: string) => boolean | Promise<boolean>;

  /** Where the links are kept with which hosts invite guests. Default: in memory, for one server. */
  callLinks?: CallLinkStore;

  /** Whether someone may write to someone else, for example for block lists. Default: yes. */
  canSend?: (senderId: string, receiverId: string) => Promise<boolean> | boolean;

  /** Whether someone may see if someone else is online. Default: no. */
  canSeePresence?: (viewerId: string, userId: string) => Promise<boolean> | boolean;

  /** Where messages wait for their recipients. Default: in memory, lost on restart. */
  queue?: MessageQueue;

  /**
   * Connects this server to others that run at the same time, such as `RedisCluster` from
   * `chatly-sdk/server/redis`. They must share the `queue` and `keyDirectory`.
   */
  cluster?: Cluster;

  /** Rate limits that differ from the defaults. They count within this process only. */
  limits?: Partial<RateLimits>;
  /**
   * The address that a request came from, for the limit on new connections. Set this
   * behind a reverse proxy, and only use a header that your proxy overwrites. By default
   * the address of the connection is used, and local addresses are not limited.
   */
  clientAddress?: (request: IncomingMessage) => string | undefined;

  /** Largest frame in bytes. Default: 1 MiB. Files belong in a storage provider. */
  maxFrameSize?: number;
  /** How long a connection may take to sign in, in ms. Default: 10 seconds. */
  authTimeout?: number;
  /** How often to check that connections are alive, in ms. Default: 30 seconds. */
  heartbeatInterval?: number;

  /**
   * Called when one of the functions above or the queue fails. Default: writes the
   * type and location of the error, but not its text, which can contain user data.
   */
  onError?: (error: unknown) => void;
}

interface Connection {
  socket: WebSocket;
  userId: string | undefined;
  alive: boolean;
  /** Frames waiting to be handled */
  pending: number;
  /** Messages sent on this connection and not confirmed yet */
  inFlight: Set<string>;
  /** While waiting messages are being sent, new ones join them to keep the order */
  flushing: boolean;
  flushAgain: boolean;
  /** Whose presence this connection follows, and what it was last told */
  watching: Map<string, boolean>;
  requests: TokenBucket;
  expiry: NodeJS.Timeout | undefined;
}

const MAX_PENDING_FRAMES = 32;
/** The longest that timers support, about 24 days. Longer sign-ins are renewed early. */
const MAX_TIMEOUT = 2 ** 31 - 1;

/**
 * Relays encrypted messages between signed-in users, and holds them until the recipients
 * confirm them. It never has the keys to read them.
 */
export class ChatServer {
  private readonly connections = new Set<Connection>();
  private readonly users = new Map<string, Set<Connection>>();
  private readonly watchers = new Map<string, Set<Connection>>();
  private readonly queue: MessageQueue;
  private readonly keys: KeyService | undefined;
  private readonly ice: IceService | undefined;
  private readonly groupCalls: GroupCallService | undefined;
  private readonly heartbeat: NodeJS.Timeout;
  /** Messages and bytes per user */
  private readonly sending: Buckets<[TokenBucket, TokenBucket]>;
  private readonly connects: Buckets<[TokenBucket]>;
  private readonly cluster: Cluster | undefined;
  private readonly origin = randomUUID();
  /** Subscriptions for connected users, for watched ones, and being online in the cluster */
  private readonly userChannels: Reconciler;
  private readonly presenceChannels: Reconciler;
  private readonly memberships: Reconciler;
  private readonly presenceTtl: number;
  private checkingPresence = false;
  private warnedAboutProxy = false;

  private constructor(
    private readonly options: ChatServerOptions,
    private readonly limits: RateLimits,
    private readonly wss: WebSocketServer
  ) {
    this.sending = new Buckets(() => [
      new TokenBucket(limits.messagesPerSecond, limits.messageBurst),
      new TokenBucket(limits.bytesPerSecond, limits.byteBurst),
    ]);
    this.connects = new Buckets(() => [
      new TokenBucket(limits.connectsPerSecond, limits.connectBurst),
    ]);
    this.queue = options.queue ?? new InMemoryQueue();
    this.keys =
      options.keyDirectory &&
      new KeyService(options.keyDirectory, limits, (userId) => {
        this.tellKeysLow(userId);
        this.tellOthers(userId, "keys-low");
      });
    this.ice = options.getIceServers && new IceService(options.getIceServers);
    const { cluster, groupCalls, getGroupMembers } = options;
    if (groupCalls && getGroupMembers) {
      this.groupCalls = new GroupCallService(groupCalls, getGroupMembers, (error) => this.report(error), options.isCallHost ?? (() => false), options.callLinks ?? new InMemoryCallLinks());
    }
    this.cluster = cluster;
    // Three missed renewals mean that the server is gone
    this.presenceTtl = 3 * (options.heartbeatInterval ?? 30_000);
    const isConnected = (userId: string) => this.users.has(userId);
    this.userChannels = new Reconciler(
      isConnected,
      async (userId) => cluster?.subscribe(`user:${userId}`, (data) => this.hear(userId, data)),
      async (userId) => cluster?.unsubscribe(`user:${userId}`)
    );
    this.presenceChannels = new Reconciler(
      (userId) => this.watchers.has(userId),
      async (userId) =>
        cluster?.subscribe(`presence:${userId}`, (data) => this.announce(userId, data === "online")),
      async (userId) => cluster?.unsubscribe(`presence:${userId}`)
    );
    this.memberships = new Reconciler(
      isConnected,
      async (userId) => cluster?.join(userId, this.presenceTtl),
      async (userId) => cluster?.leave(userId)
    );
    cluster?.onResync(() => {
      for (const connection of this.connections) this.wake(connection);
      this.checkPresence();
    });
    wss.on("connection", (socket) => this.accept(socket));
    this.heartbeat = setInterval(() => {
      this.checkAlive();
      this.checkPresence();
      this.sending.prune();
      this.connects.prune();
      this.keys?.prune();
      this.ice?.prune();
      this.groupCalls?.prune();
      this.groupCalls?.checkAll();
    }, options.heartbeatInterval ?? 30_000);
    this.heartbeat.unref();
  }

  /** Start a server. Rejects if it cannot listen. */
  static async start(options: ChatServerOptions): Promise<ChatServer> {
    if (options.groupCalls && !options.getGroupMembers) {
      throw new TypeError("groupCalls needs getGroupMembers, to know who may join");
    }
    const { port, host, server, path } = options;
    if (typeof options.authenticate !== "function") {
      throw new TypeError("ChatServer needs an authenticate function");
    }
    if ((port === undefined) === (server === undefined)) {
      throw new TypeError("ChatServer needs either a port or a server");
    }
    if (options.cluster && !options.queue) {
      throw new TypeError("Servers in a cluster need a shared queue");
    }
    const limits = resolveLimits(options.limits);
    let chat: ChatServer | undefined;
    const wss = new WebSocketServer({
      // Before the handshake, where refusing costs least
      verifyClient: ({ req }, done) => {
        if (!chat || chat.mayConnect(req)) done(true);
        else done(false, 429, "Too Many Requests");
      },
      maxPayload: options.maxFrameSize ?? 1024 * 1024,
      ...(server ? { server } : { port }),
      ...(host !== undefined && { host }),
      ...(path !== undefined && { path }),
    });
    if (!server) {
      await new Promise<void>((resolve, reject) => {
        wss.once("listening", resolve);
        wss.once("error", reject);
      });
    }
    const started = new ChatServer(options, limits, wss);
    chat = started;
    wss.on("error", (error) => started.report(error));
    return started;
  }

  /** The port in use, for example after starting on port 0. */
  get port(): number {
    return (this.wss.address() as AddressInfo).port;
  }

  /** Whether a user is connected to this server. In a cluster, ask `cluster.isOnline()`. */
  isOnline(userId: string): boolean {
    return this.users.has(userId);
  }

  /**
   * Close a user's connections, for example after they sign out or are blocked. In a
   * cluster, on every server.
   */
  disconnectUser(userId: string): void {
    this.closeConnections(userId);
    this.tellOthers(userId, "disconnect");
  }

  private closeConnections(userId: string): void {
    for (const connection of this.users.get(userId) ?? []) {
      connection.socket.close(CLOSE_UNAUTHORIZED, "Signed out");
    }
  }

  /**
   * Put people out of the call of a group who are not members anymore. This happens every 30
   * seconds by itself; call it after removing a member, to do it at once.
   */
  async checkGroupCall(groupId: string): Promise<void> {
    await this.groupCalls?.check(groupId);
  }

  async close(): Promise<void> {
    clearInterval(this.heartbeat);
    const closed = new Promise<void>((resolve) => this.wss.close(() => resolve()));
    for (const { socket } of this.connections) socket.close(1001, "Server shutting down");
    const force = setTimeout(() => {
      for (const { socket } of this.connections) socket.terminate();
    }, 2000);
    await closed;
    clearTimeout(force);
    await this.groupCalls?.idle();
    await Promise.all([this.userChannels, this.presenceChannels, this.memberships].map((r) => r.idle()));
  }

  private mayConnect(request: IncomingMessage): boolean {
    let address: string | undefined;
    if (this.options.clientAddress) {
      try {
        address = this.options.clientAddress(request);
      } catch (error) {
        this.report(error);
      }
      // Counted together, so that hiding the address does not avoid the limit
      address ??= "unknown";
    } else {
      address = request.socket.remoteAddress ?? "unknown";
      if (isLocalAddress(address)) {
        // Behind a proxy, everyone would share this address and lock each other out
        if (!this.warnedAboutProxy && request.headers["x-forwarded-for"] !== undefined) {
          this.warnedAboutProxy = true;
          this.report(new Error("Set clientAddress to limit connections behind a proxy"));
        }
        return true;
      }
    }
    const [bucket] = this.connects.get(addressKey(address));
    if (bucket.wait(1) > 0) return false;
    bucket.take(1);
    return true;
  }

  private accept(socket: WebSocket): void {
    const connection: Connection = {
      socket,
      userId: undefined,
      alive: true,
      pending: 0,
      inFlight: new Set(),
      flushing: false,
      flushAgain: false,
      watching: new Map(),
      requests: new TokenBucket(this.limits.requestsPerSecond, this.limits.requestBurst),
      expiry: undefined,
    };
    this.connections.add(connection);
    const authTimer = setTimeout(() => {
      if (!connection.userId) socket.close(CLOSE_UNAUTHORIZED, "Sign-in timed out");
    }, this.options.authTimeout ?? 10_000);

    // One frame at a time, so that messages keep the order they were sent in
    let work = Promise.resolve();
    socket.on("message", (data, isBinary) => {
      connection.pending++;
      if (connection.pending >= MAX_PENDING_FRAMES) socket.pause();
      work = work
        .then(() => this.handle(connection, data, isBinary))
        .catch((error) => this.report(error))
        .then(() => {
          connection.pending--;
          if (socket.isPaused && connection.pending < MAX_PENDING_FRAMES) socket.resume();
        });
    });
    socket.on("pong", () => {
      connection.alive = true;
    });
    // For example a frame that is too large. The socket closes by itself.
    socket.on("error", () => {});
    socket.on("close", () => {
      clearTimeout(authTimer);
      clearTimeout(connection.expiry);
      this.remove(connection);
    });
  }

  private async handle(connection: Connection, data: RawData, isBinary: boolean): Promise<void> {
    if (connection.socket.readyState !== WebSocket.OPEN) return;
    let frame: ClientFrame;
    try {
      if (isBinary) throw new InvalidFrame("Binary frames are not supported");
      frame = parseClientFrame(data.toString());
    } catch (error) {
      if (!(error instanceof InvalidFrame)) throw error;
      if (!connection.userId) {
        connection.socket.close(CLOSE_INVALID, "Invalid frame");
      } else {
        await this.throttle(connection, 1);
        this.refuse(connection, "invalid", error.message, error.id);
      }
      return;
    }

    if (!connection.userId) {
      if (frame.type === "auth") {
        await this.authenticate(connection, frame.token);
      } else {
        connection.socket.close(CLOSE_UNAUTHORIZED, "Not signed in");
      }
      return;
    }
    const { userId } = connection;
    // Messages have their own limit, and confirming a delivery is free
    if (frame.type === "watch") {
      await this.throttle(connection, 1 + frame.userIds.length / 10);
    } else if (
      frame.type !== "message" &&
      !(frame.type === "received" && connection.inFlight.has(keyOf(frame.senderId, frame.id)))
    ) {
      await this.throttle(connection, 1);
    }
    switch (frame.type) {
      case "auth":
        return this.refuse(connection, "invalid", "Already signed in");
      case "ping":
        return this.send(connection, { type: "pong" });
      case "message":
        return this.relay(connection, userId, frame.message);
      case "received":
        await this.queue.remove(userId, frame.senderId, frame.id);
        connection.inFlight.delete(keyOf(frame.senderId, frame.id));
        return;
      case "watch":
        return this.watch(connection, userId, frame.userIds);
      case "request":
        return this.answer(connection, userId, frame.id, frame.request);
    }
  }

  private async authenticate(connection: Connection, token: string): Promise<void> {
    const { socket } = connection;
    let user: Authenticated | undefined;
    try {
      user = await this.options.authenticate(token);
    } catch (error) {
      this.report(error);
    }
    const lifetime = user?.expiresAt === undefined ? undefined : user.expiresAt - Date.now();
    // Written so that an expiry that is not a number is refused too
    if (!user?.userId || (lifetime !== undefined && !(lifetime > 0))) {
      socket.close(CLOSE_UNAUTHORIZED, "Not authorized");
      return;
    }
    if (socket.readyState !== WebSocket.OPEN) return; // Left while the token was checked

    const { userId } = user;
    const connections = this.users.get(userId) ?? new Set();
    if (connections.size >= this.limits.connectionsPerUser) {
      socket.close(CLOSE_TOO_MANY_CONNECTIONS, "Too many connections");
      return;
    }
    connection.userId = userId;
    if (lifetime !== undefined) {
      connection.expiry = setTimeout(
        () => socket.close(CLOSE_UNAUTHORIZED, "Token expired"),
        Math.min(lifetime, MAX_TIMEOUT)
      );
      connection.expiry.unref();
    }
    this.users.set(userId, connections.add(connection));
    connection.flushing = true; // What waited goes first, before anything new
    this.send(connection, { type: "ready", userId });
    if (this.cluster) {
      try {
        // Before loading what waited, so that nothing falls in between
        await this.userChannels.update(userId);
      } catch (error) {
        this.report(error);
        socket.close(1011, "Could not join the cluster");
        return;
      }
      this.update(this.memberships, userId);
    } else if (connections.size === 1) {
      this.announce(userId, true);
    }
    await this.flush(connection, userId);
    try {
      await this.keys?.check(userId);
    } catch (error) {
      this.report(error); // Only a hint, so the connection carries on
    }
  }

  private async answer(
    connection: Connection,
    userId: string,
    id: string,
    request: ServerRequest
  ): Promise<void> {
    try {
      const result = await this.handleRequest(userId, request);
      this.send(connection, { type: "response", id, result: result ?? null });
    } catch (error) {
      if (!(error instanceof RequestRefused)) this.report(error);
      const { code, message, retryAfter } =
        error instanceof RequestRefused
          ? error
          : { code: "internal" as const, message: "The request failed", retryAfter: undefined };
      this.send(connection, {
        type: "response",
        id,
        error: { code, message, ...(retryAfter !== undefined && { retryAfter }) },
      });
    }
  }

  private async handleRequest(userId: string, request: ServerRequest): Promise<unknown> {
    // Not an error: calls also work without, on many networks
    if (request.action === "get-ice-servers") return this.ice?.handle(userId) ?? [];
    if (isKeyRequest(request)) {
      if (!this.keys) throw new RequestRefused("invalid", "This server does not store keys");
      return this.keys.handle(userId, request);
    }
    if (!this.groupCalls) throw new RequestRefused("invalid", "This server has no group calls");
    return this.groupCalls.handle(userId, request);
  }

  private async relay(connection: Connection, userId: string, message: RelayMessage): Promise<void> {
    const { id, senderId, receiverId, groupId } = message;
    if (senderId !== userId) {
      await this.throttle(connection, 1);
      return this.refuse(connection, "forbidden", "You can only send as yourself", id);
    }
    const size = sizeOf(message);
    const [messages, bytes] = this.sending.get(userId);
    const retryAfter = Math.max(messages.wait(1), bytes.wait(size));
    if (retryAfter > 0) {
      await this.throttle(connection, 1);
      return this.refuse(connection, "rate-limited", "Too many messages", id, retryAfter);
    }
    messages.take(1);
    bytes.take(size);

    try {
      let recipients: string[];
      if (groupId !== undefined) {
        const members = await this.options.getGroupMembers?.(groupId);
        // The same answer either way, so that outsiders cannot find out which groups exist
        if (!members?.includes(userId)) {
          return this.refuse(connection, "forbidden", "You are not a member of this group", id);
        }
        recipients = [...new Set(members)].filter((member) => member !== userId);
      } else {
        if (this.options.canSend && !(await this.options.canSend(userId, receiverId!)) && !(await this.isCallSignal(userId, message))) {
          return this.refuse(connection, "forbidden", "You cannot write to this user", id);
        }
        recipients = [receiverId!];
      }
      // Everyone's copy is stored before the sender hears that it was sent
      if (this.queue.addToAll) await this.queue.addToAll(recipients, message);
      else await Promise.all(recipients.map((recipient) => this.queue.add(recipient, message)));
      this.send(connection, { type: "sent", id });
      for (const recipient of recipients) {
        for (const other of this.users.get(recipient) ?? []) this.deliver(other, message);
        this.tellOthers(recipient, "message");
      }
    } catch (error) {
      if (error instanceof QueueFullError) {
        return this.refuse(connection, "queue-full", error.message, id);
      }
      this.report(error);
      this.refuse(connection, "internal", "The message could not be relayed", id);
    }
  }

  /** Guests can exchange keys with those in the call, and nothing that a user would see. */
  private async isCallSignal(userId: string, { type, receiverId }: RelayMessage): Promise<boolean> {
    return type === "system" && (await this.groupCalls?.areWithGuest(userId, receiverId!)) === true;
  }

  private deliver(connection: Connection, message: RelayMessage): void {
    if (connection.flushing) {
      connection.flushAgain = true;
      return;
    }
    const key = keyOf(message.senderId, message.id);
    if (connection.inFlight.has(key)) return;
    connection.inFlight.add(key);
    this.send(connection, { type: "message", message });
  }

  /** Tell the other servers that a user is connected to. */
  private tellOthers(userId: string, event: "message" | "keys-low" | "disconnect"): void {
    // If this fails, nothing is lost: messages stay queued, and are sent after a resync
    this.cluster
      ?.publish(`user:${userId}`, JSON.stringify({ event, from: this.origin }))
      .catch((error) => this.report(error));
  }

  /** Another server says that something happened to a user who is connected here. */
  private hear(userId: string, data: string): void {
    const { event, from } = JSON.parse(data) as { event: string; from: string };
    if (from === this.origin) return;
    if (event === "message") {
      for (const connection of this.users.get(userId) ?? []) this.wake(connection);
    } else if (event === "keys-low") {
      this.tellKeysLow(userId);
    } else if (event === "disconnect") {
      this.closeConnections(userId);
    }
  }

  private tellKeysLow(userId: string): void {
    for (const connection of this.users.get(userId) ?? []) this.send(connection, { type: "keys-low" });
  }

  /** Send what is new in the queue. */
  private wake(connection: Connection): void {
    if (connection.flushing) connection.flushAgain = true;
    else if (connection.userId !== undefined) void this.flush(connection, connection.userId);
  }

  private update(reconciler: Reconciler, userId: string): void {
    reconciler.update(userId).catch((error) => this.report(error));
  }

  /** Renew who is online here, and correct what watchers missed, such as after a crash. */
  private checkPresence(): void {
    const { cluster } = this;
    if (!cluster || this.checkingPresence) return;
    this.checkingPresence = true;
    Promise.all([
      ...[...this.users.keys()].map((userId) => cluster.join(userId, this.presenceTtl)),
      ...[...this.watchers.keys()].map(async (userId) => this.announce(userId, await cluster.isOnline(userId))),
    ])
      .catch((error) => this.report(error))
      .finally(() => (this.checkingPresence = false));
  }

  /** Send everything that waited for a user. */
  private async flush(connection: Connection, userId: string): Promise<void> {
    connection.flushing = true;
    try {
      do {
        connection.flushAgain = false;
        for (const message of await this.queue.list(userId)) {
          const key = keyOf(message.senderId, message.id);
          if (connection.inFlight.has(key)) continue;
          connection.inFlight.add(key);
          this.send(connection, { type: "message", message });
        }
      } while (connection.flushAgain && connection.socket.readyState === WebSocket.OPEN);
    } catch (error) {
      // Without this, the client would look connected but miss messages. It reconnects.
      this.report(error);
      connection.socket.close(1011, "Could not load messages");
    } finally {
      connection.flushing = false;
    }
  }

  private async watch(connection: Connection, viewerId: string, userIds: string[]): Promise<void> {
    this.unwatch(connection);
    for (const userId of new Set(userIds)) {
      let allowed = false;
      try {
        allowed = (await this.options.canSeePresence?.(viewerId, userId)) === true;
      } catch (error) {
        this.report(error);
      }
      if (connection.socket.readyState !== WebSocket.OPEN) return;
      // Not allowed looks the same as offline
      let online = allowed && this.isOnline(userId);
      if (allowed) {
        this.watchers.set(userId, (this.watchers.get(userId) ?? new Set()).add(connection));
        connection.watching.set(userId, online);
        if (this.cluster) {
          try {
            await this.presenceChannels.update(userId);
            online = await this.cluster.isOnline(userId);
          } catch (error) {
            this.report(error); // Corrected by the next check
          }
          if (connection.socket.readyState !== WebSocket.OPEN) return;
        }
        connection.watching.set(userId, online);
      }
      this.send(connection, { type: "presence", userId, online });
    }
  }

  private unwatch(connection: Connection): void {
    for (const userId of connection.watching.keys()) {
      const watchers = this.watchers.get(userId);
      watchers?.delete(connection);
      if (watchers?.size === 0) {
        this.watchers.delete(userId);
        if (this.cluster) this.update(this.presenceChannels, userId);
      }
    }
    connection.watching.clear();
  }

  private announce(userId: string, online: boolean): void {
    for (const watcher of this.watchers.get(userId) ?? []) {
      if (watcher.watching.get(userId) === online) continue;
      watcher.watching.set(userId, online);
      this.send(watcher, { type: "presence", userId, online });
    }
  }

  private remove(connection: Connection): void {
    this.connections.delete(connection);
    this.unwatch(connection);
    const { userId } = connection;
    const connections = userId === undefined ? undefined : this.users.get(userId);
    if (userId === undefined || !connections?.delete(connection) || connections.size > 0) return;
    this.users.delete(userId);
    if (!this.cluster) return this.announce(userId, false);
    this.update(this.userChannels, userId);
    this.update(this.memberships, userId);
  }

  /** Drop connections that did not answer the last check, such as after losing signal. */
  private checkAlive(): void {
    for (const connection of this.connections) {
      if (!connection.alive) {
        connection.socket.terminate();
        continue;
      }
      connection.alive = false;
      if (connection.socket.readyState === WebSocket.OPEN) connection.socket.ping();
    }
  }

  /**
   * Slow a connection down. Its next frames wait, and once enough of them do, the socket is
   * no longer read, so that a flood costs the sender and not the server.
   */
  private async throttle(connection: Connection, cost: number): Promise<void> {
    const wait = connection.requests.wait(cost);
    if (wait > 0) await sleep(wait, undefined, { ref: false });
    connection.requests.take(cost);
  }

  private refuse(
    connection: Connection,
    code: ErrorCode,
    message: string,
    id?: string,
    retryAfter?: number
  ): void {
    this.send(connection, {
      type: "error",
      code,
      message,
      ...(id !== undefined && { id }),
      ...(retryAfter !== undefined && { retryAfter }),
    });
  }

  private send(connection: Connection, frame: ServerFrame): void {
    if (connection.socket.readyState === WebSocket.OPEN) {
      connection.socket.send(JSON.stringify(frame));
    }
  }

  private report(error: unknown): void {
    if (this.options.onError) this.options.onError(error);
    else console.error("[ChatServer]", describeError(error));
  }
}

function describeError(error: unknown): string {
  if (!(error instanceof Error)) return typeof error;
  const { code } = error as { code?: unknown };
  const locations = (error.stack ?? "")
    .replace(error.message, "") // The first lines of a stack repeat the text
    .split("\n")
    .filter((line) => /^\s+at .+:\d+:\d+\)?$/.test(line));
  const label = typeof code === "string" || typeof code === "number" ? `${error.name} (${code})` : error.name;
  return [label, ...locations].join("\n");
}
