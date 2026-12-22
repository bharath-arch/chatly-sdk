import type { Message } from "../models/message.js";
import type { MessageHandler, TransportAdapter } from "./adapters.js";
import {
  ConnectionState,
  RECONNECT_MAX_ATTEMPTS,
  RECONNECT_BASE_DELAY,
  RECONNECT_MAX_DELAY,
  HEARTBEAT_INTERVAL,
  CONNECTION_TIMEOUT,
} from "../constants.js";
import { AuthError, ConfigError, NetworkError, TransportError } from "../utils/errors.js";
import { logger } from "../utils/logger.js";

export interface WebSocketClientOptions {
  /**
   * Get a token that proves who the user is, for example a short-lived JWT from your
   * backend. Called for every connection, so it can return a fresh one.
   */
  getToken: (userId: string) => string | Promise<string>;
  /** How long to wait for the server, in ms. Default: 10 seconds. */
  timeout?: number;
  /** How often to check that the connection is alive, in ms. Default: 30 seconds. */
  heartbeatInterval?: number;
}

/** Sent by `@chatly/server`; see `protocol.ts` there. */
type ServerFrame =
  | { type: "ready"; userId: string }
  | { type: "message"; message: Message }
  | { type: "sent"; id: string }
  | { type: "presence"; userId: string; online: boolean }
  | { type: "error"; code: string; message: string; id?: string; retryAfter?: number }
  | {
      type: "response";
      id: string;
      result?: unknown;
      error?: { code: string; message: string; retryAfter?: number };
    }
  | { type: "keys-low" }
  | { type: "pong" };

interface PendingSend {
  /** Position in the order that messages were sent in */
  sequence: number;
  promise: Promise<void>;
  settle: (error?: Error) => void;
  /** Send the message, and start waiting for the server to confirm it */
  transmit: () => void;
  /** Stop waiting, because the server refused it for now */
  hold: () => void;
}

const CLOSE_UNAUTHORIZED = 4001;
const MAX_RETRY_DELAY = 60_000;

function isRetryable(code: string): boolean {
  return ["internal", "queue-full", "rate-limited"].includes(code);
}

/**
 * Connects to a `@chatly/server`. Signs in with a token in the first frame, never in the
 * URL, because URLs end up in logs.
 */
export class WebSocketClient implements TransportAdapter {
  private socket: WebSocket | null = null;
  private connecting: Promise<void> | null = null;
  private userId: string | null = null;
  private state: ConnectionState = ConnectionState.DISCONNECTED;
  private reconnectAttempts = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private attempt: object | null = null;
  /** Whether anything arrived since the last heartbeat */
  private alive = true;
  private readonly pending = new Map<string, PendingSend>();
  /** Messages to send later, because the server is limiting how fast we send */
  private held: PendingSend[] = [];
  private nextSequence = 0;
  private heldTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly requests = new Map<string, (error: Error | null, result?: unknown) => void>();
  private nextRequest = 0;
  private keysLowHandler: (() => void) | null = null;
  private watched: string[] = [];

  private messageHandler: MessageHandler | null = null;
  private stateHandler: ((state: ConnectionState) => void) | null = null;
  private errorHandler: ((error: Error) => void) | null = null;
  private presenceHandler: ((userId: string, online: boolean) => void) | null = null;

  constructor(
    private readonly url: string,
    private readonly options: WebSocketClientOptions
  ) {
    if (typeof options?.getToken !== "function") {
      throw new ConfigError("WebSocketClient needs a getToken function to sign in");
    }
    const { protocol, hostname } = new URL(url);
    if (protocol === "ws:" && !["localhost", "127.0.0.1", "[::1]"].includes(hostname)) {
      logger.warn("Connecting without TLS: anyone on the network can steal the token. Use wss://");
    }
  }

  async connect(userId: string): Promise<void> {
    if (this.userId === userId) {
      if (this.isConnected()) return;
      if (this.connecting) return this.connecting;
    }
    this.close();
    this.userId = userId;
    this.reconnectAttempts = 0;
    return this.open();
  }

  async disconnect(): Promise<void> {
    logger.info("Disconnecting WebSocket");
    this.close();
    this.updateState(ConnectionState.DISCONNECTED);
  }

  async reconnect(): Promise<void> {
    if (!this.userId) {
      throw new TransportError("Cannot reconnect: no user ID set");
    }
    logger.info("Manual reconnect requested");
    this.close();
    this.updateState(ConnectionState.DISCONNECTED);
    this.reconnectAttempts = 0;
    return this.open();
  }

  /**
   * Send a message. Resolves once the server has it safely queued for the recipients, and
   * rejects if it refuses, does not answer in time, or the connection drops. After a
   * rejection the message may still have arrived; sending it again is safe.
   *
   * If the server says that this is too fast, waits as long as it asks and tries again.
   */
  async send(message: Message): Promise<void> {
    const waiting = this.pending.get(message.id);
    if (waiting) return waiting.promise;
    if (!this.isConnected()) {
      throw new NetworkError("WebSocket not connected");
    }

    let settle!: PendingSend["settle"];
    let timer: ReturnType<typeof setTimeout> | undefined;
    const promise = new Promise<void>((resolve, reject) => {
      settle = (error) => {
        clearTimeout(timer);
        this.pending.delete(message.id);
        this.release(entry);
        if (error) reject(error);
        else resolve();
      };
    });
    const entry: PendingSend = {
      sequence: this.nextSequence++,
      promise,
      settle,
      transmit: () => {
        timer = setTimeout(
          () =>
            settle(new NetworkError("The server did not confirm the message", { messageId: message.id })),
          this.timeout
        );
        this.write({ type: "message", message });
      },
      hold: () => clearTimeout(timer),
    };
    this.pending.set(message.id, entry);
    if (this.held.length > 0) this.held.push(entry); // Joins the back of the line
    else entry.transmit();
    return promise;
  }

  /** Try a message again later. Until it goes through, new ones wait behind it. */
  private holdBack(entry: PendingSend, delay: number): void {
    entry.hold();
    // Several can be refused while on their way. They keep the order they were sent in.
    this.held = [...this.held.filter((other) => other !== entry), entry].sort(
      (a, b) => a.sequence - b.sequence
    );
    if (this.heldTimer) clearTimeout(this.heldTimer);
    this.heldTimer = setTimeout(() => {
      this.heldTimer = null;
      this.held[0]?.transmit();
    }, delay);
  }

  /** Once the first held message is done, send the next one. */
  private release(entry: PendingSend): void {
    const isFirst = this.held[0] === entry;
    this.held = this.held.filter((other) => other !== entry);
    if (isFirst && !this.heldTimer) this.held[0]?.transmit();
  }

  /**
   * Handle incoming messages, one at a time. The server keeps a message, and sends it
   * again after the next connect, until the handler is done and did not return `false`.
   */
  onMessage(handler: MessageHandler): void {
    this.messageHandler = handler;
  }

  onConnectionStateChange(handler: (state: ConnectionState) => void): void {
    this.stateHandler = handler;
  }

  onError(handler: (error: Error) => void): void {
    this.errorHandler = handler;
  }

  onKeysLow(handler: () => void): void {
    this.keysLowHandler = handler;
  }

  /**
   * Ask the server something and wait for the answer. Used by `ServerKeyDirectory`.
   */
  async request(request: { action: string; [field: string]: unknown }): Promise<unknown> {
    if (!this.isConnected()) {
      throw new NetworkError("WebSocket not connected");
    }
    const id = `request-${this.nextRequest++}`;
    return new Promise((resolve, reject) => {
      const finish = (error: Error | null, result?: unknown) => {
        clearTimeout(timer);
        this.requests.delete(id);
        if (error) reject(error);
        else resolve(result);
      };
      const timer = setTimeout(
        () => finish(new NetworkError("The server did not answer", { action: request.action })),
        this.timeout
      );
      this.requests.set(id, finish);
      this.write({ type: "request", id, request });
    });
  }

  /**
   * Follow whether users are online. Replaces the previous list. The server decides whose
   * presence this user may see; others always look offline.
   */
  watchPresence(userIds: string[], handler: (userId: string, online: boolean) => void): void {
    this.watched = [...userIds];
    this.presenceHandler = handler;
    if (this.isConnected()) this.write({ type: "watch", userIds: this.watched });
  }

  getConnectionState(): ConnectionState {
    return this.state;
  }

  isConnected(): boolean {
    return this.state === ConnectionState.CONNECTED && this.socket?.readyState === WebSocket.OPEN;
  }

  private get timeout(): number {
    return this.options.timeout ?? CONNECTION_TIMEOUT;
  }

  private open(): Promise<void> {
    const attempt = this.openSocket(this.userId!).finally(() => {
      if (this.connecting === attempt) this.connecting = null;
    });
    this.connecting = attempt;
    return attempt;
  }

  private async openSocket(userId: string): Promise<void> {
    this.updateState(ConnectionState.CONNECTING);
    logger.info("Connecting to WebSocket", { userId });

    // Lets a later connect() or disconnect() cancel this attempt while it waits
    const started = {};
    this.attempt = started;
    const isCurrent = () => this.attempt === started;

    let token: string;
    try {
      token = await this.options.getToken(userId);
    } catch (error) {
      if (!isCurrent()) throw new NetworkError("Connection attempt cancelled");
      const tokenError = new NetworkError("Could not get a sign-in token", {
        reason: error instanceof Error ? error.message : String(error),
      });
      this.handleError(tokenError);
      this.scheduleReconnect();
      throw tokenError;
    }
    if (!isCurrent()) throw new NetworkError("Connection attempt cancelled");

    await new Promise<void>((resolve, reject) => {
      const socket = new WebSocket(this.url);
      this.socket = socket;
      let ready = false;
      let failure: Error | undefined;
      let work = Promise.resolve();

      const timer = setTimeout(() => {
        failure = new NetworkError("Connection timeout");
        socket.close();
        closed(); // A dead connection may take long to report that it closed
      }, this.timeout);

      let isClosed = false;
      const closed = (event?: CloseEvent) => {
        if (isClosed) return;
        isClosed = true;
        clearTimeout(timer);
        const refused = !ready && event?.code === CLOSE_UNAUTHORIZED;
        const error =
          failure ??
          (refused
            ? new AuthError("The server refused the sign-in token", { userId })
            : new NetworkError("WebSocket closed", { code: event?.code }));
        reject(error); // Has no effect once connected

        if (this.socket !== socket) return; // Closed by us
        logger.info("WebSocket closed", { code: event?.code });
        this.socket = null;
        this.stopHeartbeat();
        this.failPending();
        if (error instanceof AuthError) {
          // Trying again with the same credentials would not help
          this.updateState(ConnectionState.FAILED);
          this.handleError(error);
        } else {
          if (!ready) this.handleError(error);
          this.scheduleReconnect();
        }
      };

      socket.onopen = () => this.write({ type: "auth", token }, socket);
      socket.onclose = closed;
      socket.onerror = () => {}; // Always followed by onclose
      socket.onmessage = (event) => {
        if (this.socket !== socket) return;
        this.alive = true;
        let frame: ServerFrame;
        try {
          frame = JSON.parse(String(event.data)) as ServerFrame;
        } catch {
          this.handleError(new TransportError("The server sent an invalid frame", false));
          return;
        }

        if (!ready) {
          if (frame.type !== "ready") return;
          if (frame.userId !== userId) {
            failure = new AuthError("The token belongs to another user", { userId });
            socket.close();
            closed();
            return;
          }
          ready = true;
          clearTimeout(timer);
          this.reconnectAttempts = 0;
          this.startHeartbeat(socket, closed);
          if (this.watched.length > 0) this.write({ type: "watch", userIds: this.watched });
          this.updateState(ConnectionState.CONNECTED);
          resolve();
          return;
        }
        if (frame.type === "message") {
          const { message } = frame;
          work = work.then(() => this.receive(message, socket));
        } else {
          this.handleFrame(frame);
        }
      };
    });
  }

  private handleFrame(frame: Exclude<ServerFrame, { type: "message" }>): void {
    switch (frame.type) {
      case "sent":
        this.pending.get(frame.id)?.settle();
        break;
      case "error": {
        const waiting = frame.id === undefined ? undefined : this.pending.get(frame.id);
        if (waiting && frame.code === "rate-limited") {
          const delay = Number(frame.retryAfter) || 1000;
          this.holdBack(waiting, Math.min(delay, MAX_RETRY_DELAY));
          break;
        }
        const error = new TransportError(`The server refused: ${frame.message}`, isRetryable(frame.code), {
          code: frame.code,
          ...(frame.id !== undefined && { messageId: frame.id }),
        });
        // A request that was malformed comes back as an error frame too
        const request = frame.id === undefined ? undefined : this.requests.get(frame.id);
        if (!waiting && request) {
          request(error);
          break;
        }
        if (waiting) waiting.settle(error);
        else this.handleError(error);
        break;
      }
      case "response": {
        const finish = this.requests.get(frame.id);
        if (!frame.error) {
          finish?.(null, frame.result);
          break;
        }
        const { code, message, retryAfter } = frame.error;
        finish?.(
          new TransportError(`The server refused: ${message}`, isRetryable(code), {
            code,
            ...(retryAfter !== undefined && { retryAfter }),
          })
        );
        break;
      }
      case "keys-low":
        this.keysLowHandler?.();
        break;
      case "presence":
        this.presenceHandler?.(frame.userId, frame.online);
        break;
    }
  }

  private async receive(message: Message, socket: WebSocket): Promise<void> {
    if (!this.messageHandler) return;
    try {
      if ((await this.messageHandler(message)) === false) return;
    } catch (error) {
      logger.error("Message handler failed", { messageId: message?.id });
      this.handleError(error instanceof Error ? error : new Error(String(error)));
      return;
    }
    if (socket.readyState === WebSocket.OPEN) {
      this.write({ type: "received", id: message.id, senderId: message.senderId }, socket);
    }
  }

  private write(frame: object, socket: WebSocket | null = this.socket): void {
    socket?.send(JSON.stringify(frame));
  }

  /** Close without reconnecting. */
  private close(): void {
    this.attempt = null;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    this.stopHeartbeat();
    const { socket } = this;
    this.socket = null; // First, so that its events are ignored
    socket?.close(1000, "Client disconnect");
    this.failPending();
  }

  private failPending(): void {
    if (this.heldTimer) clearTimeout(this.heldTimer);
    this.heldTimer = null;
    this.held = []; // First, so that settling one does not send the next
    for (const { settle } of [...this.pending.values()]) {
      settle(new NetworkError("The connection closed before the server confirmed the message"));
    }
    for (const finish of [...this.requests.values()]) {
      finish(new NetworkError("The connection closed before the server answered"));
    }
  }

  private scheduleReconnect(): void {
    if (this.reconnectAttempts >= RECONNECT_MAX_ATTEMPTS) {
      logger.error("Giving up on reconnecting", { attempts: this.reconnectAttempts });
      this.updateState(ConnectionState.FAILED);
      return;
    }
    this.reconnectAttempts++;
    // Exponential backoff with jitter
    const delay =
      Math.min(RECONNECT_BASE_DELAY * 2 ** (this.reconnectAttempts - 1), RECONNECT_MAX_DELAY) +
      Math.random() * 1000;
    logger.info("Scheduling reconnect", { attempt: this.reconnectAttempts, delay });
    this.updateState(ConnectionState.RECONNECTING);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.open().catch(() => {}); // Already reported, and scheduled again
    }, delay);
  }

  private startHeartbeat(socket: WebSocket, closed: () => void): void {
    this.stopHeartbeat();
    this.alive = true;
    this.heartbeatTimer = setInterval(() => {
      if (!this.alive) {
        logger.warn("The server stopped answering");
        socket.close();
        closed();
        return;
      }
      this.alive = false;
      this.write({ type: "ping" }, socket);
    }, this.options.heartbeatInterval ?? HEARTBEAT_INTERVAL);
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    this.heartbeatTimer = null;
  }

  private updateState(state: ConnectionState): void {
    if (this.state === state) return;
    logger.info("Connection state changed", { from: this.state, to: state });
    this.state = state;
    this.stateHandler?.(state);
  }

  private handleError(error: Error): void {
    this.errorHandler?.(error);
  }
}
