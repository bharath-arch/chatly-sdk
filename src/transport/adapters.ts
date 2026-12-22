import { Message } from "../models/message.js";
import { ConnectionState } from "../constants.js";

/**
 * Handles an incoming message. Resolves to `false` if the message was not stored, so that
 * a transport that supports it can deliver it again.
 */
export type MessageHandler = (message: Message) => void | boolean | Promise<void | boolean>;

/**
 * Transport adapter interface for network communication
 */
export interface TransportAdapter {
  /**
   * Connect to the transport
   * @param userId - User ID to connect as
   */
  connect(userId: string): Promise<void>;

  /**
   * Disconnect from the transport
   */
  disconnect(): Promise<void>;

  /**
   * Reconnect to the transport
   */
  reconnect(): Promise<void>;

  /**
   * Send a message. Reject if it is not known to have arrived; it is then tried again.
   * @param message - Message to send
   */
  send(message: Message): Promise<void>;

  /**
   * Register a message handler
   * @param handler - Function to call when a message is received
   */
  onMessage(handler: MessageHandler): void;

  /**
   * Register a connection state change handler
   * @param handler - Function to call when connection state changes
   */
  onConnectionStateChange?(handler: (state: ConnectionState) => void): void;

  /**
   * Register an error handler
   * @param handler - Function to call when an error occurs
   */
  onError?(handler: (error: Error) => void): void;

  /**
   * Register a handler for when the user should upload more one-time keys. `ChatSDK` then
   * calls `publishKeys()`.
   */
  onKeysLow?(handler: () => void): void;

  /**
   * Get the current connection state
   */
  getConnectionState(): ConnectionState;

  /**
   * Check if transport is connected
   */
  isConnected(): boolean;
}
