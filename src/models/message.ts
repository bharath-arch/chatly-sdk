import type { MediaAttachment } from './mediaTypes.js';

export type MessageType = "text" | "media" | "system";

export interface Message {
  id: string;
  senderId: string;
  receiverId?: string;
  groupId?: string;
  /** Starts with "chatly3." for 1:1 messages since 3.0 */
  ciphertext: string;
  /** Empty for 1:1 messages since 3.0, which need no separate IV */
  iv: string;
  timestamp: number;
  type: MessageType;
  media?: MediaAttachment; // Optional media attachment
}

