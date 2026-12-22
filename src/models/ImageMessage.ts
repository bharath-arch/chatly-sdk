
import type { Message } from './message.js';

export interface ImageMessage extends Message {
  imageUrl: string;
}
