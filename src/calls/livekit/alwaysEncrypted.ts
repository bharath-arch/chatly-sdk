interface WorkerMessage {
  kind: string;
  data?: Record<string, unknown>;
}

/**
 * LiveKit's client passes media on without decrypting it if the media server calls it
 * unencrypted. A dishonest server could so put its own sound into a call. This changes what
 * the worker is told: everything is encrypted, always. What is not cannot be decrypted, and
 * is dropped.
 *
 * Returns `undefined` for messages that the worker must not get.
 */
export function alwaysEncrypted<Message extends WorkerMessage>(message: Message): Message | undefined {
  switch (message.kind) {
    // Marks pictures that the server makes itself, which are not encrypted
    case "setSifTrailer":
      return undefined;
    case "enable":
      return { ...message, data: { ...message.data, enabled: true } };
    case "decode":
    case "setEncrypted":
    case "updateCodec":
      return { ...message, data: { ...message.data, encrypted: true } };
    default:
      return message;
  }
}
