import { createHmac, randomUUID } from "node:crypto";
import { RequestRefused } from "./keys.js";
import { Buckets, TokenBucket } from "./limits.js";

/** A STUN or TURN server, in the form that browsers take. */
export interface IceServer {
  urls: string | string[];
  username?: string;
  credential?: string;
}

export interface TurnOptions {
  /** Such as `turn:turn.example.com:3478` and `turns:turn.example.com:5349` */
  urls: string | string[];
  /** The `static-auth-secret` of coturn. Never send it to clients */
  secret: string;
  /** How long the password works, in seconds. Must cover the longest call. Default: 12 hours */
  lifetime?: number;
}

/**
 * Makes a password for a TURN server that expires. Works with coturn and other servers that
 * support `use-auth-secret`, which check it without asking anyone. The user name is random,
 * so that the TURN server does not learn who is calling.
 */
export function createTurnServer({ urls, secret, lifetime = 12 * 3600 }: TurnOptions): IceServer {
  if (!secret) throw new TypeError("createTurnServer needs the secret of the TURN server");
  if (!(lifetime > 0)) throw new TypeError("The lifetime must be a number above 0");
  const username = `${Math.floor(Date.now() / 1000 + lifetime)}:${randomUUID()}`;
  // SHA-1 is what TURN servers expect here. As an HMAC with a long secret, it is not broken
  const credential = createHmac("sha1", secret).update(username).digest("base64");
  return { urls, username, credential };
}

const REQUESTS_PER_SECOND = 0.1;
const REQUEST_BURST = 20;

/** Tells signed-in users which servers to use for calls. */
export class IceService {
  private readonly requests = new Buckets<[TokenBucket]>(() => [
    new TokenBucket(REQUESTS_PER_SECOND, REQUEST_BURST),
  ]);

  constructor(private readonly getIceServers: (userId: string) => IceServer[] | Promise<IceServer[]>) {}

  async handle(userId: string): Promise<IceServer[]> {
    const [bucket] = this.requests.get(userId);
    const retryAfter = bucket.wait(1);
    if (retryAfter > 0) throw new RequestRefused("rate-limited", "Too many calls", retryAfter);
    bucket.take(1);
    return this.getIceServers(userId);
  }

  prune(): void {
    this.requests.prune();
  }
}
