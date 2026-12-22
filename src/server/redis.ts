/**
 * Run several servers, connected through Redis 7 or newer.
 *
 * @module chatly-sdk/server/redis
 */
import { createHash, randomUUID } from "node:crypto";
import type { Cluster } from "./cluster.js";
import type { RelayMessage } from "./protocol.js";
import { keyOf, QueueFullError, sizeOf } from "./queue.js";
import type { MessageQueue } from "./queue.js";

/** The parts used of a client from the `redis` package. Redis Cluster is not supported. */
export interface RedisClient {
  sendCommand(command: string[]): Promise<unknown>;
}

export interface RedisSubscriber {
  subscribe(channel: string, listener: (data: string) => void): Promise<unknown>;
  unsubscribe(channel: string): Promise<unknown>;
  on(event: "ready", listener: () => void): unknown;
}

const DEFAULT_PREFIX = "chatly:";

function run(client: RedisClient, script: string, args: (string | number)[]): Promise<unknown> {
  return client.sendCommand(["EVAL", script, "0", ...args.map(String)]);
}

// A group message is stored once, under a hash of its content, with the number of queues
// that hold it. Per user, `:order` has the messages by age and `:content` their hashes.

const ADD = `
local prefix, key, hash, sender, size, body = ARGV[1], ARGV[2], ARGV[3], ARGV[4], tonumber(ARGV[5]), ARGV[6]
local perUser, total, perSender = tonumber(ARGV[7]), tonumber(ARGV[8]), tonumber(ARGV[9])
local message = prefix .. 'message:' .. hash
local users = {}
for i = 10, #ARGV do
  local queue = prefix .. 'queue:' .. ARGV[i]
  if redis.call('HEXISTS', queue .. ':content', key) == 0 then
    if redis.call('ZCARD', queue .. ':order') >= perUser then return 0 end
    users[#users + 1] = queue
  end
end
if #users == 0 then return 1 end
if redis.call('EXISTS', message) == 0 then
  if tonumber(redis.call('GET', prefix .. 'size') or 0) + size > total then return 0 end
  if tonumber(redis.call('HGET', prefix .. 'sizes', sender) or 0) + size > perSender then return 0 end
  redis.call('HSET', message, 'body', body, 'size', size, 'sender', sender)
  redis.call('INCRBY', prefix .. 'size', size)
  redis.call('HINCRBY', prefix .. 'sizes', sender, size)
end
redis.call('HINCRBY', message, 'queues', #users)
for _, queue in ipairs(users) do
  redis.call('ZADD', queue .. ':order', redis.call('INCR', prefix .. 'sequence'), key)
  redis.call('HSET', queue .. ':content', key, hash)
end
return 1`;

const REMOVE = `
local prefix, queue, key = ARGV[1], ARGV[1] .. 'queue:' .. ARGV[2], ARGV[3]
local hash = redis.call('HGET', queue .. ':content', key)
if not hash then return end
redis.call('HDEL', queue .. ':content', key)
redis.call('ZREM', queue .. ':order', key)
local message = prefix .. 'message:' .. hash
if redis.call('HINCRBY', message, 'queues', -1) > 0 then return end
local size, sender = redis.call('HGET', message, 'size'), redis.call('HGET', message, 'sender')
redis.call('DEL', message)
redis.call('DECRBY', prefix .. 'size', size)
if redis.call('HINCRBY', prefix .. 'sizes', sender, '-' .. size) <= 0 then
  redis.call('HDEL', prefix .. 'sizes', sender)
end`;

const LIST = `
local prefix, queue = ARGV[1], ARGV[1] .. 'queue:' .. ARGV[2]
local page = redis.call('ZRANGEBYSCORE', queue .. ':order', '(' .. ARGV[3], '+inf', 'WITHSCORES', 'LIMIT', 0, ARGV[4])
local result = {}
for i = 1, #page, 2 do
  local hash = redis.call('HGET', queue .. ':content', page[i])
  result[#result + 1] = page[i + 1]
  result[#result + 1] = redis.call('HGET', prefix .. 'message:' .. hash, 'body')
end
return result`;

const PAGE_SIZE = 50;

export interface RedisQueueOptions {
  /** Put before every key. Default: "chatly:" */
  prefix?: string;
  /** Messages that may wait for one user. Default: 10,000 */
  maxPerUser?: number;
  /** Characters of message content that may wait in total. Default: 256 MiB */
  maxTotalSize?: number;
  /** The same for one sender, so that nobody uses up the space for everyone. Default: 16 MiB */
  maxSizePerSender?: number;
}

/** Keeps waiting messages in Redis, for one or more servers. */
export class RedisQueue implements MessageQueue {
  private readonly prefix: string;
  private readonly limits: number[];

  constructor(
    private readonly client: RedisClient,
    options: RedisQueueOptions = {}
  ) {
    this.prefix = options.prefix ?? DEFAULT_PREFIX;
    this.limits = [
      options.maxPerUser ?? 10_000,
      options.maxTotalSize ?? 256 * 1024 * 1024,
      options.maxSizePerSender ?? 16 * 1024 * 1024,
    ];
  }

  add(userId: string, message: RelayMessage): Promise<void> {
    return this.addToAll([userId], message);
  }

  /** Either everyone gets the message or nobody does. */
  async addToAll(userIds: string[], message: RelayMessage): Promise<void> {
    if (userIds.length === 0) return;
    const body = JSON.stringify(message);
    const hash = createHash("sha256").update(body).digest("base64");
    let added;
    try {
      added = await run(this.client, ADD, [
        this.prefix, keyOf(message.senderId, message.id), hash, message.senderId, sizeOf(message), body,
        ...this.limits, ...userIds,
      ]);
    } catch (error) {
      if (error instanceof Error && error.message.includes("OOM")) throw new QueueFullError();
      throw error;
    }
    if (added !== 1) throw new QueueFullError();
  }

  async list(userId: string): Promise<RelayMessage[]> {
    const messages: RelayMessage[] = [];
    let last = "0";
    for (;;) {
      const page = (await run(this.client, LIST, [this.prefix, userId, last, PAGE_SIZE])) as string[];
      for (let i = 0; i < page.length; i += 2) {
        last = page[i]!;
        messages.push(JSON.parse(page[i + 1]!) as RelayMessage);
      }
      if (page.length < PAGE_SIZE * 2) return messages;
    }
  }

  async remove(userId: string, senderId: string, messageId: string): Promise<void> {
    await run(this.client, REMOVE, [this.prefix, userId, keyOf(senderId, messageId)]);
  }
}

// Which servers a user is connected to, with the time until which that counts. A server
// that crashes stops renewing it. The clock is the one of Redis, so servers can differ.

const NOW = `
local time = redis.call('TIME')
local now = time[1] * 1000 + math.floor(time[2] / 1000)
local key = ARGV[1] .. 'online:' .. ARGV[2]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now)`;

const JOIN = `${NOW}
local first = redis.call('ZCARD', key) == 0
redis.call('ZADD', key, now + ARGV[4], ARGV[3])
if redis.call('PTTL', key) < tonumber(ARGV[4]) then redis.call('PEXPIRE', key, ARGV[4]) end
if first then redis.call('PUBLISH', ARGV[1] .. 'presence:' .. ARGV[2], 'online') end`;

const LEAVE = `${NOW}
if redis.call('ZREM', key, ARGV[3]) == 1 and redis.call('ZCARD', key) == 0 then
  redis.call('PUBLISH', ARGV[1] .. 'presence:' .. ARGV[2], 'offline')
end`;

const IS_ONLINE = `${NOW}
return redis.call('ZCARD', key)`;

export interface RedisClusterOptions {
  client: RedisClient;
  /** A second connection, because Redis allows nothing else on one that subscribes */
  subscriber: RedisSubscriber;
  /** Put before every key and channel. Default: "chatly:" */
  prefix?: string;
}

/** Lets several servers deliver to each other's users, and share who is online. */
export class RedisCluster implements Cluster {
  private readonly id = randomUUID();
  private readonly prefix: string;

  constructor(private readonly options: RedisClusterOptions) {
    this.prefix = options.prefix ?? DEFAULT_PREFIX;
  }

  async subscribe(channel: string, listener: (data: string) => void): Promise<void> {
    await this.options.subscriber.subscribe(this.prefix + channel, listener);
  }

  async unsubscribe(channel: string): Promise<void> {
    await this.options.subscriber.unsubscribe(this.prefix + channel);
  }

  async publish(channel: string, data: string): Promise<void> {
    await this.options.client.sendCommand(["PUBLISH", this.prefix + channel, data]);
  }

  async join(userId: string, ttl: number): Promise<void> {
    await run(this.options.client, JOIN, [this.prefix, userId, this.id, Math.ceil(ttl)]);
  }

  async leave(userId: string): Promise<void> {
    await run(this.options.client, LEAVE, [this.prefix, userId, this.id]);
  }

  async isOnline(userId: string): Promise<boolean> {
    return Number(await run(this.options.client, IS_ONLINE, [this.prefix, userId])) > 0;
  }

  onResync(listener: () => void): void {
    this.options.subscriber.on("ready", listener);
  }
}
