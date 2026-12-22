import type { UserProfile, StoredUser } from "../models/user.js";
import type { Message } from "../models/message.js";
import type { Group } from "../models/group.js";
import type { ClaimedKeys, DeviceKeys, SignedKey } from "../models/deviceKeys.js";

/**
 * Stores public user profiles, usually on a server. Private keys never reach it;
 * they live in a `KeyStore` on the user's device.
 */
export interface UserStoreAdapter {
  create(user: UserProfile): Promise<UserProfile>;
  findById(id: string): Promise<UserProfile | undefined>;
  save(user: StoredUser): Promise<void>;
  list(): Promise<UserProfile[]>;
}

export interface MessageStoreAdapter {
  create(message: Message): Promise<Message>;
  /** Also used to find the message that holds the key for a later group message. */
  findById(id: string): Promise<Message | undefined>;
  listByUser(userId: string): Promise<Message[]>;
  listByGroup(groupId: string): Promise<Message[]>;
  delete(id: string): Promise<void>;
}

export interface GroupStoreAdapter {
  create(group: Group): Promise<Group>;
  /** Must return the current members: they decide who gets the key for new messages. */
  findById(id: string): Promise<Group | undefined>;
  /** Replace an existing group, including its members. */
  save(group: Group): Promise<void>;
  list(): Promise<Group[]>;
}

/**
 * Holds the signed public keys that let someone start an encrypted chat with a user
 * who is offline. Usually backed by your server, and never holds private keys.
 *
 * The server must check who is calling: only a user may put or add their own keys.
 * It should also rate-limit `claimKeys()`, which uses up a key on every call.
 */
export interface KeyDirectoryAdapter {
  getDeviceKeys(userId: string): Promise<DeviceKeys | undefined>;

  /**
   * Store or replace a user's device keys. If `identityKey` changes, delete the
   * user's one-time keys in the same transaction, because they belong to the old one.
   */
  putDeviceKeys(keys: DeviceKeys): Promise<void>;

  /** Add one-time keys. Must fail if `identityKey` is not the user's current one. */
  addOneTimeKeys(userId: string, identityKey: string, keys: SignedKey[]): Promise<void>;

  countOneTimeKeys(userId: string): Promise<number>;

  /**
   * Return a user's device keys and remove one of their one-time keys. This must be
   * atomic: two callers must never receive the same one-time key. When none are left,
   * omit `oneTimeKey`, and the caller uses the fallback key.
   */
  claimKeys(userId: string): Promise<ClaimedKeys | undefined>;
}
