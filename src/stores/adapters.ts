import type { UserProfile, StoredUser } from "../models/user.js";
import type { Message } from "../models/message.js";
import type { Group } from "../models/group.js";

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
  findById(id: string): Promise<Message | undefined>;
  listByUser(userId: string): Promise<Message[]>;
  listByGroup(groupId: string): Promise<Message[]>;
  delete(id: string): Promise<void>;
}

export interface GroupStoreAdapter {
  create(group: Group): Promise<Group>;
  findById(id: string): Promise<Group | undefined>;
  list(): Promise<Group[]>;
}
