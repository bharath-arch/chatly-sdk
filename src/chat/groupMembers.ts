import { exclusively } from "../crypto/deviceKeyManager.js";
import { loadRecord, RECORD_VERSION, saveRecord } from "../crypto/messagePayload.js";
import type { KeyStore } from "../keystore/adapters.js";
import { SessionError } from "../utils/errors.js";

/** How a group differs from what this device last knew. The server decides who is in it. */
export interface GroupMembersChange {
  groupId: string;
  /** User IDs */
  added: string[];
  /** User IDs */
  removed: string[];
}

export interface GroupMembersOptions {
  /**
   * Called before a message is encrypted for people who were not in the group before.
   * Return false to refuse; the message is then not sent. Without it, they are accepted.
   */
  confirmNewMembers?: ((change: GroupMembersChange) => boolean | Promise<boolean>) | undefined;
  /** Called when the members changed since the last message, and were accepted */
  onMembersChanged?: ((change: GroupMembersChange) => void) | undefined;
}

interface MembersRecord {
  version: number;
  members: string[];
}

const membersSecret = (groupId: string) => JSON.stringify(["group-members", groupId]);

/** Remembers on this device who is in a group, to notice when the server's list changes. */
export class GroupMembers {
  constructor(
    private readonly keyStore: KeyStore,
    private readonly userId: string,
    private readonly groupId: string
  ) {}

  /** Record a change that this user made. */
  async apply(change: { added?: string[]; removed?: string[] }): Promise<void> {
    await this.locked(async () => {
      const known = await this.load();
      if (!known) return; // Nothing to compare with yet: the first message sets it
      const { added = [], removed = [] } = change;
      await this.save([...known, ...added].filter((id) => !removed.includes(id)));
    });
  }

  /** Record the members of a new group. */
  async start(members: string[]): Promise<void> {
    await this.locked(() => this.save(members));
  }

  /** Whether someone was a member when this device last looked. */
  async knows(memberId: string): Promise<boolean> {
    return (await this.locked(() => this.load()))?.includes(memberId) ?? false;
  }

  /** Compare with the last known members. Throws if the app refuses new ones. */
  async check(members: string[], options: GroupMembersOptions): Promise<void> {
    const change = this.compare(await this.locked(() => this.load()), members);
    // Not under the lock, because the app may take minutes, or send another message
    if (change.added.length > 0 && options.confirmNewMembers) {
      if ((await options.confirmNewMembers(change)) !== true) {
        throw new SessionError("The new group members were not accepted", {
          groupId: this.groupId,
          userIds: change.added,
        });
      }
    }
    const accepted = await this.locked(async () => {
      const known = await this.load();
      const now = this.compare(known, members);
      if (!known || now.added.length > 0 || now.removed.length > 0) await this.save(members);
      return now;
    });
    // Compared again, so that two messages at once report a change only once
    if (accepted.added.length > 0 || accepted.removed.length > 0) options.onMembersChanged?.(accepted);
  }

  private compare(known: string[] | undefined, members: string[]): GroupMembersChange {
    return {
      groupId: this.groupId,
      added: known ? members.filter((id) => !known.includes(id)) : [],
      removed: known ? known.filter((id) => !members.includes(id)) : [],
    };
  }

  private async load(): Promise<string[] | undefined> {
    return (await loadRecord<MembersRecord>(this.keyStore, this.userId, membersSecret(this.groupId)))
      ?.members;
  }

  private save(members: string[]): Promise<void> {
    const record: MembersRecord = { version: RECORD_VERSION, members: [...new Set(members)] };
    return saveRecord(this.keyStore, this.userId, membersSecret(this.groupId), record);
  }

  private locked<T>(task: () => Promise<T>): Promise<T> {
    return exclusively(this.keyStore, JSON.stringify(["members", this.userId, this.groupId]), task);
  }
}
