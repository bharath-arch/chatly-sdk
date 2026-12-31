/** Lets people ask to join the call of a group that they are not in. */
export interface CallLink {
  /** Random. Whoever knows it can ask to join */
  id: string;
  groupId: string;
  /** The host who made it */
  createdBy: string;
  createdAt: number;
  expiresAt: number;
}

/** Where links are kept. Several servers need a shared one, such as a table in your database. */
export interface CallLinkStore {
  save(link: CallLink): Promise<void>;
  /** May return one that expired */
  find(id: string): Promise<CallLink | undefined>;
  list(groupId: string): Promise<CallLink[]>;
  remove(id: string): Promise<void>;
}

/** For one server. Links are gone when it stops. */
export class InMemoryCallLinks implements CallLinkStore {
  private readonly links = new Map<string, CallLink>();

  async save(link: CallLink): Promise<void> {
    const now = Date.now();
    for (const { id, expiresAt } of this.links.values()) if (expiresAt <= now) this.links.delete(id);
    this.links.set(link.id, { ...link });
  }

  async find(id: string): Promise<CallLink | undefined> {
    return this.links.get(id);
  }

  async list(groupId: string): Promise<CallLink[]> {
    return [...this.links.values()].filter((link) => link.groupId === groupId);
  }

  async remove(id: string): Promise<void> {
    this.links.delete(id);
  }
}
