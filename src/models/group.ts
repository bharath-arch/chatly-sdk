import type { UserProfile } from "./user.js";

export interface Group {
  id: string;
  name: string;
  members: UserProfile[];
  createdAt: number;
}
