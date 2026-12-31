import { base64ToBytes } from "../crypto/utils.js";
import { MAX_PEOPLE_AT_ONCE } from "./callPeople.js";
import type { CallPerson } from "./callPeople.js";
import { KEY_SLOTS } from "./mediaServer.js";

/** An address at which a device may be reached, as in `RTCIceCandidateInit`. */
export interface CallCandidate {
  candidate: string;
  sdpMid: string | null;
  sdpMLineIndex: number | null;
  usernameFragment: string | null;
}

/**
 * What two devices tell each other about a call. `docs/adr/0002-calls.md` shows the order.
 */
export type CallSignal =
  | { action: "invite"; video: boolean }
  /** The invite arrived. The device rings only after the caller answers with `ring` */
  | { action: "received" }
  | { action: "ring" }
  | { action: "accept" }
  | { action: "decline"; reason: "declined" | "busy" }
  | { action: "end" }
  | { action: "description"; type: "offer" | "answer"; sdp: string }
  | { action: "candidates"; candidates: CallCandidate[] }
  /** Asks the caller for a new offer, because the connection was lost */
  | { action: "restart" }
  /**
   * The key with which the sender encrypts their media in the call of a group. `callId` is
   * then one that the sender made up when they joined
   */
  | { action: "group-key"; groupId: string; index: number; key: string }
  /** The sender started the call of a group. It can be over by now, so ask the server */
  | { action: "group-call"; groupId: string }
  /** Asks a participant who the others are, see `CallPeople` */
  | { action: "group-who"; groupId: string }
  /** Who takes part, and who does not anymore. Only believed from a member of the group */
  | { action: "group-people"; groupId: string; people: CallPerson[]; removed: string[] };

const MAX_CALL_ID_LENGTH = 64;
const MAX_SDP_LENGTH = 200_000;
const MAX_CANDIDATES = 100;
const MAX_CANDIDATE_LENGTH = 1000;
const MAX_GROUP_ID_LENGTH = 256;
const GROUP_KEY_BYTES = 32;
const MAX_USER_ID_LENGTH = 255;
const MAX_NAME_LENGTH = 200;

type Fields = Record<string, unknown>;

const isFields = (value: unknown): value is Fields => typeof value === "object" && value !== null;
const isText = (value: unknown, max: number): value is string =>
  typeof value === "string" && value.length <= max;

export function isCallId(value: unknown): value is string {
  return isText(value, MAX_CALL_ID_LENGTH) && value.length > 0;
}

/**
 * Check a signal that a contact sent, who can run changed software. Copies the known
 * fields only. Returns `undefined` if it is malformed, or from a later version.
 */
export function parseCallSignal(value: unknown): CallSignal | undefined {
  if (!isFields(value)) return undefined;
  const { action } = value;
  switch (action) {
    case "invite":
      return typeof value.video === "boolean" ? { action, video: value.video } : undefined;
    case "received":
    case "ring":
    case "accept":
    case "end":
    case "restart":
      return { action };
    case "decline": {
      const { reason } = value;
      return reason === "declined" || reason === "busy" ? { action, reason } : undefined;
    }
    case "description": {
      const { type, sdp } = value;
      return (type === "offer" || type === "answer") && isText(sdp, MAX_SDP_LENGTH)
        ? { action, type, sdp }
        : undefined;
    }
    case "candidates": {
      if (!Array.isArray(value.candidates) || value.candidates.length > MAX_CANDIDATES) return undefined;
      const candidates = value.candidates.map(parseCandidate);
      return candidates.every((candidate) => candidate !== undefined) ? { action, candidates } : undefined;
    }
    case "group-key": {
      const { groupId, index, key } = value;
      return isText(groupId, MAX_GROUP_ID_LENGTH) &&
        Number.isInteger(index) &&
        (index as number) >= 0 &&
        (index as number) < KEY_SLOTS &&
        isKey(key)
        ? { action, groupId, index: index as number, key }
        : undefined;
    }
    case "group-call": {
      const { groupId } = value;
      return isText(groupId, MAX_GROUP_ID_LENGTH) ? { action, groupId } : undefined;
    }
    case "group-who": {
      const { groupId } = value;
      return isText(groupId, MAX_GROUP_ID_LENGTH) ? { action, groupId } : undefined;
    }
    case "group-people": {
      const { groupId, people, removed } = value;
      if (!isText(groupId, MAX_GROUP_ID_LENGTH) || !Array.isArray(people) || !Array.isArray(removed)) return undefined;
      if (people.length > MAX_PEOPLE_AT_ONCE || removed.length > MAX_PEOPLE_AT_ONCE) return undefined;
      if (!removed.every((id) => isText(id, MAX_USER_ID_LENGTH))) return undefined;
      const parsed = people.map(parsePerson);
      return parsed.every((person) => person !== undefined) ? { action, groupId, people: parsed, removed } : undefined;
    }
    default:
      return undefined;
  }
}

/** Without characters that break lines or turn around the text after them. For names that others chose. */
export function plainName(name: string): string {
  return name.replace(/[\p{Cc}\u2028\u2029\u200E\u200F\u202A-\u202E\u2066-\u2069]/gu, "");
}

function parsePerson(value: unknown): CallPerson | undefined {
  if (!isFields(value)) return undefined;
  const { userId, name, isGuest, identityKey } = value;
  if (!isText(userId, MAX_USER_ID_LENGTH) || userId === "" || !isText(name, MAX_NAME_LENGTH)) return undefined;
  return typeof isGuest === "boolean" && isKey(identityKey) ? { userId, name: plainName(name), isGuest, identityKey } : undefined;
}

function isKey(value: unknown): value is string {
  if (!isText(value, 100)) return false;
  try {
    return base64ToBytes(value).length === GROUP_KEY_BYTES;
  } catch {
    return false;
  }
}

function parseCandidate(value: unknown): CallCandidate | undefined {
  if (!isFields(value)) return undefined;
  const { candidate, sdpMid = null, sdpMLineIndex = null, usernameFragment = null } = value;
  const isName = (name: unknown): name is string | null => name === null || isText(name, MAX_CANDIDATE_LENGTH);
  const isIndex = (index: unknown): index is number | null =>
    index === null || (Number.isInteger(index) && (index as number) >= 0 && (index as number) <= 0xffff);
  if (
    !isText(candidate, MAX_CANDIDATE_LENGTH) ||
    !isName(sdpMid) ||
    !isIndex(sdpMLineIndex) ||
    !isName(usernameFragment)
  ) {
    return undefined;
  }
  return { candidate, sdpMid, sdpMLineIndex, usernameFragment };
}
