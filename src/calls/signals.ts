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
  | { action: "restart" };

const MAX_CALL_ID_LENGTH = 64;
const MAX_SDP_LENGTH = 200_000;
const MAX_CANDIDATES = 100;
const MAX_CANDIDATE_LENGTH = 1000;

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
    default:
      return undefined;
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
