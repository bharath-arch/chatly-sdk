import type { PublicIdentity } from "./deviceKeyManager.js";

// The design of Signal's numeric fingerprint: 30 digits (about 100 bits) per person.
// Repeating the hash makes it 5200 times slower to search for a key with similar digits.
// https://github.com/signalapp/libsignal/blob/main/rust/protocol/src/fingerprint.rs
const ITERATIONS = 5200;
const GROUPS_PER_PERSON = 6;

async function fingerprint(userId: string, identity: PublicIdentity): Promise<string> {
  const content = new TextEncoder().encode(
    JSON.stringify(["chatly-safety-number", 1, userId, identity.identityKey, identity.signingKey])
  );
  let hash = new Uint8Array(await crypto.subtle.digest("SHA-512", content));
  const input = new Uint8Array(hash.length + content.length);
  input.set(content, hash.length);
  for (let i = 1; i < ITERATIONS; i++) {
    input.set(hash);
    hash = new Uint8Array(await crypto.subtle.digest("SHA-512", input));
  }

  const groups: string[] = [];
  for (let group = 0; group < GROUPS_PER_PERSON; group++) {
    const value = hash.subarray(group * 5, group * 5 + 5).reduce((sum, byte) => sum * 256 + byte, 0);
    groups.push(String(value % 100_000).padStart(5, "0"));
  }
  return groups.join(" ");
}

/** 60 digits that depend on both people's keys, and are the same for both of them. */
export async function safetyNumber(
  a: { userId: string; identity: PublicIdentity },
  b: { userId: string; identity: PublicIdentity }
): Promise<string> {
  const both = await Promise.all([
    fingerprint(a.userId, a.identity),
    fingerprint(b.userId, b.identity),
  ]);
  return both.sort().join(" ");
}

/** Compare a number that was typed or scanned, whatever its spacing. */
export function sameSafetyNumber(a: string, b: string): boolean {
  const digits = (value: string) => value.replace(/\s/g, "");
  return digits(a) === digits(b);
}
