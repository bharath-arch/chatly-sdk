/** Generate a random ID (UUID v4). */
export function generateUUID(): string {
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID();

  // Missing on some platforms that do have getRandomValues, such as React Native polyfills
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6]! & 0x0f) | 0x40; // Version 4
  bytes[8] = (bytes[8]! & 0x3f) | 0x80; // Variant 10
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return hex.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
}
