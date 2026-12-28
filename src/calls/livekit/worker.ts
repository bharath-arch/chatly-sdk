// Runs in a web worker of its own. LiveKit's worker sets its handlers when it is imported.
import "livekit-client/e2ee-worker";
import { alwaysEncrypted } from "./alwaysEncrypted.js";

interface Transformer {
  readable: unknown;
  writable: unknown;
  options: Record<string, unknown>;
}
interface WorkerScope {
  onmessage: ((event: { data: Parameters<typeof alwaysEncrypted>[0] }) => void) | null;
  onrtctransform?: ((event: { transformer: Transformer }) => void) | null;
}

const scope = globalThis as unknown as WorkerScope;
const { onmessage, onrtctransform } = scope;
if (!onmessage) throw new Error("LiveKit's worker has changed");

scope.onmessage = ({ data }) => {
  const message = alwaysEncrypted(data);
  if (message) onmessage({ data: message });
};
if (onrtctransform) {
  scope.onrtctransform = ({ transformer: { readable, writable, options } }) =>
    onrtctransform({ transformer: { readable, writable, options: { ...options, encrypted: true } } });
}
