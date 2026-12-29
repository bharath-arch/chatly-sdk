import { SDKError } from "../utils/errors.js";

/**
 * - `permission-denied`: the user or the browser's settings refused it
 * - `not-found`: there is no such device, or it was unplugged
 * - `in-use`: another program uses it, or it does not work
 * - `cancelled`: the user closed the dialog to choose a screen
 * - `not-supported`: this browser cannot do it, or the page is not served over HTTPS
 * - `too-slow`: an effect needs a faster device
 */
export type MediaErrorReason = "permission-denied" | "not-found" | "in-use" | "cancelled" | "not-supported" | "too-slow";

/** The camera, microphone or screen cannot be used. `reason` says what to tell the user. */
export class MediaError extends SDKError {
  constructor(
    message: string,
    readonly reason: MediaErrorReason
  ) {
    super(message, "MEDIA_ERROR", reason === "in-use", { reason });
  }
}

/** Browsers use the names of `DOMException`, and not all the same ones. */
export function toMediaError(error: unknown): MediaError {
  const name = error instanceof Error || error instanceof DOMException ? error.name : "";
  switch (name) {
    case "NotAllowedError":
    case "SecurityError":
      return new MediaError("The user or the browser did not allow it", "permission-denied");
    case "NotFoundError":
    case "OverconstrainedError":
      return new MediaError("There is no such device", "not-found");
    case "NotReadableError":
    case "AbortError":
      return new MediaError("The device is in use or does not work", "in-use");
    default:
      return new MediaError("This browser cannot do it", "not-supported");
  }
}

export interface Devices {
  microphones: MediaDeviceInfo[];
  cameras: MediaDeviceInfo[];
  /** Empty where the browser does not let pages choose, such as in Safari */
  speakers: MediaDeviceInfo[];
}

function mediaDevices(): MediaDevices {
  // Missing on pages without HTTPS
  if (typeof navigator === "undefined" || !navigator.mediaDevices) {
    throw new MediaError("Cameras and microphones need a browser and HTTPS", "not-supported");
  }
  return navigator.mediaDevices;
}

/**
 * The devices of this computer. Before the user allowed a camera or microphone, browsers
 * leave out the names, so ask again afterwards.
 *
 * Browsers can wait with the answer until the user looks at the page.
 */
export async function listDevices(): Promise<Devices> {
  const devices = await mediaDevices().enumerateDevices();
  const of = (kind: MediaDeviceKind) => devices.filter((device) => device.kind === kind);
  return { microphones: of("audioinput"), cameras: of("videoinput"), speakers: of("audiooutput") };
}

/** Calls the listener when a device is plugged in or out. Returns a function that stops it. */
export function onDevicesChanged(listener: () => void): () => void {
  const devices = mediaDevices();
  devices.addEventListener("devicechange", listener);
  return () => devices.removeEventListener("devicechange", listener);
}

/** Opens a microphone or camera. Asks the user for permission if needed. */
export async function openDevice(
  kind: "microphone" | "camera",
  constraints: MediaTrackConstraints
): Promise<MediaStreamTrack> {
  const devices = mediaDevices();
  try {
    const stream = await devices.getUserMedia(kind === "microphone" ? { audio: constraints } : { video: constraints });
    return stream.getTracks()[0]!;
  } catch (error) {
    throw toMediaError(error);
  }
}
