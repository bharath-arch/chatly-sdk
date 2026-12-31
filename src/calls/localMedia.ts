import { EventEmitter } from "events";
import { SessionError } from "../utils/errors.js";
import { logger } from "../utils/logger.js";
import type { MediaSource } from "./connection.js";
import { openDevice } from "./media.js";
import type { TrackProcessor } from "./trackProcessor.js";

export type LocalSource = "microphone" | "camera";

/** `deviceId` is one from `listDevices()`; other constraints are passed to the browser. */
export type DeviceOptions = MediaTrackConstraints;

const DEFAULTS: Record<LocalSource, MediaTrackConstraints> = {
  microphone: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
  camera: { width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30 } },
};

/** What a call needs to send tracks. */
export type SendTrack = (source: MediaSource, track: MediaStreamTrack | null) => Promise<void>;

/**
 * The user's own microphone and camera. Works without a call, for a preview, and can then
 * be handed to a call, which takes care of it from there.
 *
 * Events:
 * - `change` when something was turned on or off
 * - `lost` with `"microphone"` or `"camera"`, when it stopped by itself, for example because
 *   it was unplugged or the user took back the permission. It is then off.
 * - `processor-failed` with `"microphone"` or `"camera"` and an error, when the processor from
 *   `useProcessor()` stopped working. `whenFailed` of the processor says what happens then.
 */
export class LocalMedia extends EventEmitter {
  private readonly tracks = new Map<LocalSource, MediaStreamTrack>();
  /** What is sent instead of the track of the device, if there is a processor */
  private readonly processed = new Map<LocalSource, MediaStreamTrack>();
  private readonly processors = new Map<LocalSource, TrackProcessor>();
  private readonly options: Record<LocalSource, DeviceOptions> = { microphone: {}, camera: {} };
  private readonly work: Record<LocalSource, Promise<unknown>> = {
    microphone: Promise.resolve(),
    camera: Promise.resolve(),
  };
  private send: SendTrack | undefined;
  private isStopped = false;
  private isClaimed = false;

  /** Whether others can hear the user. */
  get isMicrophoneOn(): boolean {
    return this.tracks.get("microphone")?.enabled ?? false;
  }

  get isCameraOn(): boolean {
    return this.tracks.has("camera");
  }

  /** The user's own picture, to show it in a muted `<video>`. */
  get cameraTrack(): MediaStreamTrack | undefined {
    return this.output("camera");
  }

  get microphoneTrack(): MediaStreamTrack | undefined {
    return this.output("microphone");
  }

  private output(source: LocalSource): MediaStreamTrack | undefined {
    return this.processed.get(source) ?? this.tracks.get(source);
  }

  /**
   * Change the sound or picture before it is sent, for example with `NoiseRemoval` or
   * `BackgroundEffect` from `chatly-sdk/calls/effects`. Works also while the device is on.
   * `undefined` sends it as it is again. Rejects if the processor does not start, and then
   * nothing changes.
   */
  async useProcessor(source: LocalSource, processor: TrackProcessor | undefined): Promise<void> {
    await this.inTurn(source, async () => {
      const previous = this.processors.get(source);
      if (previous === processor) return;
      const track = this.tracks.get(source);
      const result = track && processor ? await this.startProcessor(source, processor, track) : undefined;
      if (this.isStopped) return processor?.stop();
      if (processor) this.processors.set(source, processor);
      else this.processors.delete(source);
      if (!track) return;
      this.setProcessed(source, result);
      await this.changed(source, this.output(source)!);
      previous?.stop(); // Afterwards, so that there is no gap
    });
  }

  private async startProcessor(source: LocalSource, processor: TrackProcessor, track: MediaStreamTrack): Promise<MediaStreamTrack> {
    const result = await processor.start(track, (error) => {
      this.inTurn(source, () => this.processorFailed(source, processor, track, error)).catch((problem) =>
        logger.error("Could not turn off a processor", problem)
      );
    });
    result.enabled = track.enabled;
    return result;
  }

  private setProcessed(source: LocalSource, track: MediaStreamTrack | undefined): void {
    if (track) this.processed.set(source, track);
    else this.processed.delete(source);
  }

  private async processorFailed(source: LocalSource, processor: TrackProcessor, track: MediaStreamTrack, error: Error): Promise<void> {
    if (this.processors.get(source) !== processor || this.tracks.get(source) !== track) return;
    logger.warn("A processor stopped working", error);
    if (processor.whenFailed === "turn-off") {
      await this.closeDevice(source);
    } else {
      this.processors.delete(source);
      this.processed.delete(source);
      await this.changed(source, track);
      processor.stop();
    }
    this.emit("processor-failed", source, error);
  }

  /** Turn the microphone on, or unmute it. Throws a `MediaError` if that is not possible. */
  async turnOnMicrophone(): Promise<void> {
    await this.inTurn("microphone", async () => {
      const track = this.tracks.get("microphone");
      if (!track) return this.open("microphone", this.options.microphone);
      this.enable("microphone", true);
      await this.changed("microphone", this.output("microphone")!);
    });
  }

  /**
   * Choose a microphone. If it is on, switches at once, and stays muted if it was. If not,
   * the choice is for the next time. If the new one does not work, the old one stays on.
   */
  async useMicrophone(options: DeviceOptions): Promise<void> {
    await this.inTurn("microphone", () => this.choose("microphone", options));
  }

  /**
   * Mute. The microphone stays open, so that turning it on again is instant and the browser
   * does not ask again. Only silence is sent.
   */
  async mute(): Promise<void> {
    // At once, and not after a device that is still being opened
    this.enable("microphone", false);
    await this.inTurn("microphone", async () => {
      if (!this.tracks.has("microphone")) return;
      this.enable("microphone", false);
      await this.changed("microphone", this.output("microphone")!);
    });
  }

  private enable(source: LocalSource, isOn: boolean): void {
    for (const track of [this.tracks.get(source), this.processed.get(source)]) if (track) track.enabled = isOn;
  }

  /** Turn the camera on. Throws a `MediaError` if that is not possible. */
  async turnOnCamera(): Promise<void> {
    await this.inTurn("camera", async () => {
      if (!this.tracks.has("camera")) await this.open("camera", this.options.camera);
    });
  }

  /** Choose a camera, like `useMicrophone()`. */
  async useCamera(options: DeviceOptions): Promise<void> {
    await this.inTurn("camera", () => this.choose("camera", options));
  }

  /** Turn the camera off, and its light too. */
  async turnOffCamera(): Promise<void> {
    await this.inTurn("camera", () => this.closeDevice("camera"));
  }

  /** Release the microphone and camera for good. A call does this when it ends. */
  stop(): void {
    this.isStopped = true;
    this.send = undefined;
    for (const track of this.tracks.values()) this.release(track);
    for (const processor of this.processors.values()) processor.stop();
    this.tracks.clear();
    this.processed.clear();
  }

  /**
   * Reserve it for one call.
   *
   * @internal
   */
  claim(): void {
    if (this.isClaimed || this.isStopped) {
      throw new SessionError("This LocalMedia belongs to another call, or is stopped");
    }
    this.isClaimed = true;
  }

  /** @internal */
  async attach(send: SendTrack): Promise<void> {
    if (this.isStopped) return;
    this.send = send;
    await Promise.all([...this.tracks.keys()].map((source) => send(source, this.output(source)!)));
  }

  /**
   * Send nothing to this call anymore. The devices stay on, for another call. Does nothing if
   * they are used by another one already.
   *
   * @internal
   */
  async detach(send: SendTrack): Promise<void> {
    if (this.send === send) this.send = undefined;
    else return;
    // After what is being changed now, which could still send something
    const sources = [...this.tracks.keys()];
    await Promise.all(sources.map((source) => this.inTurn(source, () => send(source, null))));
  }

  private async choose(source: LocalSource, options: DeviceOptions): Promise<void> {
    if (this.tracks.has(source)) await this.open(source, options);
    this.options[source] = options;
  }

  private async open(source: LocalSource, options: DeviceOptions): Promise<void> {
    if (this.isStopped) throw new SessionError("This LocalMedia is stopped");
    const { deviceId } = options;
    const track = await openDevice(source, {
      ...DEFAULTS[source],
      ...options,
      // Without `exact`, a browser may silently take another device
      ...(typeof deviceId === "string" && { deviceId: { exact: deviceId } }),
    });
    if (this.isStopped) {
      // The call ended while the user was asked
      track.stop();
      return;
    }
    const previous = this.tracks.get(source);
    if (previous) track.enabled = previous.enabled;
    const processor = this.processors.get(source);
    let result: MediaStreamTrack | undefined;
    if (processor) {
      try {
        result = await this.startProcessor(source, processor, track);
      } catch (error) {
        if (processor.whenFailed === "turn-off") {
          track.stop();
          // It worked with the one before, but was stopped for the new one
          if (previous) await this.closeDevice(source);
          throw error;
        }
        logger.warn("A processor did not start", error);
        this.processors.delete(source);
        this.emit("processor-failed", source, error);
      }
      if (this.isStopped) {
        track.stop();
        processor.stop();
        return;
      }
      // Muted in the meantime
      if (previous) track.enabled = previous.enabled;
      if (result) result.enabled = track.enabled;
    }
    this.tracks.set(source, track);
    this.setProcessed(source, result);
    // Not called when it is stopped by this class
    track.onended = () => this.deviceLost(source, track);
    await this.changed(source, this.output(source)!);
    if (previous) this.release(previous); // Afterwards, so that there is no gap
  }

  private deviceLost(source: LocalSource, track: MediaStreamTrack): void {
    this.inTurn(source, async () => {
      if (this.tracks.get(source) !== track) return; // Replaced in the meantime
      logger.warn("A camera or microphone stopped by itself");
      await this.closeDevice(source);
      this.emit("lost", source);
    }).catch((error) => logger.error("Could not turn off a device", error));
  }

  private async closeDevice(source: LocalSource): Promise<void> {
    const track = this.tracks.get(source);
    if (!track) return;
    this.tracks.delete(source);
    this.processed.delete(source);
    this.release(track);
    this.processors.get(source)?.stop();
    await this.changed(source, null);
  }

  private release(track: MediaStreamTrack): void {
    track.onended = null;
    track.stop();
  }

  private async changed(source: LocalSource, track: MediaStreamTrack | null): Promise<void> {
    await this.send?.(source, track);
    this.emit("change");
  }

  /** One step at a time per device, so that quick clicks end in the state of the last one. */
  private inTurn(source: LocalSource, task: () => Promise<void>): Promise<void> {
    const result = this.work[source].then(task);
    this.work[source] = result.catch(() => {});
    return result;
  }
}
