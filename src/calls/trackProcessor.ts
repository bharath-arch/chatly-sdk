/**
 * Changes the sound of the microphone or the picture of the camera before it is sent. Two are
 * in `chatly-sdk/calls/effects`, and an app can bring its own. One instance is for one
 * `LocalMedia`.
 */
export interface TrackProcessor {
  /**
   * What happens if it cannot start, or fails later:
   *
   * - `continue`: the sound or picture is sent as it is
   * - `turn-off`: nothing is sent anymore. For processors that hide something
   */
  readonly whenFailed: "continue" | "turn-off";
  /**
   * Returns the changed track. Called again when the user chose another device, and the track
   * that was returned before is not used anymore. The processor must not stop `track`. Call
   * `failed` if it does not work anymore later.
   */
  start(track: MediaStreamTrack, failed: (error: Error) => void): Promise<MediaStreamTrack>;
  /** The device was turned off. It can be started again afterwards. */
  stop(): void;
}
