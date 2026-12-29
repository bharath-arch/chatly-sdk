/**
 * Effects for the microphone and camera, on this device. Loaded only by apps that use them.
 * Pass one to `useProcessor()` of a `LocalMedia`, and read the
 * [guide](https://github.com/bharath-arch/chatly-sdk/blob/main/docs/calls.md#effects).
 *
 * @module chatly-sdk/calls/effects
 */
export { BackgroundEffect, mediaPipeSegmenter } from "./background.js";
export type { BackgroundOptions, MediaPipeSegmenter, PersonMask, Segmenter } from "./background.js";
export { NoiseRemoval } from "./noiseRemoval.js";
export type { NoiseRemovalOptions } from "./noiseRemoval.js";
