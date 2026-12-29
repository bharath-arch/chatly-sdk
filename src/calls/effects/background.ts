import { logger } from "../../utils/logger.js";
import { MediaError } from "../media.js";
import type { TrackProcessor } from "../trackProcessor.js";

/** Where the person is in a picture. */
export interface PersonMask {
  width: number;
  height: number;
  /** From 0, the background, to 1, the person, for every pixel from the top left */
  data: Float32Array;
}

/** Finds the person in a picture of the camera. `mediaPipeSegmenter()` makes one. */
export type Segmenter = (picture: ImageBitmap, timestamp: number) => PersonMask | Promise<PersonMask>;

export interface BackgroundOptions {
  segment: Segmenter;
  /** An image to show instead of the background. Default: the background, blurred */
  image?: CanvasImageSource & { width: number | SVGAnimatedLength; height: number | SVGAnimatedLength };
}

const START_TIMEOUT = 15_000;
/** Pictures per second. Goes down if the device does not keep up */
const RATES = [30, 20, 12];
/** Pictures after which to look if the device keeps up */
const RATED_FRAMES = 30;
/** The background is made this small or smaller, and large again */
const BLURRED_WIDTH = 32;
/** The model finds people, but is not sure at the edges. Below, it is the background */
const [SURE_BACKGROUND, SURE_PERSON] = [0.3, 0.7];

/**
 * Blurs the background of the camera, or replaces it with an image, on this device. No
 * picture leaves it before the background was found.
 *
 * If that fails or the device is too slow, the camera is turned off instead of showing the
 * background: the event `processor-failed` of `LocalMedia` says so, and the app can ask the
 * user whether to go on without it.
 */
export class BackgroundEffect implements TrackProcessor {
  readonly whenFailed = "turn-off";
  private run: Run | undefined;

  constructor(private readonly options: BackgroundOptions) {}

  async start(track: MediaStreamTrack, failed: (error: Error) => void): Promise<MediaStreamTrack> {
    this.stop();
    const run = new Run(track, this.options, failed);
    this.run = run;
    try {
      return await run.start();
    } catch (error) {
      run.stop();
      throw error;
    }
  }

  stop(): void {
    this.run?.stop();
    this.run = undefined;
  }
}

/** One camera, until it is turned off or replaced. */
class Run {
  private readonly video = document.createElement("video");
  private readonly canvas = document.createElement("canvas");
  private readonly mask = document.createElement("canvas");
  private readonly small = document.createElement("canvas");
  private readonly context: CanvasRenderingContext2D;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private isStopped = false;
  private rate = 0;
  private frames = 0;
  private spent = 0;
  private lastTime = 0;

  constructor(
    track: MediaStreamTrack,
    private readonly options: BackgroundOptions,
    private readonly failed: (error: Error) => void
  ) {
    const context = this.canvas.getContext("2d", { alpha: false });
    if (!context) throw new MediaError("This browser cannot change pictures", "not-supported");
    this.context = context;
    Object.assign(this.video, { muted: true, playsInline: true, srcObject: new MediaStream([track]) });
  }

  async start(): Promise<MediaStreamTrack> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new MediaError("The background could not be found in time", "not-supported")), START_TIMEOUT);
    });
    try {
      await Promise.race([late, (async () => {
        await this.video.play();
        // The first one also loads the model, so it does not count for the speed
        await this.draw();
      })()]);
    } finally {
      clearTimeout(timer);
    }
    if (this.isStopped) throw new MediaError("The effect was stopped", "not-supported");
    const [result] = this.canvas.captureStream().getVideoTracks();
    this.next(0);
    return result!;
  }

  stop(): void {
    this.isStopped = true;
    clearTimeout(this.timer);
    this.video.srcObject = null;
  }

  private next(delay: number): void {
    this.timer = setTimeout(() => {
      const start = performance.now();
      this.draw().then(
        () => {
          if (this.isStopped) return;
          const spent = performance.now() - start;
          if (!this.keepsUp(spent)) return this.fail(new MediaError("This device is too slow for this effect", "too-slow"));
          this.next(Math.max(0, 1000 / RATES[this.rate]! - spent));
        },
        (error: unknown) => {
          logger.warn("Could not find the background", error);
          this.fail(new MediaError("The background could not be found", "not-supported"));
        }
      );
    }, delay);
  }

  private fail(error: Error): void {
    if (this.isStopped) return;
    this.stop();
    this.failed(error);
  }

  /** Slows down first. Returns false if even that is not enough. */
  private keepsUp(spent: number): boolean {
    this.spent += spent;
    if (++this.frames < RATED_FRAMES) return true;
    const average = this.spent / this.frames;
    this.frames = this.spent = 0;
    if (average < 1000 / RATES[this.rate]!) return true;
    this.rate++;
    return this.rate < RATES.length;
  }

  private async draw(): Promise<void> {
    const { video, canvas, context } = this;
    // Kept, because the video goes on while the person is searched in it
    const picture = await createImageBitmap(video);
    try {
      this.lastTime = Math.max(this.lastTime + 1, performance.now());
      const mask = await this.options.segment(picture, this.lastTime);
      if (this.isStopped) return;
      const { width, height } = picture;
      if (canvas.width !== width || canvas.height !== height) Object.assign(canvas, { width, height });
      this.drawMask(mask);
      const person = this.cutOut(picture);
      context.globalCompositeOperation = "source-over";
      this.drawBackground(picture);
      context.drawImage(person, 0, 0, width, height);
    } finally {
      picture.close();
    }
  }

  private drawMask({ width, height, data }: PersonMask): void {
    if (data.length !== width * height) throw new RangeError("The mask has the wrong size");
    if (this.mask.width !== width || this.mask.height !== height) Object.assign(this.mask, { width, height });
    const image = new ImageData(width, height);
    for (let i = 0; i < data.length; i++) {
      // NaN becomes 0, which is the background
      image.data[i * 4 + 3] = (255 * (data[i]! - SURE_BACKGROUND)) / (SURE_PERSON - SURE_BACKGROUND);
    }
    this.mask.getContext("2d")!.putImageData(image, 0, 0);
  }

  private readonly person = document.createElement("canvas");

  /** The person alone, on a transparent canvas. */
  private cutOut(picture: ImageBitmap): HTMLCanvasElement {
    const { person } = this;
    const { width, height } = picture;
    if (person.width !== width || person.height !== height) Object.assign(person, { width, height });
    const context = person.getContext("2d")!;
    context.globalCompositeOperation = "copy";
    context.drawImage(this.mask, 0, 0, width, height);
    context.globalCompositeOperation = "source-in";
    context.drawImage(picture, 0, 0);
    return person;
  }

  private drawBackground(picture: ImageBitmap): void {
    const { context, small } = this;
    const { width, height } = this.canvas;
    const { image } = this.options;
    if (image) {
      // As large as needed to cover everything, from the middle
      const [imageWidth, imageHeight] = [numberOf(image.width), numberOf(image.height)];
      const scale = Math.max(width / imageWidth, height / imageHeight);
      const [w, h] = [imageWidth * scale, imageHeight * scale];
      context.drawImage(image, (width - w) / 2, (height - h) / 2, w, h);
      return;
    }
    // Not `filter`, which Safari does not have. Half as large each time, which averages the
    // pixels. In one step, Firefox leaves most of them out, and the result is not smooth
    let [w, h] = [Math.ceil(width / 2), Math.ceil(height / 2)];
    if (small.width !== w || small.height !== h) Object.assign(small, { width: w, height: h });
    const smallContext = small.getContext("2d", { alpha: false })!;
    smallContext.drawImage(picture, 0, 0, w, h);
    while (w > BLURRED_WIDTH) {
      const [nextWidth, nextHeight] = [Math.ceil(w / 2), Math.ceil(h / 2)];
      smallContext.drawImage(small, 0, 0, w, h, 0, 0, nextWidth, nextHeight);
      [w, h] = [nextWidth, nextHeight];
    }
    context.imageSmoothingQuality = "high";
    context.drawImage(small, 0, 0, w, h, 0, 0, width, height);
  }
}

function numberOf(size: number | SVGAnimatedLength): number {
  return typeof size === "number" ? size : size.baseVal.value;
}

/** What this needs of the `ImageSegmenter` of `@mediapipe/tasks-vision`. */
export interface MediaPipeSegmenter {
  segmentForVideo(
    picture: ImageBitmap,
    timestamp: number,
    callback: (result: { confidenceMasks?: Array<{ width: number; height: number; getAsFloat32Array(): Float32Array }> }) => void
  ): void;
}

/**
 * Uses an `ImageSegmenter` of `@mediapipe/tasks-vision` with a model that finds one person,
 * made with `runningMode: 'VIDEO'` and `outputConfidenceMasks: true`.
 */
export function mediaPipeSegmenter(segmenter: MediaPipeSegmenter): Segmenter {
  return (picture, timestamp) => {
    let mask: PersonMask | undefined;
    // Calls back before it returns. The result is valid only until then, so it is copied
    segmenter.segmentForVideo(picture, timestamp, ({ confidenceMasks }) => {
      const person = confidenceMasks?.at(-1);
      if (person) mask = { width: person.width, height: person.height, data: person.getAsFloat32Array().slice() };
    });
    if (!mask) throw new MediaError("The segmenter gave no confidence mask", "not-supported");
    return mask;
  };
}
