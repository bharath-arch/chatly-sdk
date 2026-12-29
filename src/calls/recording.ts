import { logger } from "../utils/logger.js";
import type { GroupCallParticipant, Pin } from "./groupCall.js";
import type { LocalMedia } from "./localMedia.js";
import { MediaError } from "./media.js";
import type { RecordingTarget } from "./recordingFile.js";
import { fit, layOut, MAX_TILES, MAX_TILES_BESIDE } from "./recordingLayout.js";
import type { Box } from "./recordingLayout.js";
import type { ScreenShare } from "./screenShare.js";

export interface RecordingOptions {
  /** Where to write it, for example a `RecordingFile` */
  to: RecordingTarget;
  /** `false` records only the sound. Default: true */
  video?: boolean;
  /** What to write below someone's picture. Default: the name of guests, and nothing for others */
  nameOf?: (userId: string) => string | undefined;
}

/**
 * - `stopped`: with `stop()`
 * - `forbidden`: a host does not allow it anymore
 * - `call-ended`: the call ended, or the user left
 * - `failed`: see `error`. What was written until then can usually be played
 */
export interface RecordingEnd {
  reason: "stopped" | "forbidden" | "call-ended" | "failed";
  error?: Error;
}

/** What is needed of a `GroupCall`. */
export interface RecordedCall {
  readonly participants: GroupCallParticipant[];
  readonly activeSpeaker: GroupCallParticipant | undefined;
  readonly pinned: Readonly<Pin> | undefined;
  readonly local: Pick<LocalMedia, "cameraTrack" | "microphoneTrack">;
  readonly screen: Pick<ScreenShare, "localStream">;
}

const [WIDTH, HEIGHT] = [1280, 720];
const PICTURES_PER_SECOND = 20;
/** ms of each piece */
const PIECE = 1_000;
const START_TIMEOUT = 5_000;
/** Seconds that the clock of the sound must have moved */
const RUNNING_FOR = 0.1;
/** If writing is slower than recording, it stops instead of filling the memory */
const MAX_WAITING_BYTES = 64 * 1024 * 1024;
const VIDEO_TYPES = ["video/webm;codecs=vp8,opus", "video/webm", "video/mp4"];
const AUDIO_TYPES = ["audio/webm;codecs=opus", "audio/webm", "audio/ogg;codecs=opus", "audio/mp4"];

interface Picture {
  userId: string;
  track: MediaStreamTrack | undefined;
}

/** A recording that runs. Made by `GroupCall.startRecording()`. */
export class Recording {
  /** When the first picture was recorded, or was meant to */
  startedAt = Date.now();
  /** Resolves once everything is written, however it ended. Never rejects */
  readonly finished: Promise<RecordingEnd>;
  private resolve!: (end: RecordingEnd) => void;
  private end: RecordingEnd | undefined;
  private readonly recorder: MediaRecorder;
  private readonly mixer: AudioContext;
  private readonly mix: MediaStreamAudioDestinationNode;
  private readonly sounds = new Map<MediaStreamTrack, { source: MediaStreamAudioSourceNode; element: HTMLAudioElement }>();
  private readonly videos = new Map<MediaStreamTrack, HTMLVideoElement>();
  private readonly canvas: CanvasRenderingContext2D | undefined;
  private stopTicking: () => void = () => {};
  private writing: Promise<unknown> = Promise.resolve();
  private waitingBytes = 0;
  private isCompleting = false;

  /** @internal */
  constructor(
    private readonly call: RecordedCall,
    private readonly userId: string,
    private readonly options: RecordingOptions
  ) {
    const hasVideo = options.video !== false;
    const type = typeof MediaRecorder === "undefined" ? undefined : (hasVideo ? VIDEO_TYPES : AUDIO_TYPES).find((one) => MediaRecorder.isTypeSupported(one));
    if (type === undefined) throw new MediaError("This browser cannot record", "not-supported");
    this.finished = new Promise((resolve) => (this.resolve = resolve));
    const tracks: MediaStreamTrack[] = [];
    if (hasVideo) {
      const canvas = Object.assign(document.createElement("canvas"), { width: WIDTH, height: HEIGHT });
      const context = canvas.getContext("2d", { alpha: false });
      if (!context) throw new MediaError("This browser cannot record pictures", "not-supported");
      this.canvas = context;
      tracks.push(...canvas.captureStream(PICTURES_PER_SECOND).getVideoTracks());
    }
    this.mixer = new AudioContext();
    this.mix = this.mixer.createMediaStreamDestination();
    tracks.push(...this.mix.stream.getAudioTracks());
    this.recorder = new MediaRecorder(new MediaStream(tracks), { mimeType: type });
    this.recorder.ondataavailable = ({ data }) => this.write(data);
    this.recorder.onerror = (event) => this.finish("failed", (event as Event & { error?: Error }).error ?? new Error("The browser stopped recording"));
    this.recorder.onstop = () => {
      // The browser can stop by itself
      if (!this.end) this.finish("failed", new Error("The browser stopped recording"));
      void this.complete();
    };
  }

  /** For the file. A `.webm` file, or `.mp4` in browsers that cannot make one. */
  get mimeType(): string {
    return this.recorder.mimeType;
  }

  get isRunning(): boolean {
    return this.end === undefined;
  }

  /** Resolves once everything is written. */
  stop(): Promise<RecordingEnd> {
    this.finish("stopped");
    return this.finished;
  }

  /** @internal */
  async start(): Promise<void> {
    // The browser starts it only after the user did something in the page, and Firefox also
    // only if the computer can play sound. Without sound, there would be no file at all
    let timer: ReturnType<typeof setTimeout> | undefined;
    let isLate = false;
    const late = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        isLate = true;
        reject(new MediaError("This browser does not process sound now", "not-supported"));
      }, START_TIMEOUT);
    });
    try {
      await Promise.race([late, (async () => {
        await this.mixer.resume();
        // It says that it runs, but can stand still for seconds while the sound output opens,
        // and the first words would be missing
        const { currentTime } = this.mixer;
        while (!isLate && !this.end && this.mixer.currentTime - currentTime < RUNNING_FOR) {
          await new Promise((resolve) => setTimeout(resolve, 20));
        }
      })()]);
    } finally {
      clearTimeout(timer);
    }
    if (this.end) return;
    this.update();
    this.startedAt = Date.now();
    this.recorder.start(PIECE);
    this.stopTicking = everyInterval(1000 / PICTURES_PER_SECOND, () => {
      try {
        this.update();
      } catch (error) {
        this.finish("failed", error as Error);
      }
    });
  }

  /** @internal Does nothing if it is over. */
  finish(reason: RecordingEnd["reason"], error?: Error): void {
    if (this.end) return;
    this.end = error ? { reason, error } : { reason };
    this.stopTicking();
    // Calls `onstop` after the last piece
    if (this.recorder.state === "inactive") void this.complete();
    else this.recorder.stop();
  }

  private async complete(): Promise<void> {
    if (this.isCompleting) return;
    this.isCompleting = true;
    this.mixer.close().catch(() => {});
    for (const { element } of this.sounds.values()) element.srcObject = null;
    for (const video of this.videos.values()) video.srcObject = null;
    this.sounds.clear();
    this.videos.clear();
    await this.writing;
    try {
      await this.options.to.close?.();
    } catch (error) {
      this.end = this.end?.error ? this.end : { reason: "failed", error: error as Error };
    }
    this.resolve(this.end!);
  }

  private write(piece: Blob): void {
    if (piece.size === 0) return;
    this.waitingBytes += piece.size;
    if (this.waitingBytes > MAX_WAITING_BYTES) this.finish("failed", new Error("The recording cannot be written fast enough"));
    this.writing = this.writing.then(async () => {
      // After an error, a gap would make the rest useless
      if (this.end?.error) return;
      try {
        await this.options.to.write(piece);
        this.waitingBytes -= piece.size;
      } catch (error) {
        logger.warn("Could not write a recording", error);
        if (this.end) this.end = { reason: "failed", error: error as Error };
        else this.finish("failed", error as Error);
      }
    });
  }

  private update(): void {
    this.mixSounds();
    if (this.canvas) this.draw(this.canvas);
  }

  private mixSounds(): void {
    const { participants, local, screen } = this.call;
    const wanted = new Set(
      [
        local.microphoneTrack,
        ...(screen.localStream?.getAudioTracks() ?? []),
        ...participants.flatMap(({ streams }) => [...streams.microphone.getAudioTracks(), ...streams.screen.getAudioTracks()]),
      ].filter((track) => track?.readyState === "live")
    ) as Set<MediaStreamTrack>;
    for (const [track, { source, element }] of this.sounds) {
      if (wanted.has(track)) continue;
      source.disconnect();
      element.srcObject = null;
      this.sounds.delete(track);
    }
    for (const track of wanted) {
      if (this.sounds.has(track)) continue;
      const stream = new MediaStream([track]);
      // Chrome gives sound from others to Web Audio only if an element plays it too
      const element = Object.assign(document.createElement("audio"), { muted: true, srcObject: stream });
      element.play().catch(() => {});
      const source = this.mixer.createMediaStreamSource(stream);
      source.connect(this.mix);
      this.sounds.set(track, { source, element });
    }
  }

  /** What to show large, and the people next to it. */
  private arrange(): { stage: Picture | undefined; people: Picture[] } {
    const { participants, local, screen, pinned, activeSpeaker } = this.call;
    const video = (stream: MediaStream | undefined) => stream?.getVideoTracks()[0];
    let stage: Picture | undefined;
    if (pinned) {
      const person = participants.find(({ userId }) => userId === pinned.userId);
      if (person) stage = { userId: pinned.userId, track: video(person.streams[pinned.source]) };
    }
    if (!stage?.track) {
      const sharing = participants.find(({ media, streams }) => media.screen && video(streams.screen));
      const track = sharing ? video(sharing.streams.screen) : video(screen.localStream);
      stage = track && { userId: sharing?.userId ?? this.userId, track };
    }
    const people: Picture[] = [
      { userId: this.userId, track: local.cameraTrack },
      ...participants.map(({ userId, media, streams }) => ({ userId, track: media.camera ? video(streams.camera) : undefined })),
    ];
    const max = stage ? MAX_TILES_BESIDE : MAX_TILES;
    // Whoever speaks is always visible
    const speaker = people.findIndex(({ userId }) => userId === activeSpeaker?.userId);
    if (speaker >= max) people.splice(max - 1, 0, ...people.splice(speaker, 1));
    return { stage, people: people.slice(0, max) };
  }

  private draw(context: CanvasRenderingContext2D): void {
    const { stage, people } = this.arrange();
    const boxes = layOut(people.length, stage !== undefined, WIDTH, HEIGHT);
    const used = new Set<MediaStreamTrack>();
    context.fillStyle = "#111";
    context.fillRect(0, 0, WIDTH, HEIGHT);
    if (stage) this.drawPicture(context, stage, boxes.shift()!, "contain", used);
    people.forEach((person, i) => this.drawPicture(context, person, boxes[i]!, "cover", used));
    for (const [track, video] of this.videos) {
      if (used.has(track)) continue;
      video.srcObject = null;
      this.videos.delete(track);
    }
  }

  private drawPicture(context: CanvasRenderingContext2D, { userId, track }: Picture, box: Box, mode: "cover" | "contain", used: Set<MediaStreamTrack>): void {
    context.fillStyle = "#2a2a2a";
    context.fillRect(box.x, box.y, box.width, box.height);
    if (track?.readyState === "live") {
      used.add(track);
      const video = this.videoOf(track);
      if (video.videoWidth > 0) {
        const { from, to } = fit({ width: video.videoWidth, height: video.videoHeight }, box, mode);
        context.drawImage(video, from.x, from.y, from.width, from.height, to.x, to.y, to.width, to.height);
      }
    }
    const name = this.options.nameOf?.(userId) ?? this.call.participants.find((one) => one.userId === userId)?.name;
    if (!name) return;
    context.font = "20px sans-serif";
    context.textBaseline = "bottom";
    // Readable on any picture
    context.lineWidth = 4;
    context.strokeStyle = "#000";
    context.fillStyle = "#fff";
    const position = [box.x + 10, box.y + box.height - 8, box.width - 20] as const;
    context.strokeText(name, ...position);
    context.fillText(name, ...position);
  }

  private videoOf(track: MediaStreamTrack): HTMLVideoElement {
    const known = this.videos.get(track);
    if (known) return known;
    const video = Object.assign(document.createElement("video"), { muted: true, playsInline: true, srcObject: new MediaStream([track]) });
    video.play().catch(() => {}); // Black until it does
    this.videos.set(track, video);
    return video;
  }
}

/**
 * Like `setInterval`, but from a worker: browsers slow the timers of a page down to one per
 * second when another tab is in front, for example the one that is shared.
 */
function everyInterval(ms: number, action: () => void): () => void {
  try {
    const url = URL.createObjectURL(new Blob([`setInterval(() => postMessage(0), ${ms})`], { type: "text/javascript" }));
    const worker = new Worker(url);
    URL.revokeObjectURL(url);
    let fallback: ReturnType<typeof setInterval> | undefined;
    worker.onmessage = action;
    // The Content Security Policy of the page can forbid it
    worker.onerror = () => (fallback ??= setInterval(action, ms));
    return () => {
      worker.onerror = worker.onmessage = null;
      worker.terminate();
      clearInterval(fallback);
    };
  } catch {
    const timer = setInterval(action, ms);
    return () => clearInterval(timer);
  }
}
