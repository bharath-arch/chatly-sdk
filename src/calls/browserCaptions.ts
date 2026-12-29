import type { Captioner } from "./captions.js";
import { MediaError } from "./media.js";

/** What this needs of the `SpeechRecognition` of browsers. TypeScript does not know it. */
interface Recognition {
  lang: string;
  continuous: boolean;
  interimResults: boolean;
  processLocally: boolean;
  onresult: ((event: { resultIndex: number; results: ArrayLike<ArrayLike<{ transcript: string }> & { isFinal: boolean }> }) => void) | null;
  onerror: ((event: { error: string }) => void) | null;
  onend: (() => void) | null;
  start(track?: MediaStreamTrack): void;
  abort(): void;
}
interface RecognitionClass {
  new (): Recognition;
  available?(options: { langs: string[]; processLocally: boolean }): Promise<string>;
  install?(options: { langs: string[]; processLocally: boolean }): Promise<boolean>;
}

/**
 * - `available`: works
 * - `downloadable`: after `install()`
 * - `downloading`: soon
 * - `unavailable`: this browser cannot do it on the device, or not in this language
 */
export type CaptionsAvailability = "available" | "downloadable" | "downloading" | "unavailable";

/** After these, trying again helps. Browsers also stop by themselves after a while */
const HARMLESS = ["no-speech", "aborted"];
const RESTART_PAUSE = 250;

/**
 * Recognises speech with the browser, **on the device only**. Chrome and Edge on computers can,
 * after downloading a language once. Never uses the service of the browser's maker, which
 * would hear what the user says; where only that is possible, it is `unavailable`.
 */
export class BrowserCaptions implements Captioner {
  private recognition: Recognition | undefined;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private run = 0;

  /** `language` is a tag such as `en-US` */
  constructor(private readonly language: string) {}

  static async availability(language: string): Promise<CaptionsAvailability> {
    // Browsers that do not have this function cannot promise to do it on the device
    const result = await recognitionClass()?.available?.({ langs: [language], processLocally: true });
    return (["available", "downloadable", "downloading"] as const).find((one) => one === result) ?? "unavailable";
  }

  /** Download a language. Can take minutes. Returns whether it worked. */
  static async install(language: string): Promise<boolean> {
    return (await recognitionClass()?.install?.({ langs: [language], processLocally: true })) ?? false;
  }

  async start(track: MediaStreamTrack, handlers: Parameters<Captioner["start"]>[1]): Promise<void> {
    this.stop();
    const run = this.run;
    if ((await BrowserCaptions.availability(this.language)) !== "available") {
      throw new MediaError("This browser cannot recognise this language on the device", "not-supported");
    }
    if (run === this.run) this.listen(track, handlers);
  }

  stop(): void {
    this.run++;
    clearTimeout(this.timer);
    const { recognition } = this;
    this.recognition = undefined;
    if (!recognition) return;
    recognition.onresult = recognition.onerror = recognition.onend = null;
    recognition.abort();
  }

  private listen(track: MediaStreamTrack, handlers: Parameters<Captioner["start"]>[1]): void {
    const recognition = new (recognitionClass()!)();
    Object.assign(recognition, { lang: this.language, continuous: true, interimResults: true, processLocally: true });
    this.recognition = recognition;
    const fail = (message: string) => {
      this.stop();
      handlers.failed(new MediaError(message, "not-supported"));
    };
    recognition.onresult = ({ resultIndex, results }) => {
      let current = "";
      for (let i = resultIndex; i < results.length; i++) {
        const result = results[i]!;
        const text = result[0]?.transcript ?? "";
        if (result.isFinal) handlers.caption(text, true);
        else current += text;
      }
      if (current !== "") handlers.caption(current, false);
    };
    recognition.onerror = ({ error }) => {
      if (!HARMLESS.includes(error)) fail(`Recognising speech failed: ${error}`);
    };
    recognition.onend = () => {
      this.timer = setTimeout(() => {
        if (track.readyState === "live") this.listen(track, handlers);
      }, RESTART_PAUSE);
    };
    try {
      recognition.start(track);
    } catch (error) {
      fail(`Recognising speech did not start: ${(error as Error).message}`);
    }
  }
}

function recognitionClass(): RecognitionClass | undefined {
  const scope = globalThis as { SpeechRecognition?: RecognitionClass; webkitSpeechRecognition?: RecognitionClass };
  return scope.SpeechRecognition ?? scope.webkitSpeechRecognition;
}
