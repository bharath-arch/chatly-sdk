/** Runs in the audio thread of the browser. Started by `NoiseRemoval`. */
import { NoiseFilter } from "./noiseFilter.js";

declare const registerProcessor: (name: string, processor: unknown) => void;
declare const AudioWorkletProcessor: new () => { readonly port: MessagePort };

class NoiseProcessor extends AudioWorkletProcessor {
  private readonly filter: NoiseFilter;
  private isStopped = false;

  constructor({ processorOptions }: { processorOptions: { wasm: ArrayBuffer } }) {
    super();
    this.filter = new NoiseFilter(processorOptions.wasm, () => this.port.postMessage("too-slow"));
    this.port.onmessage = () => (this.isStopped = true);
    this.port.postMessage("ready");
  }

  process([input]: Float32Array[][], [output]: Float32Array[][]): boolean {
    // Without a channel, nothing is connected yet
    if (input?.[0] && output?.[0]) this.filter.process(input[0], output[0]);
    return !this.isStopped;
  }
}

registerProcessor("chatly-noise", NoiseProcessor);
