/** Samples that the filter takes at once: 10 ms at 48 kHz */
export const FRAME = 480;
export const SAMPLE_RATE = 48_000;

interface Exports {
  memory: WebAssembly.Memory;
  filter_new(): number;
  filter_samples(filter: number): number;
  filter_process(filter: number): number;
}

/** Processing may take this share of the time that the sound lasts */
const MAX_LOAD = 0.5;
/** Looked at every 2 seconds. Twice in a row is too slow, because a single time can be a hiccup */
const LOAD_FRAMES = 200;

/**
 * Removes noise from one microphone, in blocks of any size, with the Rust code in
 * `crates/chatly-audio-wasm`. The result comes `FRAME` samples later.
 */
export class NoiseFilter {
  private readonly wasm: Exports;
  private readonly filter: number;
  private readonly input = new Float32Array(FRAME);
  private readonly output = new Float32Array(FRAME);
  private position = 0;
  private frames = 0;
  private spent = 0;
  private slowTimes = 0;
  private isOff = false;

  constructor(
    wasm: BufferSource,
    private readonly tooSlow: () => void = () => {},
    /** In ms. Only whole ones in a worklet, which is enough for an average */
    private readonly now: () => number = Date.now
  ) {
    // Not compiled in the page: not every browser can pass a module on to a worklet
    this.wasm = new WebAssembly.Instance(new WebAssembly.Module(wasm)).exports as unknown as Exports;
    this.filter = this.wasm.filter_new();
  }

  process(input: Float32Array, output: Float32Array): void {
    for (let i = 0; i < input.length; i++) {
      output[i] = this.output[this.position]!;
      this.input[this.position++] = input[i]!;
      if (this.position < FRAME) continue;
      this.position = 0;
      this.next();
    }
  }

  private next(): void {
    if (this.isOff) return this.output.set(this.input);
    const start = this.now();
    // A new view each time, because the memory can move when it grows
    const samples = new Float32Array(this.wasm.memory.buffer, this.wasm.filter_samples(this.filter), FRAME);
    samples.set(this.input);
    this.wasm.filter_process(this.filter);
    this.output.set(new Float32Array(this.wasm.memory.buffer, this.wasm.filter_samples(this.filter), FRAME));
    this.spent += this.now() - start;
    if (++this.frames < LOAD_FRAMES) return;
    const available = (LOAD_FRAMES * FRAME * 1000) / SAMPLE_RATE;
    this.slowTimes = this.spent > available * MAX_LOAD ? this.slowTimes + 1 : 0;
    this.frames = this.spent = 0;
    if (this.slowTimes < 2) return;
    // From now on, the sound passes as it is, so that nobody hears gaps
    this.isOff = true;
    this.tooSlow();
  }
}
