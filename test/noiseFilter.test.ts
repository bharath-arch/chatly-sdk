import { base64ToBytes } from '../src/crypto/utils.js';
import { WASM_BASE64 } from '../src/calls/effects/generated/wasm.js';
import { FRAME, NoiseFilter, SAMPLE_RATE } from '../src/calls/effects/noiseFilter.js';

const wasm = base64ToBytes(WASM_BASE64);
/** A fan: rushing air, and the hum of a motor. The same on every run */
function noise(seconds: number, level: number) {
  let state = 88172645463325252n;
  let air = 0;
  return Float32Array.from({ length: seconds * SAMPLE_RATE }, (_, i) => {
    state = BigInt.asUintN(64, state ^ (state << 13n));
    state ^= state >> 7n;
    state = BigInt.asUintN(64, state ^ (state << 17n));
    air = 0.9 * air + 0.3 * (Number(state >> 40n) / 8388608 - 1);
    return (0.8 * air + 0.3 * Math.sin((2 * Math.PI * 120 * i) / SAMPLE_RATE)) * level;
  });
}
/** In blocks as an audio worklet gives them, or of another size */
function run(filter: NoiseFilter, sound: Float32Array, size = 128) {
  const result = new Float32Array(sound.length);
  for (let i = 0; i < sound.length; i += size) filter.process(sound.subarray(i, i + size), result.subarray(i, i + size));
  return result;
}
const loudness = (sound: Float32Array) => 10 * Math.log10(sound.reduce((sum, x) => sum + x * x, 0) / sound.length + 1e-12);

it('removes noise, with the module that is in the package', () => {
  const sound = noise(4, 0.05);
  const result = run(new NoiseFilter(wasm), sound);
  expect(loudness(sound.subarray(SAMPLE_RATE)) - loudness(result.subarray(SAMPLE_RATE))).toBeGreaterThan(20);
  // The delay, and nothing before the first frame
  expect(result.subarray(0, FRAME).every((sample) => sample === 0)).toBe(true);
  expect(result.subarray(FRAME, 2 * FRAME).some((sample) => sample !== 0)).toBe(true);
});

it('gives the same result for blocks of any size', () => {
  const sound = noise(1, 0.1);
  const expected = run(new NoiseFilter(wasm), sound);
  for (const size of [1, 100, 480, 1000]) expect(run(new NoiseFilter(wasm), sound, size)).toEqual(expected);
});

it('is fast enough many times over', () => {
  const sound = noise(5, 0.1);
  const filter = new NoiseFilter(wasm);
  run(filter, sound); // Warm up
  const start = performance.now();
  run(filter, sound);
  // 5 seconds of sound. Usually below 100 ms; more here, because tests run next to each other
  expect(performance.now() - start).toBeLessThan(2000);
});

describe('on a device that is too slow', () => {
  const setUp = (cost: () => number) => {
    let time = 0;
    let calls = 0;
    const tooSlow = jest.fn();
    // Every second question comes after the work
    const filter = new NoiseFilter(wasm, tooSlow, () => (calls++ % 2 ? (time += cost()) : time));
    return { filter, tooSlow };
  };

  it('stops, and lets the sound pass as it is', () => {
    const { filter, tooSlow } = setUp(() => 6); // Of 10 ms
    const sound = noise(5, 0.1);
    const result = run(filter, sound);
    expect(tooSlow).toHaveBeenCalledTimes(1);
    const from = 4.5 * SAMPLE_RATE;
    expect(result.subarray(from)).toEqual(sound.subarray(from - FRAME, sound.length - FRAME));
  });

  it('goes on after a hiccup', () => {
    let frame = 0;
    const { filter, tooSlow } = setUp(() => (frame++ === 10 ? 1500 : 1));
    run(filter, noise(8, 0.1));
    expect(tooSlow).not.toHaveBeenCalled();
  });
});
