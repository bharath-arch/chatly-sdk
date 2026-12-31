/** Fakes the timers that calls wait for, while everything else runs normally. */
export function fakeTimers() {
  jest.useFakeTimers({ doNotFake: ['setImmediate', 'clearImmediate', 'nextTick', 'queueMicrotask', 'performance'] });
}

export const tick = () => new Promise((resolve) => setImmediate(resolve));

/** Waits in real time, also while the timers of the calls are fake */
export async function until(condition: () => boolean, what = String(condition)) {
  // Encryption takes real time, which is not faked in `performance`: more on a busy computer
  const end = performance.now() + 4_000;
  for (let i = 0; i < 10_000 || performance.now() < end; i++) {
    if (condition()) return;
    await tick();
    // Such as tabs that wait for each other. Not much longer than 20 seconds in all
    if (i < 10_000 && i % 100 === 99) jest.advanceTimersByTime(200);
  }
  throw new Error(`Never happened: ${what}`);
}

/** Lets everything happen that happens by itself. Passes 0.1 seconds. */
export async function settle() {
  for (let i = 0; i < 300; i++) {
    await tick();
    if (i === 100) jest.advanceTimersByTime(100);
  }
}

/** Lets time pass, with everything that happens in it. */
export async function pass(seconds: number) {
  for (let i = 0; i < seconds * 2; i++) {
    jest.advanceTimersByTime(500);
    for (let j = 0; j < 30; j++) await tick();
  }
}

/** Closes what a test opened, and lets time pass for what is being tried again. */
export async function closeAll(open: Array<{ close(): Promise<void> }>) {
  let isDone = false;
  const closing = Promise.all(open.splice(0).map(({ close }) => close())).finally(() => (isDone = true));
  while (!isDone) {
    await tick();
    jest.advanceTimersByTime(100);
  }
  await closing;
  jest.useRealTimers();
}
