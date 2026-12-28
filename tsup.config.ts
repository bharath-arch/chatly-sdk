import { dirname, join } from 'node:path';
import { build } from 'esbuild';
import type { Plugin } from 'esbuild';
import { defineConfig } from 'tsup';

const worker = async (entryPoint: string) => {
  const { outputFiles } = await build({
    entryPoints: [entryPoint], bundle: true, write: false, format: 'iife', platform: 'browser', target: 'es2022', minify: true,
  });
  return outputFiles[0]!.text;
};

/** Turns `import code from './worker.js?inline'` into the bundled worker as text. */
const inlineWorker: Plugin = {
  name: 'inline-worker',
  setup({ onResolve, onLoad }) {
    onResolve({ filter: /\?inline$/ }, ({ path, importer }) => ({
      path: join(dirname(importer), path.replace(/\.js\?inline$/, '.ts')), namespace: 'inline-worker',
    }));
    onLoad({ filter: /.*/, namespace: 'inline-worker' }, async ({ path }) => ({
      contents: await worker(path), loader: 'text', watchFiles: [path],
    }));
  },
};

export default defineConfig([
  {
    entry: {
      index: 'src/index.ts',
      'calls/index': 'src/calls/index.ts',
      'calls/livekit': 'src/calls/livekit/index.ts',
      node: 'src/node.ts',
      s3: 'src/s3.ts',
      'server/index': 'src/server/index.ts',
      'server/redis': 'src/server/redis.ts',
    },
    format: ['esm', 'cjs'],
    esbuildPlugins: [inlineWorker],
    dts: true,
    // Shared code exists once, so that `instanceof` works across the entry points
    splitting: true,
    target: 'es2022',
    clean: true,
  },
  {
    // One file without imports, for pages that do not use a bundler
    entry: { 'chatly.browser': 'src/index.ts' },
    format: 'esm',
    platform: 'browser',
    noExternal: [/.*/],
    minify: true,
    target: 'es2022',
    outExtension: () => ({ js: '.js' }),
  },
  {
    // The worker as a file, for pages that forbid workers from `blob:`
    entry: { 'calls/livekit-worker': 'src/calls/livekit/worker.ts' },
    format: 'iife',
    platform: 'browser',
    noExternal: [/.*/],
    minify: true,
    target: 'es2022',
    outExtension: () => ({ js: '.js' }),
  },
]);
