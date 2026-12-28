import { defineConfig } from 'tsup';

export default defineConfig([
  {
    entry: {
      index: 'src/index.ts',
      'calls/index': 'src/calls/index.ts',
      node: 'src/node.ts',
      s3: 'src/s3.ts',
      'server/index': 'src/server/index.ts',
      'server/redis': 'src/server/redis.ts',
    },
    format: ['esm', 'cjs'],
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
]);
