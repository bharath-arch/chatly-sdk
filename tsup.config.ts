import { defineConfig } from 'tsup';

export default defineConfig([
  {
    entry: ['src/index.ts', 'src/node.ts', 'src/s3.ts'],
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
