import js from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  {
    ignores: ['**/dist/', '**/node_modules/', '**/target/', 'coverage/', 'examples/', 'src/crypto/vodozemac/generated/', 'packages/react-native/build/', 'packages/react-native/src/generated/', 'packages/react-native/example/'],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['**/*.ts'],
    languageOptions: { parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname } },
    rules: {
      'prefer-const': ['error', { ignoreReadBeforeAssign: true }],
      // Unawaited promises have caused lost messages before
      '@typescript-eslint/no-floating-promises': ['error', { ignoreVoid: true }],
      '@typescript-eslint/await-thenable': 'error',
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_', caughtErrorsIgnorePattern: '^_', ignoreRestSiblings: true },
      ],
    },
  },
  {
    // The main package must also work in browsers
    files: ['src/**/*.ts'],
    ignores: ['src/server/**', 'src/node.ts', 'src/keystore/encryptedFileKeyStore.ts', 'src/storage/localStorage.ts'],
    rules: {
      'no-restricted-globals': ['error', 'Buffer', 'process', 'global', 'require', '__dirname'],
      '@typescript-eslint/no-restricted-imports': ['error', { paths: ['fs', 'path', 'crypto', 'buffer'], patterns: ['node:*'] }],
    },
  },
  {
    // The SDK logs through the logger, which can be turned off
    files: ['src/**/*.ts'],
    ignores: ['src/utils/logger.ts', 'src/server/**'],
    rules: {
      'no-console': 'error',
      // The logger redacts the data, but cannot check the text
      'no-restricted-syntax': [
        'error',
        {
          selector:
            "CallExpression[callee.object.name='logger'][callee.property.name=/^(debug|info|warn|error)$/][arguments.0.type!='Literal']",
          message: 'Log a fixed text, and pass values as data, so that the logger can redact them.',
        },
      ],
    },
  },
  {
    // Parts of it run in the page
    files: ['scripts/check-browsers.mjs', 'scripts/check-calls.mjs', 'scripts/check-effects.mjs', 'scripts/check-recording.mjs', 'scripts/check-group-calls.mjs'],
    languageOptions: { globals: { URL: 'readonly', window: 'readonly', chat: 'readonly', start: 'readonly', events: 'readonly', received: 'readonly', groupStore: 'readonly', sdk: 'readonly', calls: 'readonly', call: 'readonly', missed: 'readonly', plays: 'readonly', hears: 'readonly', route: 'readonly', media: 'readonly', document: 'readonly', navigator: 'readonly', performance: 'readonly', setInterval: 'readonly', room: 'readonly', enter: 'readonly', people: 'readonly', sees: 'readonly', tone: 'readonly', picture: 'readonly', mic: 'readonly', early: 'readonly', crypto: 'readonly', groups: 'readonly', joinCall: 'readonly', seen: 'readonly', directory: 'readonly', reactions: 'readonly', noise: 'readonly', record: 'readonly', recordings: 'readonly', mainCall: 'readonly', missing: 'readonly', sending: 'readonly', captions: 'readonly', microphone: 'readonly', missingWorklet: 'readonly', original: 'readonly', background: 'readonly', failing: 'readonly', brokenFromTheStart: 'readonly' } },
  },
  {
    files: ['packages/react-native/test/**'],
    languageOptions: { globals: { TextEncoder: 'readonly', TextDecoder: 'readonly' } },
  },
  {
    files: ['packages/react-native/scripts/**'],
    languageOptions: { globals: { TextEncoder: 'readonly', TextDecoder: 'readonly' } },
  },
  {
    files: ['**/*.cjs', '**/*.mjs', 'scripts/**'],
    languageOptions: { globals: { module: 'writable', require: 'readonly', process: 'readonly', console: 'readonly', Buffer: 'readonly', performance: 'readonly', setTimeout: 'readonly', clearTimeout: 'readonly' } },
  },
  {
    files: ['**/test/**/*.ts'],
    rules: { '@typescript-eslint/no-explicit-any': 'off' },
  }
);
