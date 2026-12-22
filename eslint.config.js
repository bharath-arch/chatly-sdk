import js from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  {
    ignores: ['**/dist/', '**/node_modules/', '**/target/', 'coverage/', 'examples/', 'src/crypto/vodozemac/generated/'],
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
    // The SDK logs through the logger, which can be turned off
    files: ['src/**/*.ts'],
    ignores: ['src/utils/logger.ts'],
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
    files: ['**/*.cjs', '**/*.mjs', 'scripts/**'],
    languageOptions: { globals: { module: 'writable', require: 'readonly', process: 'readonly', console: 'readonly' } },
  },
  {
    files: ['**/test/**/*.ts'],
    rules: { '@typescript-eslint/no-explicit-any': 'off' },
  }
);
