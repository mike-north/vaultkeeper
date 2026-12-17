import eslint from '@eslint/js'
import tseslint from 'typescript-eslint'
import prettierConfig from 'eslint-config-prettier'
import nodePlugin from 'eslint-plugin-n'
import securityPlugin from 'eslint-plugin-security'
import apiExtractor from '@api-extractor-tools/eslint-plugin'
import eslintComments from '@eslint-community/eslint-plugin-eslint-comments'

export default tseslint.config(
  eslint.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  ...tseslint.configs.stylisticTypeChecked,
  {
    languageOptions: {
      parserOptions: {
        project: [
          './packages/*/tsconfig.json',
          './packages/*/tsconfig.test.json',
          './crates/tsconfig.json',
          './packages/vaultkeeper-wasm/tsconfig.host.json',
        ],
        tsconfigRootDir: import.meta.dirname,
      },
    },
    // A directive that no longer suppresses anything is itself an error.
    linterOptions: { reportUnusedDisableDirectives: 'error' },
    plugins: {
      n: nodePlugin,
      security: securityPlugin,
      '@eslint-community/eslint-comments': eslintComments,
    },
    rules: {
      // Every suppression states why it exists (`-- reason`).
      '@eslint-community/eslint-comments/require-description': 'error',
      '@eslint-community/eslint-comments/no-unused-disable': 'error',
      '@typescript-eslint/no-unused-vars': [
        'error',
        {
          argsIgnorePattern: '^_',
          varsIgnorePattern: '^_',
        },
      ],
      'no-plusplus': 'off',
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/no-unsafe-argument': 'error',
      '@typescript-eslint/no-unsafe-assignment': 'error',
      '@typescript-eslint/no-unsafe-call': 'error',
      '@typescript-eslint/no-unsafe-member-access': 'error',
      '@typescript-eslint/no-unsafe-return': 'error',
      '@typescript-eslint/consistent-type-assertions': [
        'error',
        {
          assertionStyle: 'never',
        },
      ],
      'n/no-unsupported-features/node-builtins': 'error',
      'n/no-deprecated-api': 'error',
      'security/detect-object-injection': 'warn',
      'security/detect-non-literal-fs-filename': 'off',
      'security/detect-non-literal-require': 'error',
      'security/detect-possible-timing-attacks': 'warn',
    },
  },
  {
    // The modules API Extractor reports on. Release-tag mistakes surface in the
    // editor and in `pnpm check:lint-ts`, before `pnpm check:api-report` runs.
    files: ['packages/*/src/**/*.ts'],
    ignores: ['packages/*/src/test/**'],
    plugins: { '@api-extractor-tools': apiExtractor },
    rules: {
      '@api-extractor-tools/missing-release-tag': 'error',
      '@api-extractor-tools/override-keyword': 'error',
      // Checked per file, this rule would force internal modules to export their private helper
      // types. API Extractor reports forgotten exports at each package entry point instead.
      '@api-extractor-tools/forgotten-export': 'off',
      '@api-extractor-tools/incompatible-release-tags': 'error',
      '@api-extractor-tools/extra-release-tag': 'error',
      '@api-extractor-tools/public-on-private-member': 'error',
      '@api-extractor-tools/public-on-non-exported': 'error',
      '@api-extractor-tools/valid-enum-type': 'error',
    },
  },
  prettierConfig,
  {
    files: ['**/test/**', '**/*.test.ts', '**/*.spec.ts'],
    rules: {
      'security/detect-object-injection': 'off',
    },
  },
  {
    ignores: [
      '**/dist/**',
      '**/node_modules/**',
      '**/coverage/**',
      '**/tsup.config.ts',
      '**/vitest.config.ts',
      'packages/vaultkeeper/scripts/**',
      'scripts/**',
      'vitest.workspace.ts',
      'eslint.config.ts',
      'prettier.config.js',
      '**/scratch/**',
      '**/tmp/**',
      '**/wasm/**',
    ],
  },
)
