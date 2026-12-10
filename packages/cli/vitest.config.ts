import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    // Leave capacity for the other package test process on CI runners.
    maxConcurrency: 2,
    // Type-level tests (issue #199): `*.test-d.ts` files are compiled with the
    // real TypeScript program (NodeNext resolution, same strict options as the
    // build), mirroring packages/vaultkeeper/vitest.config.ts.
    typecheck: {
      enabled: true,
      tsconfig: './tsconfig.test-d.json',
      include: ['test/**/*.test-d.ts'],
    },
    coverage: {
      provider: 'v8',
    },
  },
})
