import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    // Tests use plain store key files; production requires a passphrase.
    env: { VAULTKEEPER_DEV_PLAIN_KEY: '1' },
    setupFiles: ['../../scripts/vitest-isolated-home.ts'],
    include: ['test/**/*.test.ts'],
    testTimeout: 30000,
  },
})
