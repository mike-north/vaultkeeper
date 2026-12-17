import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    // Tests use plain store key files; production requires a passphrase.
    env: { VAULTKEEPER_DEV_PLAIN_KEY: '1' },
    environment: 'node',
    include: ['test/**/*.test.ts'],
    passWithNoTests: true,
    coverage: {
      provider: 'v8',
    },
  },
})
