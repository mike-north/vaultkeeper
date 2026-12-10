import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    testTimeout: 30000,
    // Concurrent subprocess cases share the runner with other package tests.
    maxConcurrency: 2,
  },
})
