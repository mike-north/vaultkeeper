/**
 * UATs for TypeScript-specific help and usage.
 */
import { describe, it, expect, afterEach } from 'vitest'
import { createCliTestEnv } from '@vaultkeeper/cli-test-helpers'
import type { CliTestEnv } from '@vaultkeeper/cli-test-helpers'

describe('help and usage', () => {
  let env: CliTestEnv | undefined

  afterEach(async () => {
    if (env !== undefined) {
      await env.cleanup()
      env = undefined
    }
  })

  // Regression: issue #193 item 3 — an unknown TOP-LEVEL flag previously printed
  // only an error line with no Usage: block, unlike the unknown-command case and
  // every subcommand-level usage error. It must exit 2 AND print the Usage:
  // block (error on stderr, usage on stdout, matching unknown-command).
  it('should exit 2 with an error and a Usage: block for an unknown top-level flag', async () => {
    env = await createCliTestEnv()
    const result = await env.run(['--bogus'])
    expect(result.exitCode).toBe(2)
    expect(result.stderr).toContain("unknown option '--bogus'")
    expect(result.stdout).toContain('Usage: vaultkeeper [--config-dir <path>] <command>')
  })

  it('should print version and exit 0 for -V', async () => {
    env = await createCliTestEnv()
    const result = await env.run(['-V'])
    expect(result.exitCode).toBe(0)
    expect(result.stdout.trim()).toMatch(/^\d+\.\d+\.\d+/)
  })

  // Issue #202: `-v` (commonly guessed) is wired to the same version output.
  it('should print version and exit 0 for -v', async () => {
    env = await createCliTestEnv()
    const result = await env.run(['-v'])
    expect(result.exitCode).toBe(0)
    expect(result.stdout.trim()).toMatch(/^\d+\.\d+\.\d+/)
  })
})
