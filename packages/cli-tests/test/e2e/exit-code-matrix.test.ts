/**
 * Pins representative outcomes for CLI exit codes 0, 1, and 2. The help,
 * argument-validation, and store/delete suites cover their specific cases.
 *
 * Convention (documented in packages/cli/src/bin.ts):
 *   0 — success
 *   1 — a valid invocation that failed at runtime (e.g. SecretNotFoundError)
 *   2 — a bad invocation: usage / argument-validation error
 *
 * @see https://github.com/mike-north/vaultkeeper/issues/69
 */
import { describe, it, expect, afterEach } from 'vitest'
import { createCliTestEnv } from '@vaultkeeper/cli-test-helpers'
import type { CliTestEnv } from '@vaultkeeper/cli-test-helpers'

describe('exit-code matrix', () => {
  let env: CliTestEnv | undefined

  afterEach(async () => {
    if (env !== undefined) {
      await env.cleanup()
      env = undefined
    }
  })

  // --- 2: bad invocation (usage / validation) ---

  it('an unknown subcommand exits 2 with usage', async () => {
    env = await createCliTestEnv()
    const result = await env.run(['stroe'])
    expect(result.exitCode).toBe(2)
    expect(result.stderr).toContain('Unknown command')
    expect(result.stdout).toContain('Usage: vaultkeeper [--config-dir <path>] <command>')
  })

  it('an unknown flag exits 2 (usage error)', async () => {
    env = await createCliTestEnv()
    const result = await env.runWithStdin(['store', '--bogus'], 'sk-live-abc123')
    expect(result.exitCode).toBe(2)
    expect(result.stderr).toContain('Usage:')
  })

  // --- 1: valid invocation that failed at runtime ---

  it('deleting a secret that does not exist exits 1 (runtime error)', async () => {
    env = await createCliTestEnv({ env: { VAULTKEEPER_SKIP_DOCTOR: '1' } })
    const result = await env.run(['delete', '--name', 'does-not-exist'])
    expect(result.exitCode).toBe(1)
    expect(result.stderr).toContain('not found')
  })

  // --- 0: success ---

  it('a successful store exits 0', async () => {
    env = await createCliTestEnv({ env: { VAULTKEEPER_SKIP_DOCTOR: '1' } })
    const result = await env.runWithStdin(['store', '--name', 'FOO'], 'sk-live-abc123')
    expect(result.exitCode).toBe(0)
    expect(result.stdout).toContain('stored successfully')
  })
})
