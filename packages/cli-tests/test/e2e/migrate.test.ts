/** File-store format upgrade through the CLI in an isolated subprocess. */
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createCliTestEnv } from '@vaultkeeper/cli-test-helpers'
import { expect, it } from 'vitest'

// AES-256-GCM with a zero key and IV and an empty plaintext.
const older = 'AAAAAAAAAAAAAAAA:Uw+K+8dFNrmpY7TxxMtziw==:'
const native = fileURLToPath(
  new URL(
    `../../../../target/debug/vaultkeeper${process.platform === 'win32' ? '.exe' : ''}`,
    import.meta.url,
  ),
)

it('previews without writes and upgrades the configured store only once', async () => {
  const env = await createCliTestEnv({ env: { VAULTKEEPER_DEV_PLAIN_KEY: '1' } })
  try {
    const store = join(env.configDir, 'file')
    const entry = join(store, '61.enc')
    await mkdir(store)
    await writeFile(join(store, '.key'), Buffer.alloc(32), { mode: 0o600 })
    await writeFile(entry, older)

    expect(await env.run(['migrate', '--offline', '--dry-run'])).toMatchObject({
      exitCode: 0,
      stdout: 'Would migrate: 1, already current: 0\n',
      stderr: '',
    })
    expect((await readdir(store)).sort()).toEqual(['.key', '61.enc'])
    await expect(readFile(entry, 'utf8')).resolves.toBe(older)

    expect(await env.run(['migrate', '--offline'])).toMatchObject({
      exitCode: 0,
      stdout: 'Migrated: 1, already current: 0\n',
      stderr: '',
    })
    expect(await readFile(entry, 'utf8')).toMatch(/^v2:/u)
    await writeFile(entry, older)
    const refused = await env.run(['migrate', '--offline'])
    expect(refused).toMatchObject({ exitCode: 1, stdout: '' })
    expect(refused.stderr).toContain('already migrated')
    await expect(readFile(entry, 'utf8')).resolves.toBe(older)
    expect((await env.run(['migrate', '--unknown'])).exitCode).toBe(2)
  } finally {
    await env.cleanup()
  }
})

it.skipIf(!existsSync(native))('matches native command output and store registration', async () => {
  const env = await createCliTestEnv({ env: { VAULTKEEPER_DEV_PLAIN_KEY: '1' } })
  try {
    const store = join(env.configDir, 'file')
    const entry = join(store, '61.enc')
    await mkdir(store)
    await writeFile(join(store, '.key'), Buffer.alloc(32), { mode: 0o600 })
    await writeFile(entry, older)

    const check = async (...flags: string[]): Promise<void> => {
      const args = ['migrate', '--offline', ...flags]
      const run = spawnSync(native, args, {
        encoding: 'utf8',
        env: {
          ...process.env,
          VAULTKEEPER_CONFIG_DIR: env.configDir,
          VAULTKEEPER_DEV_PLAIN_KEY: '1',
        },
      })
      expect(run.error).toBeUndefined()
      expect(await env.run(args)).toEqual({
        stdout: run.stdout,
        stderr: run.stderr,
        exitCode: run.status,
      })
    }

    await check('--help')
    await check('--unknown')
    await check('--dry-run')
    // This is the persistent state seen by a migrator while a writer is admitted.
    const writer = join(store, '.vkm')
    await writeFile(writer, '')
    await check()
    await expect(readFile(entry, 'utf8')).resolves.toBe(older)
    await rm(writer)

    expect((await env.run(['migrate', '--offline'])).exitCode).toBe(0)
    await check('--dry-run')
    await writeFile(entry, older)
    await check()
  } finally {
    await env.cleanup()
  }
})

it('restores the original after the subprocess fails to publish its commit marker', async () => {
  const fixtures = await mkdtemp(join(tmpdir(), 'vk-migrate-rollback-'))
  const preload = join(fixtures, 'deny-format-marker.cjs')
  // Fault only the final commit. The subprocess must have already published
  // the replacement for this failure to exercise its rollback path.
  await writeFile(
    preload,
    `
const fs = require('node:fs/promises')
const path = require('node:path')
const rename = fs.rename
fs.rename = async (source, destination) => {
  if (path.basename(destination) !== '.format') return rename(source, destination)
  const entry = await fs.readFile(path.join(path.dirname(destination), '61.enc'), 'utf8')
  const text = entry.startsWith('v2:') ? 'Commit failed after entry replacement' : 'No replacement'
  throw Object.assign(new Error(text), { code: 'EACCES' })
}
require('node:module').syncBuiltinESMExports()
`,
  )
  const env = await createCliTestEnv({
    env: { NODE_OPTIONS: `--require="${preload}"`, VAULTKEEPER_DEV_PLAIN_KEY: '1' },
  })
  try {
    const store = join(env.configDir, 'file')
    const entry = join(store, '61.enc')
    await mkdir(store)
    await writeFile(join(store, '.key'), Buffer.alloc(32), { mode: 0o600 })
    await writeFile(entry, older)

    const failure = await env.run(['migrate', '--offline'])
    expect(failure).toMatchObject({ exitCode: 1, stdout: '' })
    expect(failure.stderr).toContain('Commit failed after entry replacement')
    await expect(readFile(entry, 'utf8')).resolves.toBe(older)
    await expect(readFile(join(store, '.backup-v1', '61.enc'), 'utf8')).resolves.toBe(older)
    await expect(readFile(join(store, '.format'))).rejects.toMatchObject({ code: 'ENOENT' })
  } finally {
    await env.cleanup()
    await rm(fixtures, { recursive: true, force: true })
  }
})
