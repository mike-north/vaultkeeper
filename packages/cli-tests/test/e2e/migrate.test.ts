/** File-store format upgrade through the CLI in an isolated subprocess. */
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout } from 'node:timers/promises'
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
const javascript = fileURLToPath(new URL('../../../cli/dist/bin.js', import.meta.url))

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

it.skipIf(!existsSync(native) || process.platform === 'win32')(
  'excludes the native CLI during cleanup and recovers after the migrating process dies',
  async () => {
    const env = await createCliTestEnv({ env: { VAULTKEEPER_DEV_PLAIN_KEY: '1' } })
    const store = join(env.configDir, 'file')
    const script = join(env.configDir, 'pause-cleanup.cjs')
    const survivor = join(store, '.backup-v1', '62.enc')
    const nativeEntry = join(store, '62.enc')
    await mkdir(store)
    await writeFile(join(store, '.key'), Buffer.alloc(32), { mode: 0o600 })
    await writeFile(join(store, '61.enc'), older)
    await writeFile(nativeEntry, older)
    // Stop at the second cleanup operation, after the first old copy is gone
    // and the migration has committed. SIGKILL leaves no release callback.
    await writeFile(
      script,
      `
const fs = require('node:fs/promises')
const path = require('node:path')
const unlink = fs.unlink
let cleanup = 0
fs.unlink = async (file) => {
  if (path.basename(path.dirname(file)) === '.backup-v1' && ++cleanup === 2) {
    process.stdout.write('cleanup paused\\n')
    await new Promise(() => setInterval(() => {}, 1_000))
  }
  await unlink(file)
}
require('node:module').syncBuiltinESMExports()
`,
    )
    const config = {
      ...process.env,
      VAULTKEEPER_CONFIG_DIR: env.configDir,
      VAULTKEEPER_DEV_PLAIN_KEY: '1',
    }
    const migration = spawn(
      process.execPath,
      ['--require', script, javascript, 'migrate', '--offline'],
      {
        env: config,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    const exited = once(migration, 'exit')
    const paused = once(migration.stdout, 'data')
    let deletion: ReturnType<typeof spawn> | undefined
    try {
      await expect(Promise.race([paused, exited])).resolves.toEqual([
        Buffer.from('cleanup paused\n'),
      ])
      await expect(readdir(join(store, '.backup-v1'))).resolves.toEqual(['62.enc'])
      const second = spawnSync(native, ['migrate', '--offline'], { env: config, encoding: 'utf8' })
      expect(second.status).toBe(1)
      expect(second.stderr).toContain('File store is busy')

      deletion = spawn(native, ['delete', '--name', 'b'], { env: config })
      const deleted = once(deletion, 'exit')
      expect(await Promise.race([deleted, setTimeout(80, 'waiting')])).toBe('waiting')
      await expect(readFile(nativeEntry, 'utf8')).resolves.toMatch(/^v2:/u)
      await expect(readFile(survivor, 'utf8')).resolves.toBe(older)

      migration.kill('SIGKILL')
      await expect(exited).resolves.toEqual([null, 'SIGKILL'])
      await expect(deleted).resolves.toEqual([0, null])
      await expect(readFile(survivor)).rejects.toMatchObject({ code: 'ENOENT' })
      await expect(readFile(nativeEntry)).rejects.toMatchObject({ code: 'ENOENT' })
      expect(await env.run(['migrate', '--offline'])).toMatchObject({
        exitCode: 0,
        stdout: 'Migrated: 0, already current: 1\n',
      })
      await expect(readdir(join(store, '.backup-v1'))).resolves.toEqual([])
    } finally {
      migration.kill('SIGKILL')
      deletion?.kill('SIGKILL')
      await env.cleanup()
    }
  },
  15_000,
)
