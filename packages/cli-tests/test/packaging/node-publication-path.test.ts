/** Exercise both built SDKs under the Node startup policies of an embedding application. */
import { execFile } from 'node:child_process'
import { mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { describe, expect, it } from 'vitest'

/** Walk up to the filesystem's path limit using components well within NAME_MAX. */
function directoryAtByteLength(base: string, targetLength: number): string {
  let dir = base
  while (Buffer.byteLength(dir) < targetLength) {
    const remaining = targetLength - Buffer.byteLength(dir) - 1
    dir = join(dir, 'v'.repeat(remaining === 181 ? 179 : Math.min(180, remaining)))
  }
  return dir
}

/** Open the real published entry point and read a stored record through a fresh instance. */
const roundTrip = `
  import assert from 'node:assert/strict'
  import { readdir, stat } from 'node:fs/promises'
  import { join } from 'node:path'
  const [entry, dir, sdk, policy] = process.argv.slice(2)
  if (policy === 'permission') {
    assert.equal(process.permission.has('child'), process.platform === 'darwin' || sdk === 'wasm')
  } else {
    assert.equal(globalThis.vaultkeeperTestPreloaded, true)
  }
  const { VaultKeeper, AuthorizationDeniedError } = await import(entry)
  const open = () => sdk === 'wasm'
    ? VaultKeeper.create({ skipDoctor: true }, dir)
    : VaultKeeper.init({ configDir: dir, skipDoctor: true })
  // First initialization must restore owner-read access within the filesystem grant.
  // The record round trip uses the application's original umask.
  const originalUmask = policy === 'permission' ? process.umask(0o400) : process.umask()
  const first = await open().finally(() => process.umask(originalUmask))
  await first.store('x', 'fixture')
  first.dispose?.()
  const reopened = await open()
  if (sdk === 'wasm') {
    assert.equal(await reopened.retrieve('x'), 'fixture')
    reopened.dispose()
  } else {
    const jwe = await reopened.setup('x', { skipTrust: true })
    const { token } = await reopened.authorize(jwe)
    reopened.getSecret(token).read((value) => assert.equal(value.toString(), 'fixture'))
  }
  const actualFiles = (await readdir(dir)).sort()
  const audit = actualFiles.includes('keeper-audit-node.jsonl') ? 'keeper-audit-node.jsonl' : '.vka'
  assert.deepEqual(actualFiles, ['.keys.wrap', 'file', 'keys.enc', audit].sort())
  assert.equal((await stat(join(dir, audit))).mode & 0o777, 0o600)
  const records = sdk === 'wasm' ? ['.keep', '.key', '78.enc'] : ['.key', '78.enc']
  assert.deepEqual((await readdir(join(dir, 'file'))).sort(), records)
  for (const file of ['.keys.wrap', 'keys.enc', 'file/.key']) {
    assert.equal((await stat(join(dir, file))).mode & 0o777, 0o600, file)
  }
`

/** Node 20 used the original flag spelling before the permission model stabilized. */
const permissionFlag = process.allowedNodeEnvironmentFlags.has('--permission')
  ? '--permission'
  : '--experimental-permission'

describe.skipIf(process.platform === 'win32')('Node SDK publication in long directories', () => {
  describe.each([
    { sdk: 'typescript', entry: '../../../vaultkeeper/dist/index.js' },
    { sdk: 'wasm', entry: '../../../vaultkeeper-wasm/dist/index.js' },
  ])('$sdk SDK', ({ sdk, entry }) => {
    it.each([
      { length: 980, policy: 'permission' },
      { length: 980, policy: 'preload' },
      // The nested lock marker exceeds Darwin's limit while the vault files fit.
      ...(process.platform === 'darwin'
        ? [{ length: sdk === 'wasm' ? 999 : 1000, policy: 'preload' }]
        : []),
    ])('stores and reopens at $length bytes under $policy', async ({ length, policy }) => {
      const root = await mkdtemp(join(tmpdir(), 'vk-node-publication-'))
      try {
        const canonical = await realpath(root)
        const app = join(canonical, 'app')
        const script = join(app, 'round-trip.mjs')
        const dir = directoryAtByteLength(canonical, length)
        expect(Buffer.byteLength(dir)).toBe(length)
        await mkdir(app)
        await mkdir(dir, { recursive: true })
        await writeFile(join(app, 'preload.cjs'), 'globalThis.vaultkeeperTestPreloaded = true\n')
        await writeFile(script, roundTrip)
        const flags =
          policy === 'permission'
            ? [
                permissionFlag,
                '--allow-fs-read=*',
                `--allow-fs-write=${canonical}`,
                ...(process.platform === 'darwin' || sdk === 'wasm'
                  ? ['--allow-child-process']
                  : []),
              ]
            : []
        await promisify(execFile)(
          process.execPath,
          [...flags, script, fileURLToPath(new URL(entry, import.meta.url)), dir, sdk, policy],
          {
            cwd: app,
            env: {
              ...process.env,
              NODE_OPTIONS: policy === 'preload' ? '--require ./preload.cjs' : '',
            },
          },
        )
      } finally {
        await rm(root, { recursive: true, force: true })
      }
    })
  })
})
