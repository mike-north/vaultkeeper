import * as assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmod,
  lchown,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readdir,
  readFile,
  realpath,
  rm,
  stat,
  symlink,
  writeFile,
} from 'node:fs/promises'
import type { FileHandle } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { mock, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createNodeHost } from '../node-host.js'

const unixOnly = { skip: process.platform === 'win32' }

async function withStorage(run: (directory: string) => Promise<void>): Promise<void> {
  const directory = await mkdtemp(join(tmpdir(), 'vaultkeeper-node-host-'))
  try {
    await chmod(directory, 0o755)
    await run(directory)
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
}

await test('legacy descriptors see only old bytes', unixOnly, async () => {
  await withStorage(async (directory) => {
    const host = createNodeHost(directory)
    const target = join(directory, 'key')
    await writeFile(target, 'old')
    await chmod(target, 0o666)
    const previous = await open(target, 'r')
    try {
      await host.writeFile(target, Buffer.from('replacement'), 0o600)
      assert.equal(await readFile(target, 'utf8'), 'replacement')
      assert.equal((await stat(target)).mode & 0o777, 0o600)
      assert.equal(await previous.readFile('utf8'), 'old')
    } finally {
      await previous.close()
    }
  })
})

await test(
  'symlinked destinations are written through and the link survives',
  unixOnly,
  async () => {
    await withStorage(async (directory) => {
      const dotfiles = join(directory, 'dotfiles')
      const vault = join(directory, 'vault')
      await mkdir(dotfiles)
      await mkdir(vault)
      const host = createNodeHost(vault)

      // Relative link through a second link, both to an existing file.
      const target = join(dotfiles, 'config.json')
      await writeFile(target, 'old', { mode: 0o644 })
      const previous = await open(target, 'r')
      try {
        await symlink('../dotfiles/config.json', join(vault, 'hop'))
        const link = join(vault, 'config.json')
        await symlink('hop', link)
        await host.writeFile(link, Buffer.from('replacement'), 0o600)
        assert.ok((await lstat(link)).isSymbolicLink())
        assert.equal(await readFile(target, 'utf8'), 'replacement')
        assert.equal((await stat(target)).mode & 0o777, 0o600)
        assert.equal(await previous.readFile('utf8'), 'old')
      } finally {
        await previous.close()
      }

      // A dangling link names the file to create.
      const dangling = join(vault, 'profile.json')
      await symlink(join(dotfiles, 'new.json'), dangling)
      await host.writeFile(dangling, Buffer.from('created'), 0o600)
      assert.ok((await lstat(dangling)).isSymbolicLink())
      assert.equal(await readFile(join(dotfiles, 'new.json'), 'utf8'), 'created')

      // No staging entries are left beside either the link or the target.
      assert.deepEqual((await readdir(vault)).sort(), ['config.json', 'hop', 'profile.json'])
      assert.deepEqual((await readdir(dotfiles)).sort(), ['config.json', 'new.json'])

      // A symlink loop still fails rather than spinning.
      const looped = join(vault, 'loop')
      await symlink('loop', looped)
      await assert.rejects(host.writeFile(looped, Buffer.from('x'), 0o600), {
        name: 'HostFilesystemError',
        code: 'ELOOP',
      })
    })
  },
)

await test(
  "another user's symlink in a sticky world-writable directory is not followed",
  unixOnly,
  async () => {
    await withStorage(async (directory) => {
      const shared = join(directory, 'shared')
      const victimDir = join(directory, 'victim')
      await mkdir(shared)
      await mkdir(victimDir)
      await chmod(shared, 0o1777)
      const victim = join(victimDir, 'important')
      await writeFile(victim, 'keep')
      const link = join(shared, 'config.json')
      await symlink(victim, link)
      const host = createNodeHost(shared)
      // Make the link foreign: really when root, else by impersonating another user.
      const realGeteuid = process.geteuid
      const euid = realGeteuid?.() ?? 0
      if (euid === 0) {
        await lchown(link, 4242, 4242)
      } else {
        process.geteuid = () => euid + 1
      }
      try {
        await assert.rejects(host.writeFile(link, Buffer.from('clobber'), 0o600), (err) => {
          assert.ok(err instanceof Error)
          assert.equal(err.name, 'HostFilesystemError')
          assert.ok(err.message.includes(link), err.message)
          assert.ok('code' in err && err.code === 'EACCES')
          return true
        })
        assert.equal(await readFile(victim, 'utf8'), 'keep')
        assert.ok((await lstat(link)).isSymbolicLink())
        assert.deepEqual(await readdir(shared), ['config.json'])
        assert.deepEqual(await readdir(victimDir), ['important'])

        // Outside a sticky world-writable directory, the link is followed.
        await chmod(shared, 0o777)
        await host.writeFile(link, Buffer.from('followed'), 0o600)
        assert.equal(await readFile(victim, 'utf8'), 'followed')
      } finally {
        if (realGeteuid !== undefined) process.geteuid = realGeteuid
      }

      // A link owned by the writer is followed even in a sticky directory.
      await chmod(shared, 0o1777)
      if (euid === 0) await lchown(link, 0, 0)
      await host.writeFile(link, Buffer.from('own link'), 0o600)
      assert.equal(await readFile(victim, 'utf8'), 'own link')
    })
  },
)

function isFileHandle(value: object | null): value is FileHandle {
  return value !== null && 'sync' in value
}

await test(
  'filesystems that reject fsync still publish, other fsync errors fail',
  unixOnly,
  async () => {
    await withStorage(async (directory) => {
      const host = createNodeHost(directory)
      const target = join(directory, 'key')
      await host.writeFile(target, Buffer.from('old'), 0o600)
      const sample = await open(target, 'r')
      const prototype = Reflect.getPrototypeOf(sample)
      await sample.close()
      assert.ok(isFileHandle(prototype))
      try {
        for (const code of ['EINVAL', 'ENOSYS', 'ENOTSUP', 'EOPNOTSUPP', 'ERR_ACCESS_DENIED']) {
          mock.method(prototype, 'sync', () =>
            Promise.reject(Object.assign(new Error('fsync rejected'), { code })),
          )
          await host.writeFile(target, Buffer.from(code), 0o600)
          assert.equal(await readFile(target, 'utf8'), code)
          mock.restoreAll()
        }
        mock.method(prototype, 'sync', () =>
          Promise.reject(Object.assign(new Error('i/o error'), { code: 'EIO' })),
        )
        await assert.rejects(host.writeFile(target, Buffer.from('lost'), 0o600), {
          name: 'HostFilesystemError',
          code: 'EIO',
        })
        assert.equal(await readFile(target, 'utf8'), 'ERR_ACCESS_DENIED')
        assert.deepEqual(await readdir(directory), ['key'])
      } finally {
        mock.restoreAll()
      }
    })
  },
)

await test(
  'staging names fit within the path budget of short key filenames',
  unixOnly,
  async () => {
    await withStorage(async (directory) => {
      // PATH_MAX counts the terminating NUL. Leave room for "/" plus the stage:
      // `.vk-` and 12 base64url characters, plus `/c` inside the macOS staging
      // directory. A directory this long worked before staging was introduced.
      const pathMax = process.platform === 'darwin' ? 1024 : 4096
      const spare = process.platform === 'darwin' ? 18 : 16
      const budget = pathMax - 1 - 1 - spare
      let storage = directory
      while (storage.length < budget) {
        storage = join(storage, 'd'.repeat(Math.min(200, Math.max(1, budget - storage.length - 1))))
      }
      assert.equal(storage.length, budget)
      await mkdir(storage, { recursive: true })
      const host = createNodeHost(storage)
      const key = join(storage, '.key')
      await host.writeFile(key, Buffer.alloc(32, 7), 0o600)
      assert.deepEqual(await readFile(key), Buffer.alloc(32, 7))
      assert.deepEqual(await readdir(storage), ['.key'])
    })
  },
)

await test('concurrent writes publish complete and private files', unixOnly, async () => {
  await withStorage(async (directory) => {
    const host = createNodeHost(directory)
    const target = join(directory, 'key')
    const payloads = [Buffer.alloc(64 * 1024, 1), Buffer.alloc(128 * 1024, 2)]
    await Promise.all(payloads.map((payload) => host.writeFile(target, payload, 0o600)))
    const actual = await readFile(target)
    assert.ok(payloads.some((payload) => payload.equals(actual)))
    assert.equal((await stat(target)).mode & 0o777, 0o600)
    assert.deepEqual(await readdir(directory), ['key'])
  })
})

/** Inspect the ACL separately from the mode bits printed on the first line. */
function aclListing(path: string): string {
  return execFileSync('/bin/ls', ['-led', path], { encoding: 'utf8' })
}

/** Prove the fixture has an effective read grant despite an owner-only mode. */
async function grantInheritedRead(directory: string): Promise<void> {
  await chmod(directory, 0o755)
  execFileSync('/bin/chmod', [
    '+a',
    'everyone allow read,file_inherit,directory_inherit',
    directory,
  ])
  const probe = join(directory, 'acl-probe')
  await writeFile(probe, '', { mode: 0o600 })
  assert.match(aclListing(probe), /everyone inherited allow read/u)
  await rm(probe)
}

await test(
  'published keys exclude inherited read ACLs',
  { skip: process.platform !== 'darwin' },
  async () => {
    await withStorage(async (directory) => {
      await grantInheritedRead(directory)
      const parentAcl = aclListing(directory).split('\n').slice(1)
      const host = createNodeHost(directory)
      const target = join(directory, 'key')
      const fixture = Buffer.alloc(32, 1)
      await host.writeFile(target, fixture, 0o600)
      assert.deepEqual(await readFile(target), fixture)
      assert.equal((await stat(target)).mode & 0o777, 0o600)
      assert.doesNotMatch(aclListing(target), /\n\s*\d+:/u)
      assert.deepEqual(aclListing(directory).split('\n').slice(1), parentAcl)
      assert.equal((await stat(directory)).mode & 0o777, 0o755)
      assert.deepEqual(await readdir(directory), ['key'])
    })
  },
)

/** Run a fresh file-backed vault with only the grants needed by the SDK and storage. */
function storeWithNodePermissions(directory: string, allowChild: boolean, umask: number) {
  const script = `
    import * as assert from 'node:assert/strict'
    import { randomUUID } from 'node:crypto'
    import { VaultKeeper } from ${JSON.stringify(new URL('../index.js', import.meta.url))}

    assert.equal(process.permission.has('child'), ${String(allowChild)})
    process.umask(${String(umask)})
    const vault = await VaultKeeper.create({ skipDoctor: true }, process.argv[1])
    try {
      const value = randomUUID()
      await vault.store('permission-test', value)
      assert.equal(await vault.retrieve('permission-test'), value)
    } finally {
      vault.dispose()
    }
  `
  return spawnSync(
    process.execPath,
    [
      '--permission',
      '--preserve-symlinks',
      `--allow-fs-read=${fileURLToPath(new URL('../../', import.meta.url))}`,
      `--allow-fs-read=${directory}`,
      `--allow-fs-write=${directory}`,
      ...(allowChild ? ['--allow-child-process'] : []),
      '--input-type=module',
      '--eval',
      script,
      directory,
    ],
    { encoding: 'utf8', env: { ...process.env, NODE_OPTIONS: '' } },
  )
}

/** The stable spelling is available on the supported Node versions with `--permission`. */
const hasNodePermissionModel = process.allowedNodeEnvironmentFlags.has('--permission')

await test(
  'file-backed keys remain private under the Node permission model',
  { skip: unixOnly.skip || !hasNodePermissionModel },
  async () => {
    for (const umask of [0o000, 0o777]) {
      await withStorage(async (directory) => {
        const isMac = process.platform === 'darwin'
        if (isMac) {
          await grantInheritedRead(directory)
        }
        // Under a fully restrictive umask a freshly created `file/` would be
        // 0o000 and unusable by a non-root owner, so pre-create it there. Under
        // a permissive umask the host must create it owner-only itself.
        if (umask === 0o777) {
          await mkdir(join(directory, 'file'), { mode: 0o700 })
        }
        const child = storeWithNodePermissions(await realpath(directory), isMac, umask)
        assert.ifError(child.error)
        assert.equal(child.status, 0, child.stderr)
        assert.equal((await stat(join(directory, 'file'))).mode & 0o777, 0o700)
        for (const path of [join(directory, '.keys.wrap'), join(directory, 'file', '.key')]) {
          const metadata = await stat(path)
          assert.equal(metadata.size, 32)
          assert.equal(metadata.mode & 0o777, 0o600)
        }
        // Only `writeFile`-published keys are staged in an ACL-free directory.
        // `.keys.wrap` is published by `writeFileIfAbsent`, which relies on its
        // 0o600 creation mode alone, so it may carry an inherited ACL entry.
        if (isMac) {
          assert.doesNotMatch(aclListing(join(directory, 'file', '.key')), /\n\s*\d+:/u)
        }
      })
    }
  },
)

await test(
  'macOS filesystem-only permissions fail closed on inherited ACLs',
  { skip: process.platform !== 'darwin' || !hasNodePermissionModel },
  async () => {
    await withStorage(async (directory) => {
      await grantInheritedRead(directory)
      const child = storeWithNodePermissions(await realpath(directory), false, 0o000)
      assert.ifError(child.error)
      assert.equal(child.status, 1, child.stderr)
      assert.match(child.stderr, /FilesystemError/u)
      assert.match(child.stderr, /ERR_ACCESS_DENIED/u)
      // Files published by `writeFileIfAbsent` (such as `.keys.wrap`) need no
      // child process and may exist. What must hold is that no `writeFile`
      // key was published and no staging entry was left behind.
      await assert.rejects(stat(join(directory, 'file', '.key')), { code: 'ENOENT' })
      const entries = await readdir(directory, { recursive: true })
      assert.deepEqual(
        entries.filter((entry) => basename(entry).startsWith('.vk-')),
        [],
      )
    })
  },
)

await test('failed or interrupted key writes leave the destination intact', unixOnly, async () => {
  const script = `
    import * as assert from 'node:assert/strict'
    import { open } from 'node:fs/promises'
    import { createNodeHost } from ${JSON.stringify(new URL('../node-host.js', import.meta.url))}

    const [directory, scenario] = process.argv.slice(1)
    const host = createNodeHost(directory)
    const existing = directory + '/existing-key'
    await host.writeFile(existing, Buffer.from('old fixture'), 0o600)
    const sample = await open(existing, 'r')
    const fileHandle = Object.getPrototypeOf(sample)
    await sample.close()
    if (scenario === 'interrupt') {
      // Stop just after writing one byte, before rename or cleanup.
      fileHandle.writeFile = async function (bytes) {
        await this.write(bytes.subarray(0, 1))
        process.kill(process.pid, 'SIGKILL')
      }
    }
    if (scenario === 'chmod') {
      fileHandle.chmod = async function () {
        throw Object.assign(new Error('permission denied'), { code: 'EPERM' })
      }
      fileHandle.writeFile = async function () {
        process.exit(2)
      }
    }
    for (const path of [directory + '/missing-key', existing]) {
      await assert.rejects(host.writeFile(path, new Uint8Array(16 * 1024).fill(1), 0o600), {
        name: 'HostFilesystemError', code: scenario === 'chmod' ? 'EPERM' : 'EFBIG', path,
      })
    }
  `
  for (const scenario of ['partial', 'restrictive-umask', 'interrupt', 'chmod']) {
    await withStorage(async (directory) => {
      const physical = join(directory, 'storage')
      const nested = join(physical, 'nested')
      const alias = join(directory, 'alias')
      await mkdir(nested, { recursive: true, mode: 0o755 })
      await symlink(nested, alias)
      if (scenario === 'interrupt' && process.platform === 'darwin') {
        await grantInheritedRead(physical)
      }
      const child = spawnSync(
        '/bin/sh',
        [
          '-c',
          `umask "$1"; shift; ulimit -f 1 || exit; trap '' XFSZ; exec "$@"`,
          'vaultkeeper-test',
          scenario === 'restrictive-umask' ? '0777' : '000',
          process.execPath,
          '--input-type=module',
          '--eval',
          script,
          `${alias}/..`,
          scenario,
        ],
        { encoding: 'utf8' },
      )
      assert.ifError(child.error)
      if (scenario === 'interrupt') {
        assert.equal(child.signal, 'SIGKILL', child.stderr)
      } else {
        assert.equal(child.status, 0, child.stderr)
      }
      assert.deepEqual((await readdir(directory)).sort(), ['alias', 'storage'])
      await assert.rejects(stat(join(physical, 'missing-key')), { code: 'ENOENT' })
      const existing = join(physical, 'existing-key')
      assert.equal((await stat(existing)).mode & 0o777, 0o600)
      assert.equal(await readFile(existing, 'utf8'), 'old fixture')
      const staging = (await readdir(physical)).filter((entry) => entry.startsWith('.vk-'))
      assert.equal(staging.length, scenario === 'interrupt' ? 1 : 0)
      for (const entry of staging) {
        const stage = join(physical, entry)
        const stagedFile = (await stat(stage)).isDirectory() ? join(stage, 'c') : stage
        const metadata = await stat(stagedFile)
        assert.equal(metadata.size, 1)
        assert.equal(metadata.mode & 0o777, 0o600)
        if (process.platform === 'darwin') {
          assert.doesNotMatch(aclListing(stagedFile), /\n\s*\d+:/u)
        }
      }
    })
  }
})
