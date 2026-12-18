import * as assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmod,
  chown,
  lchown,
  link,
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
  truncate,
  unlink,
  writeFile,
} from 'node:fs/promises'
import type { FileHandle } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { mock, test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { createNodeHost, readBounded } from '../node-host.js'
import type { BoundedReadSource } from '../node-host.js'
import { withPublicationLock } from '../publication-lock.js'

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

await test('fileFingerprint refuses a second name for the cached token state', async () => {
  await withStorage(async (dir) => {
    const host = createNodeHost(dir)
    const file = join(dir, 'keys.enc')
    const alias = join(dir, 'keys.enc.alias')
    const fingerprint = host.fileFingerprint.bind(host)
    await writeFile(file, 'key state')
    const previous = await fingerprint(file)
    await link(file, alias)
    await assert.rejects(fingerprint(file), {
      code: 'EMLINK',
      message: /keys\.enc.*hard link.*remove the extra/,
    })
    await unlink(alias)
    assert.deepEqual(await fingerprint(file), previous)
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
  'a chain of exactly 40 symlinks resolves and a 41st fails with ELOOP',
  unixOnly,
  async () => {
    await withStorage(async (directory) => {
      const host = createNodeHost(directory)
      const target = join(directory, 'target')
      await writeFile(target, 'old')
      let previous = 'target'
      for (let hop = 1; hop <= 41; hop++) {
        await symlink(previous, join(directory, `link${String(hop)}`))
        previous = `link${String(hop)}`
      }
      // Linux's kernel agrees on both sides of the boundary. macOS stops at 32
      // links per lookup, so only the host resolver is checked there.
      if (process.platform === 'linux') {
        assert.equal(await readFile(join(directory, 'link40'), 'utf8'), 'old')
        await assert.rejects(readFile(join(directory, 'link41')), { code: 'ELOOP' })
      }

      await host.writeFile(join(directory, 'link40'), Buffer.from('forty'), 0o600)
      assert.equal(await readFile(target, 'utf8'), 'forty')
      assert.ok((await lstat(join(directory, 'link1'))).isSymbolicLink())

      await assert.rejects(host.writeFile(join(directory, 'link41'), Buffer.from('41'), 0o600), {
        name: 'HostFilesystemError',
        code: 'ELOOP',
      })
      assert.equal(await readFile(target, 'utf8'), 'forty')
      assert.equal((await readdir(directory)).length, 42)
    })
  },
)

/**
 * Run `body` with `process.geteuid` reporting another user, so a link the
 * real user owns looks foreign to the writer.
 */
async function asAnotherUser(body: () => Promise<void>): Promise<void> {
  const realGeteuid = process.geteuid
  const euid = realGeteuid?.() ?? 0
  process.geteuid = () => euid + 1
  try {
    await body()
  } finally {
    if (realGeteuid !== undefined) process.geteuid = realGeteuid
  }
}

/** Whether `/tmp` is sticky, world-writable and owned by someone else. */
async function sharedTmpIsForeign(): Promise<boolean> {
  try {
    const tmp = await stat('/tmp')
    return (tmp.mode & 0o1002) === 0o1002 && tmp.uid !== process.geteuid?.()
  } catch {
    return false
  }
}

await test(
  "another user's symlink in a sticky world-writable directory is not followed",
  unixOnly,
  async () => {
    await withStorage(async (directory) => {
      const victim = join(directory, 'important')
      await writeFile(victim, 'keep')
      const root = process.geteuid?.() === 0
      // The link's owner must differ from the writer and from the owner of
      // its directory. As root, give a link in our own sticky directory to
      // another user. Otherwise plant our own link in root's sticky /tmp and
      // write as another user.
      let shared = join(directory, 'shared')
      if (root) {
        await mkdir(shared)
        await chmod(shared, 0o1777)
      } else {
        if (!(await sharedTmpIsForeign())) return
        shared = '/tmp'
      }
      const link = join(shared, `vaultkeeper-node-host-${basename(directory)}`)
      await symlink(victim, link)
      try {
        if (root) await lchown(link, 4242, 4242)
        const host = createNodeHost(directory)
        const attempt = (): Promise<void> => host.writeFile(link, Buffer.from('clobber'), 0o600)
        await assert.rejects(root ? attempt() : asAnotherUser(attempt), (err) => {
          assert.ok(err instanceof Error)
          assert.equal(err.name, 'HostFilesystemError')
          assert.ok(err.message.includes(link), err.message)
          assert.ok('code' in err && err.code === 'EACCES')
          return true
        })
        assert.equal(await readFile(victim, 'utf8'), 'keep')
        assert.ok((await lstat(link)).isSymbolicLink())
        assert.deepEqual(
          (await readdir(directory)).sort(),
          root ? ['important', 'shared'] : ['important'],
        )
        if (root) {
          assert.deepEqual(await readdir(shared), [basename(link)])

          // Outside a sticky world-writable directory, the link is followed.
          await chmod(shared, 0o777)
          await host.writeFile(link, Buffer.from('followed'), 0o600)
          assert.equal(await readFile(victim, 'utf8'), 'followed')
        }
      } finally {
        await rm(link, { force: true })
      }
    })
  },
)

await test(
  'a sticky-directory symlink owned by the writer or by the directory owner is followed',
  unixOnly,
  async () => {
    await withStorage(async (directory) => {
      const shared = join(directory, 'shared')
      await mkdir(shared)
      await chmod(shared, 0o1777)
      const victim = join(directory, 'target')
      await writeFile(victim, 'old')
      const link = join(shared, 'config.json')
      await symlink(victim, link)
      const host = createNodeHost(shared)

      // A link owned by the writer.
      await host.writeFile(link, Buffer.from('own link'), 0o600)
      assert.equal(await readFile(victim, 'utf8'), 'own link')

      // The kernel's third exemption: the link and its directory share an
      // owner who is not the writer. Root's own links are always trusted, so
      // as root both go to another user; otherwise write as another user.
      const write = (): Promise<void> => host.writeFile(link, Buffer.from('dir owner'), 0o600)
      if (process.geteuid?.() === 0) {
        await chown(shared, 4242, 4242)
        await lchown(link, 4242, 4242)
        await write()
      } else {
        await asAnotherUser(write)
      }
      assert.equal(await readFile(victim, 'utf8'), 'dir owner')
      assert.ok((await lstat(link)).isSymbolicLink())
      assert.deepEqual(await readdir(shared), ['config.json'])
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
      // Leave exactly enough room for `.key` and its compact stage. Resolve
      // the macOS temp directory symlink before doing the path arithmetic.
      const pathMax = process.platform === 'darwin' ? 1024 : 4096
      const spare = 4
      const budget = pathMax - 1 - 1 - spare
      let storage = await realpath(directory)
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
      // Master and wrapping keys are created without replacement; their
      // stages must be just as free of inherited grants.
      const linked = join(directory, '.key')
      assert.equal(await host.publishFileIfAbsent?.(linked, fixture), true)
      const exclusive = join(directory, '.keys.wrap')
      assert.equal(await host.writeFileIfAbsent?.(exclusive, fixture, 0o600), true)
      for (const published of [target, linked, exclusive]) {
        assert.deepEqual(await readFile(published), fixture)
        assert.equal((await stat(published)).mode & 0o777, 0o600)
        assert.doesNotMatch(aclListing(published), /\n\s*\d+:/u)
      }
      assert.deepEqual(aclListing(directory).split('\n').slice(1), parentAcl)
      assert.equal((await stat(directory)).mode & 0o777, 0o755)
      assert.deepEqual((await readdir(directory)).sort(), ['.key', '.keys.wrap', 'key'])
    })
  },
)

/** Run a fresh file-backed vault with only the grants needed by the SDK and storage. */
function storeWithNodePermissions(
  directory: string,
  allowChild: boolean,
  umask: number,
  dangerouslySkipAclCheck = false,
  denyCustodyAcl = false,
) {
  const script = `
    import * as assert from 'node:assert/strict'
    import { randomUUID } from 'node:crypto'
    import childProcess from 'node:child_process'
    import { syncBuiltinESMExports } from 'node:module'

    if (${String(denyCustodyAcl)}) {
      // The synchronous audit sink can still establish file privacy while
      // custody's asynchronous attempt to remove its staging ACL fails.
      const original = childProcess.execFile
      childProcess.execFile = (command, ...args) => {
        if (command === '/bin/chmod') throw new Error('fixture denied custody ACL removal')
        return original(command, ...args)
      }
      syncBuiltinESMExports()
    }
    const { VaultKeeper } = await import(${JSON.stringify(new URL('../index.js', import.meta.url))})

    assert.equal(process.permission.has('child'), ${String(allowChild)})
    process.umask(${String(umask)})
    const vault = await VaultKeeper.create({
      skipDoctor: true, dangerouslySkipAclCheck: ${String(dangerouslySkipAclCheck)},
    }, process.argv[1])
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
        const child = storeWithNodePermissions(await realpath(directory), true, umask)
        assert.ifError(child.error)
        assert.equal(child.status, 0, child.stderr)
        assert.equal((await stat(join(directory, 'file'))).mode & 0o777, 0o700)
        for (const path of [join(directory, '.keys.wrap'), join(directory, 'file', '.key')]) {
          const metadata = await stat(path)
          assert.equal(metadata.size, 32)
          assert.equal(metadata.mode & 0o777, 0o600)
        }
        // Every key, whether replaced or created without replacement, is
        // staged in an ACL-free directory.
        if (isMac) {
          for (const path of [join(directory, '.keys.wrap'), join(directory, 'file', '.key')]) {
            assert.doesNotMatch(aclListing(path), /\n\s*\d+:/u)
          }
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
      assert.match(
        child.stderr,
        /AuthorizationDeniedError:.*audit record was not acknowledged.*retry/u,
      )
      // The recorder needs the ACL utility before any key publication or
      // staging entry is allowed.
      await assert.rejects(stat(join(directory, 'file', '.key')), { code: 'ENOENT' })
      await assert.rejects(stat(join(directory, '.keys.wrap')), { code: 'ENOENT' })
      const entries = await readdir(directory, { recursive: true })
      assert.deepEqual(
        entries.filter((entry) => basename(entry).startsWith('.vk-')),
        [],
      )
    })
  },
)

/** Both publication paths must explain the exposure and each supported remedy. */
function assertAclGuidance(message: string): void {
  assert.match(message, /inherited ACL/u)
  assert.match(message, /sharing change/u)
  assert.match(message, /expose key files to other users/u)
  assert.match(message, /chmod -N/u)
  assert.match(message, /folder you own/u)
  assert.match(message, /\/bin\/chmod/u)
  assert.match(message, /--allow-child-process/u)
}

await test(
  'the Node host warns before every bypassed replacement and exclusive write',
  { skip: process.platform !== 'darwin' || !hasNodePermissionModel },
  async () => {
    await withStorage(async (directory) => {
      await grantInheritedRead(directory)
      const dir = await realpath(directory)
      const script = `
        import * as assert from 'node:assert/strict'
        import { createNodeHost } from ${JSON.stringify(new URL('../node-host.js', import.meta.url))}
        const dir = process.argv[1]
        process.umask(0o777)
        const content = Buffer.alloc(32, 7)
        const strict = createNodeHost(dir)
        for (const [write, path] of [
          ['writeFile', dir + '/replacement'], ['writeFileIfAbsent', dir + '/exclusive'],
        ]) {
          await assert.rejects(strict[write](path, content, 0o600), (error) => {
            assert.equal(error.name, 'HostFilesystemError')
            console.error(error.message)
            return true
          })
        }
        const bypass = createNodeHost(dir, { dangerouslySkipAclCheck: true })
        await bypass.writeFile(dir + '/replacement', content, 0o600)
        assert.equal(await bypass.writeFileIfAbsent(dir + '/exclusive', content, 0o600), true)
        await bypass.writeFile(dir + '/replacement', content, 0o600)
      `
      const child = spawnSync(
        process.execPath,
        [
          '--permission',
          '--preserve-symlinks',
          `--allow-fs-read=${fileURLToPath(new URL('../../', import.meta.url))}`,
          `--allow-fs-read=${dir}`,
          `--allow-fs-write=${dir}`,
          '--input-type=module',
          '--eval',
          script,
          dir,
        ],
        { encoding: 'utf8', env: { ...process.env, NODE_OPTIONS: '' } },
      )
      assert.ifError(child.error)
      assert.equal(child.status, 0, child.stderr)
      assertAclGuidance(child.stderr)
      assert.equal(child.stderr.match(/expose key files to other users/gu)?.length, 2)
      assert.equal(child.stderr.match(/may be readable by other users/gu)?.length, 3)
      assert.deepEqual((await readdir(dir)).sort(), ['exclusive', 'replacement'])
      for (const path of [join(dir, 'exclusive'), join(dir, 'replacement')]) {
        assert.deepEqual(await readFile(path), Buffer.alloc(32, 7))
        assert.equal((await stat(path)).mode & 0o777, 0o600)
      }
    })
  },
)

await test(
  'the WASM SDK opts in to ACL bypass only via its initialization options',
  { skip: process.platform !== 'darwin' || !hasNodePermissionModel },
  async () => {
    await withStorage(async (directory) => {
      await grantInheritedRead(directory)
      const child = storeWithNodePermissions(await realpath(directory), true, 0o000, true, true)
      assert.ifError(child.error)
      assert.equal(child.status, 0, child.stderr)
      assert.match(child.stderr, /may be readable by other users/u)
      assert.equal((await stat(join(directory, '.keys.wrap'))).mode & 0o777, 0o600)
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
    if (scenario.startsWith('interrupt')) {
      // Stop just after writing one byte, before publication or cleanup.
      fileHandle.writeFile = async function (bytes) {
        await this.write(bytes.subarray(0, 1))
        process.kill(process.pid, 'SIGKILL')
      }
    }
    if (scenario === 'interrupt-exclusive') {
      await host.writeFileIfAbsent(directory + '/missing-key', Buffer.alloc(32, 1), 0o600)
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
  for (const scenario of [
    'partial',
    'restrictive-umask',
    'interrupt',
    'interrupt-exclusive',
    'chmod',
  ]) {
    await withStorage(async (directory) => {
      const physical = join(directory, 'storage')
      const nested = join(physical, 'nested')
      const alias = join(directory, 'alias')
      await mkdir(nested, { recursive: true, mode: 0o755 })
      await symlink(nested, alias)
      const interrupted = scenario.startsWith('interrupt')
      if (interrupted && process.platform === 'darwin') {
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
      if (interrupted) {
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
      assert.equal(staging.length, interrupted ? 1 : 0)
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

await test(
  'readRegularFile reads a regular file and refuses links and special files without blocking',
  { ...unixOnly, timeout: 10_000 },
  async () => {
    await withStorage(async (directory) => {
      const host = createNodeHost(directory)
      const read = (path: string): Promise<Uint8Array> => {
        if (host.readRegularFile === undefined) {
          throw new Error('createNodeHost must implement readRegularFile')
        }
        return host.readRegularFile(path, 1024)
      }
      const regular = join(directory, 'regular')
      await writeFile(regular, 'bytes')
      await symlink(regular, join(directory, 'link'))
      await symlink(join(directory, 'missing'), join(directory, 'dangling'))
      await mkdir(join(directory, 'directory'))
      execFileSync('mkfifo', [join(directory, 'fifo')])

      assert.equal(Buffer.from(await read(regular)).toString('utf8'), 'bytes')
      await assert.rejects(read(join(directory, 'missing')), {
        name: 'HostFilesystemError',
        code: 'ENOENT',
      })
      // Issues #467/#471: a link (dangling or not) is never followed, and a
      // FIFO is refused instead of blocking the open until a writer appears.
      // A socket fails the open with ENXIO rather than as a link does.
      const server = createServer()
      await new Promise<void>((resolve) => {
        server.listen(join(directory, 'socket'), resolve)
      })
      try {
        for (const name of ['link', 'dangling', 'directory', 'fifo', 'socket']) {
          await assert.rejects(
            read(join(directory, name)),
            { name: 'HostFilesystemError', code: 'ELOOP' },
            name,
          )
        }
      } finally {
        await new Promise<void>((resolve) => {
          server.close(() => {
            resolve()
          })
        })
      }
    })
  },
)

await test(
  'readRegularFile refuses a file over the cap without reading it and returns the read buffer',
  unixOnly,
  async () => {
    await withStorage(async (directory) => {
      const host = createNodeHost(directory)
      const read = (path: string, maxBytes: number): Promise<Uint8Array> => {
        if (host.readRegularFile === undefined) {
          throw new Error('createNodeHost must implement readRegularFile')
        }
        return host.readRegularFile(path, maxBytes)
      }
      // A sparse 1 TiB file is refused from its size, before any of it is read.
      const sparse = join(directory, 'sparse')
      await writeFile(sparse, '')
      await truncate(sparse, 2 ** 40)
      await assert.rejects(read(sparse, 16 * 1024 * 1024), {
        name: 'HostFilesystemError',
        code: 'EFBIG',
      })
      const exact = join(directory, 'exact')
      await writeFile(exact, Buffer.alloc(32, 7))
      await assert.rejects(read(exact, 31), { name: 'HostFilesystemError', code: 'EFBIG' })
      // The buffer that was read is returned itself, not copied into another
      // array that would leave the original unzeroed.
      const bytes = await read(exact, 32)
      assert.ok(Buffer.isBuffer(bytes))
      assert.deepEqual(Buffer.from(bytes), Buffer.alloc(32, 7))
    })
  },
)

await test('checked reads wait for publication cleanup and refuse a leftover stage', async () => {
  await withStorage(async (dir) => {
    const host = createNodeHost(dir)
    const key = join(dir, '.keys.wrap')
    const stage = join(dir, '.interrupted-stage')
    const readRegular = host.readRegularFile?.bind(host)
    assert.ok(readRegular)
    await writeFile(stage, Buffer.alloc(32, 7))
    const reads = await withPublicationLock(dir, async () => {
      await link(stage, key)
      const regular = readRegular(key, 32)
      const following = host.readFile(key)
      const beforeCleanup = await Promise.race([
        regular.then(
          () => 'returned',
          () => 'refused',
        ),
        following.then(
          () => 'returned',
          () => 'refused',
        ),
        sleep(100, 'waiting'),
      ])
      await unlink(stage)
      return { regular, following, beforeCleanup }
    })
    assert.equal(reads.beforeCleanup, 'waiting')
    assert.deepEqual(Buffer.from(await reads.regular), Buffer.alloc(32, 7))
    assert.deepEqual(Buffer.from(await reads.following), Buffer.alloc(32, 7))

    // The writer disappeared before cleanup. Retrying cannot trust either name.
    await link(key, stage)
    const error = {
      name: 'HostFilesystemError',
      code: 'EMLINK',
      message:
        /\.keys\.wrap.*hard link.*outside the store.*(?:-samefile|fsutil hardlink list).*remove the extra/,
    }
    await assert.rejects(readRegular(key, 32), error)
    await assert.rejects(host.readFile(key), error)
    assert.equal((await stat(stage)).nlink, 2)
    await unlink(stage)
    assert.deepEqual(Buffer.from(await readRegular(key, 32)), Buffer.alloc(32, 7))
  })
})

await test('readBounded returns exactly the bytes read when reads come back short', async () => {
  const content = Buffer.from(Array.from({ length: 200 * 1024 + 7 }, (_, i) => (i * 31 + 7) % 251))
  let offset = 0
  let calls = 0
  // A source that returns at most 1000 bytes per read, fewer than asked.
  const source: BoundedReadSource = {
    read(buffer, at, length) {
      calls++
      const bytesRead = Math.min(length, 1000, content.byteLength - offset)
      content.copy(buffer, at, offset, offset + bytesRead)
      offset += bytesRead
      return Promise.resolve({ bytesRead })
    },
  }
  const read = await readBounded(source, 'short', 16 * 1024 * 1024, content.byteLength)
  assert.ok(calls > 1)
  assert.equal(Buffer.compare(read, content), 0)

  // A file that grew past the size `fstat` reported is still read whole
  // within the cap, and refused past it.
  offset = 0
  const grown = await readBounded(source, 'grown', 16 * 1024 * 1024, 10)
  assert.equal(Buffer.compare(grown, content), 0)
  offset = 0
  await assert.rejects(readBounded(source, 'capped', content.byteLength - 1, 10), {
    name: 'HostFilesystemError',
    code: 'EFBIG',
  })
})

await test('readRegularFile round-trips an entry larger than 64 KiB', async () => {
  await withStorage(async (directory) => {
    const host = createNodeHost(directory)
    if (host.readRegularFile === undefined) {
      throw new Error('createNodeHost must implement readRegularFile')
    }
    const content = Buffer.from(Array.from({ length: 300 * 1024 + 3 }, (_, i) => (i * 17) % 256))
    const path = join(directory, 'large')
    await writeFile(path, content)
    const read = await host.readRegularFile(path, 16 * 1024 * 1024)
    assert.equal(Buffer.compare(Buffer.from(read), content), 0)
  })
})
