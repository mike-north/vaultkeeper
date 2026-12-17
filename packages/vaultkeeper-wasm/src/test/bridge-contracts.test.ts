/**
 * Bridge-contract tests for issue #239 (Phase 0 bridge contracts):
 * `HostPlatform::exec` env/cwd options, `HostPlatform::http_fetch`,
 * `HostPlatform::prompt_approval`, and the `JsSecretBackend` scaffold.
 *
 * Uses node:test (not vitest) since this package compiles with plain tsc.
 */

/* eslint-disable @typescript-eslint/no-floating-promises -- node:test it() returns Promise but is not meant to be awaited inside describe() */

import { describe, it } from 'node:test'
import * as assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import {
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  unlink,
  stat,
  symlink,
  readlink,
  lstat,
  utimes,
  writeFile,
} from 'node:fs/promises'
import { homedir, tmpdir } from 'node:os'
import { join, sep } from 'node:path'
import { runInNewContext } from 'node:vm'
import { types } from 'node:util'
import { createNodeHost } from '../node-host.js'
import {
  mapWasmError,
  DecryptionError,
  FetchError,
  FilesystemError,
  NotCapableError,
  VaultError,
  AuthorizationDeniedError,
  LockingNotSupportedError,
} from '../errors.js'
import type { HostSecretBackend } from '../types.js'

/** Loose shape of a value thrown across the WASM boundary (see `../errors.ts`). */
interface BridgeErrorShape {
  vaultErrorCode: string
  message: string
}

function isBridgeErrorShape(value: unknown): value is BridgeErrorShape {
  if (typeof value !== 'object' || value === null) return false
  const record: Record<string, unknown> = { ...value }
  return typeof record.vaultErrorCode === 'string' && typeof record.message === 'string'
}

/**
 * Narrows `net.Server#address()`'s `string | AddressInfo | null` return to
 * `AddressInfo` without an `as` cast (forbidden repo-wide —
 * `consistent-type-assertions: never`).
 */
function assertAddressInfo(value: string | AddressInfo | null): asserts value is AddressInfo {
  assert.ok(
    typeof value === 'object' && value !== null,
    'expected server.address() to return AddressInfo, not a string or null (pipe/UNIX socket?)',
  )
}

/** The `{ status, headers, body }` shape `__testHttpFetch` resolves with. */
interface DiagnosticHttpResponse {
  status: number
  headers: Record<string, string>
  body: Uint8Array
}

/** The `{ stdout, stderr, exitCode }` shape `__testExec` resolves with. */
interface DiagnosticExecOutput {
  stdout: Uint8Array
  stderr: Uint8Array
  exitCode: number
}

/** Narrows `__testHttpFetch`'s `unknown` result without an `as` cast. */
function assertDiagnosticHttpResponse(value: unknown): asserts value is DiagnosticHttpResponse {
  assert.ok(
    typeof value === 'object' && value !== null,
    '__testHttpFetch must resolve to an object',
  )
  const record: Record<string, unknown> = { ...value }
  assert.ok(typeof record.status === 'number', 'response.status must be a number')
  assert.ok(
    typeof record.headers === 'object' && record.headers !== null,
    'response.headers must be an object',
  )
  assert.ok(record.body instanceof Uint8Array, 'response.body must be a Uint8Array')
}

/** Narrows `__testExec`'s `unknown` result without an `as` cast. */
function assertDiagnosticExecOutput(value: unknown): asserts value is DiagnosticExecOutput {
  assert.ok(typeof value === 'object' && value !== null, '__testExec must resolve to an object')
  const record: Record<string, unknown> = { ...value }
  assert.ok(record.stdout instanceof Uint8Array, 'result.stdout must be a Uint8Array')
  assert.ok(record.stderr instanceof Uint8Array, 'result.stderr must be a Uint8Array')
  assert.ok(typeof record.exitCode === 'number', 'result.exitCode must be a number')
}

/**
 * The minimal host shape `JsHostPlatform::new` requires (`platform()`,
 * `configDir()`), plus whichever bridge method under test. Diagnostic-only
 * exports (`__testHttpFetch`, `__testPromptApproval`,
 * `__testJsSecretBackend*`) construct the real Rust-side bridge the same way
 * a genuine `WasmVaultKeeper` host is constructed, so every mock here must
 * satisfy this base contract even though the diagnostic export under test
 * only exercises one method of it.
 */
interface MinimalHost {
  platform(): string
  configDir(): string
}

function baseHost(): MinimalHost {
  return {
    platform: () => 'linux',
    configDir: () => '/tmp/vk-bridge-test',
  }
}

interface DiagnosticBindings {
  __testExec: (host: unknown, cmd: string, args: string[]) => Promise<unknown>
  __testHttpFetch: (host: unknown, request: unknown) => Promise<unknown>
  __testPromptApproval: (host: unknown, action: string, detail: string) => Promise<boolean>
  __testJsSecretBackendMeta: (host: unknown) => unknown
  __testJsSecretBackendIsAvailable: (host: unknown) => Promise<boolean>
  __testJsSecretBackendStore: (host: unknown, id: string, secret: string) => Promise<void>
  __testJsSecretBackendRetrieve: (host: unknown, id: string) => Promise<string>
  __testJsSecretBackendDelete: (host: unknown, id: string) => Promise<void>
  __testJsSecretBackendExists: (host: unknown, id: string) => Promise<boolean>
  __testJsSecretBackendList: (host: unknown) => Promise<string[]>
  __testYubikeyList: (host: unknown) => Promise<string[]>
}

async function loadDiagnosticBindings(): Promise<DiagnosticBindings> {
  // Diagnostic-only exports, deliberately not re-exported from ../index.ts —
  // imported directly from the raw wasm-bindgen glue, mirroring
  // error-parity.test.ts.
  return import('../../wasm/vaultkeeper_wasm.js')
}

/**
 * Run `fn` with the machine-default config directory derived from `home`
 * (and no config override), restoring the environment and removing a
 * non-empty `home` afterwards.
 */
async function withHomeEnv(home: string, fn: (home: string) => Promise<void>): Promise<void> {
  const names = ['HOME', 'USERPROFILE', 'APPDATA', 'VAULTKEEPER_CONFIG_DIR'] as const
  const previous = names.map((name) => [name, process.env[name]] as const)
  process.env.HOME = home
  process.env.USERPROFILE = home
  if (home === '') delete process.env.APPDATA
  else process.env.APPDATA = join(home, '.config')
  delete process.env.VAULTKEEPER_CONFIG_DIR
  try {
    await fn(home)
  } finally {
    for (const [name, value] of previous) {
      if (value === undefined) Reflect.deleteProperty(process.env, name)
      else process.env[name] = value
    }
    if (home !== '') await rm(home, { recursive: true, force: true })
  }
}

describe('JsHostPlatform legacy file-store capability contract', () => {
  it('omits the real-home legacy store for an isolated config directory', () => {
    const host = createNodeHost('/tmp/vk-isolated-config')

    assert.ok(host.legacyFileStoreDir === undefined)
  })

  it('does not grant legacy access when lexical normalization only looks like the default', () => {
    const deceptiveOverride = `${join(homedir(), 'outside-link')}${sep}..${sep}.config${sep}vaultkeeper`
    const host = createNodeHost(deceptiveOverride)

    assert.ok(host.legacyFileStoreDir === undefined)
  })

  it('rejects a legacy store without filesystem alias resolution', async () => {
    const bindings = await loadDiagnosticBindings()
    const host = {
      ...baseHost(),
      legacyFileStoreDir: () => '/tmp/vk-legacy-file-store',
      httpFetch: () => Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() }),
    }

    await assert.rejects(
      () =>
        bindings.__testHttpFetch(host, {
          method: 'GET',
          url: 'https://example.test/',
          headers: {},
        }),
      /legacyFileStoreDir requires canonicalizePath/,
    )
  })

  it('defines the default host legacy store non-enumerably, still visible to the bridge', async () => {
    await withHomeEnv(await mkdtemp(join(tmpdir(), 'vk-bridge-home-')), async (home) => {
      const host = createNodeHost()
      const stubFetch = () => Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() })
      Object.assign(host, { httpFetch: stubFetch })

      assert.equal(host.legacyFileStoreDir?.(), join(home, '.vaultkeeper', 'file'))
      assert.ok(!Object.keys(host).includes('legacyFileStoreDir'))
      // A spread with a custom directory does not inherit the capability.
      const spread = { ...host, configDir: () => join(home, 'custom') }
      assert.ok(!('legacyFileStoreDir' in spread))

      // wasm-bindgen's property lookup still sees the non-enumerable method:
      // without canonicalizePath the capability pair is rejected.
      const bindings = await loadDiagnosticBindings()
      Reflect.deleteProperty(host, 'canonicalizePath')
      const request = { method: 'GET', url: 'https://example.test/', headers: {} }
      await assert.rejects(
        () => bindings.__testHttpFetch(host, request),
        /legacyFileStoreDir requires canonicalizePath/,
      )
      await bindings.__testHttpFetch({ ...host }, request)
    })
  })

  // Windows `os.homedir()` falls back to the profile when USERPROFILE is empty.
  it(
    'grants no legacy store when the home directory is empty',
    { skip: process.platform === 'win32' },
    async () => {
      await withHomeEnv('', async () => {
        const host = createNodeHost()
        assert.ok(host.legacyFileStoreDir === undefined)
        // Constructing the bridge over the default host must not fail.
        const bindings = await loadDiagnosticBindings()
        Object.assign(host, {
          httpFetch: () => Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() }),
        })
        await bindings.__testHttpFetch(host, {
          method: 'GET',
          url: 'https://example.test/',
          headers: {},
        })
      })
    },
  )

  it(
    'treats a missing config dir under a symlinked parent of the default as the default',
    { skip: process.platform === 'win32' },
    async () => {
      await withHomeEnv(await mkdtemp(join(tmpdir(), 'vk-bridge-home-')), async (home) => {
        // `~/.config` -> `~/cfg`; the config directory itself does not exist yet.
        await mkdir(join(home, 'cfg'))
        await symlink(join(home, 'cfg'), join(home, '.config'))

        const viaAlias = createNodeHost(join(home, 'cfg', 'vaultkeeper'))
        assert.equal(viaAlias.legacyFileStoreDir?.(), join(home, '.vaultkeeper', 'file'))
        const dotted = `${join(home, 'cfg', 'missing')}${sep}..${sep}vaultkeeper`
        assert.ok(createNodeHost(dotted).legacyFileStoreDir === undefined)
      })
    },
  )

  for (const legacyDir of ['', 'relative/vk-legacy-file-store']) {
    it(`fails closed when legacyFileStoreDir() returns ${JSON.stringify(legacyDir)}`, async () => {
      const bindings = await loadDiagnosticBindings()
      const host = {
        ...baseHost(),
        legacyFileStoreDir: () => legacyDir,
        canonicalizePath: (path: string) => Promise.resolve(path),
        httpFetch: () => Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() }),
      }

      await assert.rejects(
        () =>
          bindings.__testHttpFetch(host, {
            method: 'GET',
            url: 'https://example.test/',
            headers: {},
          }),
        /legacyFileStoreDir\(\) must return a non-empty absolute path/,
      )
    })
  }
})

// ---------------------------------------------------------------------------
// Strict record listing: Node host semantics and the bridge's feature probe
// ---------------------------------------------------------------------------

describe('createNodeHost().listDirForLowercaseLookup', () => {
  it(
    'keeps regular files and unresolvable candidates, never directories or dangling links',
    { skip: process.platform === 'win32' },
    async () => {
      const dir = await mkdtemp(join(tmpdir(), 'vk-list-'))
      try {
        await mkdir(join(dir, '616c706861.enc'))
        await writeFile(join(dir, '62657461.enc'), 'entry')
        await symlink('missing', join(dir, '63.enc'))
        await symlink('a'.repeat(300), join(dir, '64.enc'))
        await symlink('a'.repeat(300), join(dir, 'metadata.json'))
        const host = createNodeHost(dir)
        const listed = await host.listDirForLowercaseLookup?.(dir, (name) => name.endsWith('.enc'))
        assert.deepEqual(listed?.sort(), ['62657461.enc', '64.enc'])
      } finally {
        await rm(dir, { recursive: true, force: true })
      }
    },
  )

  it('distinguishes a missing directory from an unreadable inventory', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'vk-list-'))
    try {
      const host = createNodeHost(dir)
      assert.deepEqual(await host.listDirForLowercaseLookup?.(join(dir, 'missing'), () => true), [])
      const file = join(dir, 'file')
      await writeFile(file, 'not a directory')
      await assert.rejects(
        host.listDirForLowercaseLookup?.(file, () => true) ?? Promise.resolve(),
        { code: 'ENOTDIR' },
      )
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })
})

describe('__testYubikeyList — strict listing feature probe', () => {
  it('lists records through a host that implements strict listing', async () => {
    const bindings = await loadDiagnosticBindings()
    const dir = await mkdtemp(join(tmpdir(), 'vk-list-'))
    try {
      await mkdir(join(dir, 'yubikey'))
      await writeFile(join(dir, 'yubikey', '616c706861.enc'), '2:aXY=:dGFn:Y2lwaGVydGV4dA==')
      assert.deepEqual(await bindings.__testYubikeyList(createNodeHost(dir)), ['alpha'])
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('fails closed for a host without listDirForLowercaseLookup', async () => {
    const bindings = await loadDiagnosticBindings()
    let ordinaryListings = 0
    const host = {
      ...baseHost(),
      // An older host that reports an unreadable directory as empty.
      listDir: () => {
        ordinaryListings++
        return Promise.resolve([])
      },
    }
    const error: unknown = await bindings.__testYubikeyList(host).catch((e: unknown) => e)
    assert.ok(isBridgeErrorShape(error))
    const mapped = mapWasmError(error)
    assert.ok(mapped instanceof FilesystemError)
    assert.equal(mapped.code, 'ENOTSUP')
    assert.equal(ordinaryListings, 0)
  })
})

// ---------------------------------------------------------------------------
// AC1: exec gains { stdin?, env?, cwd? } options
// ---------------------------------------------------------------------------

describe('createNodeHost().exec — env/cwd options (issue #239 AC1)', () => {
  it('omitting options preserves pre-#239 behavior (no stdin, inherited env/cwd)', async () => {
    const host = createNodeHost('/tmp/vk-bridge-test-configdir')
    const result = await host.exec('node', ['-e', 'process.stdout.write("hello")'])
    assert.equal(result.exitCode, 0)
    assert.equal(Buffer.from(result.stdout).toString(), 'hello')
  })

  it('env is merged on top of the inherited environment, not a replacement', async () => {
    const host = createNodeHost('/tmp/vk-bridge-test-configdir')
    const result = await host.exec(
      'node',
      ['-e', 'process.stdout.write(process.env.VK_BRIDGE_TEST_VAR ?? "")'],
      { env: { VK_BRIDGE_TEST_VAR: 'issue-239' } },
    )
    assert.equal(result.exitCode, 0)
    assert.equal(Buffer.from(result.stdout).toString(), 'issue-239')
    // The inherited PATH must still be present — env is additive, not a wholesale replacement.
    const pathCheck = await host.exec(
      'node',
      ['-e', 'process.stdout.write(process.env.PATH ?? "")'],
      {
        env: { VK_BRIDGE_TEST_VAR: 'issue-239' },
      },
    )
    assert.ok(Buffer.from(pathCheck.stdout).toString().length > 0, 'PATH must still be inherited')
  })

  it('cwd changes the child process working directory', async () => {
    const host = createNodeHost('/tmp/vk-bridge-test-configdir')
    const result = await host.exec('node', ['-e', 'process.stdout.write(process.cwd())'], {
      cwd: '/tmp',
    })
    assert.equal(result.exitCode, 0)
    // Resolve symlinks (macOS /tmp -> /private/tmp) rather than assert exact equality.
    const { realpathSync } = await import('node:fs')
    assert.equal(realpathSync(Buffer.from(result.stdout).toString()), realpathSync('/tmp'))
  })

  it('stdin still works when passed inside the options object', async () => {
    const host = createNodeHost('/tmp/vk-bridge-test-configdir')
    const result = await host.exec(
      'node',
      ['-e', 'process.stdin.on("data", (d) => process.stdout.write(d))'],
      { stdin: new TextEncoder().encode('piped-in') },
    )
    assert.equal(result.exitCode, 0)
    assert.equal(Buffer.from(result.stdout).toString(), 'piped-in')
  })
})

describe('__testExec — rejects malformed exec() result shapes', () => {
  async function expectExecError(result: unknown): Promise<void> {
    const bindings = await loadDiagnosticBindings()
    const host = { ...baseHost(), exec: () => Promise.resolve(result) }
    await assert.rejects(
      () => bindings.__testExec(host, 'node', []),
      (thrown: unknown) => {
        assert.ok(isBridgeErrorShape(thrown))
        const err = mapWasmError(thrown)
        assert.ok(err instanceof VaultError, `expected VaultError, got ${err.constructor.name}`)
        return true
      },
    )
  }

  it('rejects a missing stdout instead of silently producing empty output', async () => {
    await expectExecError({ stderr: new Uint8Array(), exitCode: 0 })
  })

  it('rejects an undefined stdout instead of silently producing empty output', async () => {
    await expectExecError({ stdout: undefined, stderr: new Uint8Array(), exitCode: 0 })
  })

  it('rejects a non-Uint8Array stdout (e.g. a plain number) instead of coercing it', async () => {
    await expectExecError({ stdout: 4, stderr: new Uint8Array(), exitCode: 0 })
  })

  it('rejects a non-Uint8Array stderr (e.g. a plain string) instead of coercing it', async () => {
    await expectExecError({ stdout: new Uint8Array(), stderr: 'not-bytes', exitCode: 0 })
  })

  it('still accepts a well-formed result (control case)', async () => {
    const bindings = await loadDiagnosticBindings()
    const host = {
      ...baseHost(),
      exec: () =>
        Promise.resolve({
          stdout: new Uint8Array([1, 2, 3]),
          stderr: new Uint8Array([4, 5]),
          exitCode: 0,
        }),
    }
    const result = await bindings.__testExec(host, 'node', [])
    assertDiagnosticExecOutput(result)
    assert.deepEqual([...result.stdout], [1, 2, 3])
    assert.deepEqual([...result.stderr], [4, 5])
    assert.equal(result.exitCode, 0)
  })
})

// ---------------------------------------------------------------------------
// AC2: http_fetch primitive
// ---------------------------------------------------------------------------

describe('createNodeHost().httpFetch (issue #239 AC2)', () => {
  it('round-trips a real HTTP request through the global fetch bridge', async () => {
    const server = createServer((req, res) => {
      res.setHeader('x-test-header', 'yes')
      res.statusCode = 201
      res.end(`method=${req.method ?? ''}`)
    })
    await new Promise<void>((resolve) => server.listen(0, resolve))
    const address = server.address()
    assertAddressInfo(address)
    const { port } = address

    try {
      const host = createNodeHost('/tmp/vk-bridge-test-configdir')
      const response = await host.httpFetch({
        method: 'POST',
        url: `http://127.0.0.1:${String(port)}/`,
        headers: {},
      })
      assert.equal(response.status, 201)
      assert.equal(response.headers['x-test-header'], 'yes')
      assert.equal(Buffer.from(response.body).toString(), 'method=POST')
    } finally {
      server.close()
    }
  })

  it('sends the request body', async () => {
    const chunks: Buffer[] = []
    const server = createServer((req, res) => {
      req.on('data', (chunk: Buffer) => chunks.push(chunk))
      req.on('end', () => {
        res.end('ok')
      })
    })
    await new Promise<void>((resolve) => server.listen(0, resolve))
    const address = server.address()
    assertAddressInfo(address)
    const { port } = address

    try {
      const host = createNodeHost('/tmp/vk-bridge-test-configdir')
      await host.httpFetch({
        method: 'PUT',
        url: `http://127.0.0.1:${String(port)}/`,
        headers: {},
        body: new TextEncoder().encode('request-body'),
      })
      assert.equal(Buffer.concat(chunks).toString(), 'request-body')
    } finally {
      server.close()
    }
  })
})

describe('__testHttpFetch — JsHostPlatform::http_fetch bridge (issue #239 AC2)', () => {
  it('forwards the request and parses a well-formed response', async () => {
    const bindings = await loadDiagnosticBindings()
    const host = {
      ...baseHost(),
      httpFetch: (request: { method: string; url: string; headers: Record<string, string> }) =>
        Promise.resolve({
          status: 200,
          headers: { 'x-echo-method': request.method },
          body: new TextEncoder().encode(`echo:${request.url}`),
        }),
    }
    const result = await bindings.__testHttpFetch(host, {
      method: 'GET',
      url: 'https://example.test/resource',
      headers: {},
    })
    assertDiagnosticHttpResponse(result)
    const response = result
    assert.equal(response.status, 200)
    assert.equal(response.headers['x-echo-method'], 'GET')
    assert.equal(Buffer.from(response.body).toString(), 'echo:https://example.test/resource')
  })

  it('a rejecting httpFetch surfaces as a typed FetchError carrying the request url', async () => {
    const bindings = await loadDiagnosticBindings()
    const host = {
      ...baseHost(),
      httpFetch: () => Promise.reject(new Error('network unreachable')),
    }
    await assert.rejects(
      () =>
        bindings.__testHttpFetch(host, {
          method: 'GET',
          url: 'https://example.test/x',
          headers: {},
        }),
      (thrown: unknown) => {
        assert.ok(isBridgeErrorShape(thrown))
        const err = mapWasmError(thrown)
        assert.ok(err instanceof FetchError, `expected FetchError, got ${err.constructor.name}`)
        assert.equal(err.url, 'https://example.test/x')
        return true
      },
    )
  })

  it('a host missing httpFetch entirely surfaces a FetchError (never a silent success)', async () => {
    const bindings = await loadDiagnosticBindings()
    const host = baseHost() // no httpFetch method at all
    await assert.rejects(() =>
      bindings.__testHttpFetch(host, { method: 'GET', url: 'https://example.test/x', headers: {} }),
    )
  })
})

/**
 * Regression tests for a code-review finding on this PR:
 * `js_result_to_http_response` (crates/vaultkeeper-wasm/src/wasm_impl.rs)
 * originally accepted malformed `httpFetch()` results — `status` was cast
 * directly to `u16` (silently truncating/wrapping out-of-range or fractional
 * values), a missing/non-object `headers` silently became an empty list, and
 * a non-`Uint8Array` `body` was constructed blind (risking a JS-side throw or
 * a misleading coercion). Each case here must now reject with a typed
 * `FetchError` rather than silently producing a misleading `HttpResponse`.
 */
describe('__testHttpFetch — rejects malformed httpFetch() result shapes', () => {
  async function expectFetchError(response: unknown): Promise<void> {
    const bindings = await loadDiagnosticBindings()
    const host = { ...baseHost(), httpFetch: () => Promise.resolve(response) }
    await assert.rejects(
      () =>
        bindings.__testHttpFetch(host, {
          method: 'GET',
          url: 'https://example.test/x',
          headers: {},
        }),
      (thrown: unknown) => {
        assert.ok(isBridgeErrorShape(thrown))
        const err = mapWasmError(thrown)
        assert.ok(err instanceof FetchError, `expected FetchError, got ${err.constructor.name}`)
        return true
      },
    )
  }

  it('rejects a negative status instead of wrapping it into an in-range u16', async () => {
    await expectFetchError({ status: -1, headers: {}, body: new Uint8Array() })
  })

  it('rejects a status above u16::MAX instead of truncating it', async () => {
    await expectFetchError({ status: 70000, headers: {}, body: new Uint8Array() })
  })

  it('rejects a fractional status', async () => {
    await expectFetchError({ status: 200.5, headers: {}, body: new Uint8Array() })
  })

  it('rejects a missing headers field instead of defaulting to an empty list', async () => {
    await expectFetchError({ status: 200, body: new Uint8Array() })
  })

  it('rejects a non-object headers field (e.g. a string)', async () => {
    await expectFetchError({ status: 200, headers: 'not-an-object', body: new Uint8Array() })
  })

  it('rejects a headers object with a non-string value', async () => {
    await expectFetchError({ status: 200, headers: { 'x-count': 5 }, body: new Uint8Array() })
  })

  it('rejects a missing body field instead of coercing it to an empty array', async () => {
    await expectFetchError({ status: 200, headers: {} })
  })

  it('rejects a non-Uint8Array body (e.g. a plain string)', async () => {
    await expectFetchError({ status: 200, headers: {}, body: 'not-bytes' })
  })

  it('still accepts a well-formed result (control case)', async () => {
    const bindings = await loadDiagnosticBindings()
    const host = {
      ...baseHost(),
      httpFetch: () =>
        Promise.resolve({
          status: 200,
          headers: { 'x-ok': 'yes' },
          body: new Uint8Array([1, 2, 3]),
        }),
    }
    const result = await bindings.__testHttpFetch(host, {
      method: 'GET',
      url: 'https://example.test/x',
      headers: {},
    })
    assertDiagnosticHttpResponse(result)
    assert.equal(result.status, 200)
    assert.equal(result.headers['x-ok'], 'yes')
    assert.deepEqual([...result.body], [1, 2, 3])
  })
})

// ---------------------------------------------------------------------------
// AC3: prompt_approval — optional, fails closed
// ---------------------------------------------------------------------------

describe('__testPromptApproval — optional host capability, fail-closed (issue #239 AC3)', () => {
  it('a host without promptApproval fails closed (false), not an error', async () => {
    const bindings = await loadDiagnosticBindings()
    const host = baseHost() // no promptApproval
    const approved = await bindings.__testPromptApproval(
      host,
      'delegated-fetch',
      'GET https://example.test',
    )
    assert.equal(approved, false)
  })

  it('a host that implements promptApproval and approves returns true', async () => {
    const bindings = await loadDiagnosticBindings()
    const host = {
      ...baseHost(),
      promptApproval: (context: { action: string; detail: string }) => {
        assert.equal(context.action, 'delegated-fetch')
        assert.equal(context.detail, 'GET https://example.test')
        return Promise.resolve(true)
      },
    }
    const approved = await bindings.__testPromptApproval(
      host,
      'delegated-fetch',
      'GET https://example.test',
    )
    assert.equal(approved, true)
  })

  it('a host that implements promptApproval and declines returns false', async () => {
    const bindings = await loadDiagnosticBindings()
    const host = { ...baseHost(), promptApproval: () => Promise.resolve(false) }
    const approved = await bindings.__testPromptApproval(host, 'delegated-fetch', 'detail')
    assert.equal(approved, false)
  })
})

// ---------------------------------------------------------------------------
// AC5: JsSecretBackend scaffold
// ---------------------------------------------------------------------------

/** An in-memory `HostSecretBackend` mock (see `../types.ts`). */
function createMockSecretBackend(options?: { withList?: boolean }): {
  type: string
  displayName: string
  isAvailable: () => Promise<boolean>
  store: (id: string, secret: Uint8Array) => Promise<void>
  retrieve: (id: string) => Promise<Uint8Array>
  delete: (id: string) => Promise<void>
  exists: (id: string) => Promise<boolean>
  list?: () => Promise<string[]>
} {
  const store = new Map<string, Uint8Array>()
  const backend = {
    type: 'mock-backend',
    displayName: 'Mock Backend',
    isAvailable: () => Promise.resolve(true),
    store: (id: string, secret: Uint8Array) => {
      store.set(id, secret)
      return Promise.resolve()
    },
    retrieve: (id: string) => {
      const value = store.get(id)
      if (value === undefined) return Promise.reject(new Error(`not found: ${id}`))
      return Promise.resolve(value)
    },
    delete: (id: string) => {
      store.delete(id)
      return Promise.resolve()
    },
    exists: (id: string) => Promise.resolve(store.has(id)),
  }
  if (options?.withList !== false) {
    return { ...backend, list: () => Promise.resolve([...store.keys()]) }
  }
  return backend
}

describe('JsSecretBackend scaffold — store/retrieve/delete/exists/list (issue #239 AC5)', () => {
  it('reads type/displayName once at construction', async () => {
    const bindings = await loadDiagnosticBindings()
    const meta = bindings.__testJsSecretBackendMeta(createMockSecretBackend())
    assert.deepEqual(meta, { type: 'mock-backend', displayName: 'Mock Backend' })
  })

  it('isAvailable() reflects the JS mock', async () => {
    const bindings = await loadDiagnosticBindings()
    const available = await bindings.__testJsSecretBackendIsAvailable(createMockSecretBackend())
    assert.equal(available, true)
  })

  it('store/retrieve/exists/delete round-trip a secret through Uint8Array at the boundary', async () => {
    const bindings = await loadDiagnosticBindings()
    const backend = createMockSecretBackend()
    await bindings.__testJsSecretBackendStore(backend, 'my-id', 'my-secret-value')
    assert.equal(await bindings.__testJsSecretBackendExists(backend, 'my-id'), true)
    assert.equal(await bindings.__testJsSecretBackendRetrieve(backend, 'my-id'), 'my-secret-value')
    await bindings.__testJsSecretBackendDelete(backend, 'my-id')
    assert.equal(await bindings.__testJsSecretBackendExists(backend, 'my-id'), false)
  })

  it('list() returns every stored id when the mock implements list()', async () => {
    const bindings = await loadDiagnosticBindings()
    const backend = createMockSecretBackend()
    await bindings.__testJsSecretBackendStore(backend, 'a', 'va')
    await bindings.__testJsSecretBackendStore(backend, 'b', 'vb')
    const ids = await bindings.__testJsSecretBackendList(backend)
    assert.deepEqual([...ids].sort(), ['a', 'b'])
  })

  it('refuses binary host values when the diagnostic export must return text', async () => {
    const bindings = await loadDiagnosticBindings()
    const backend = {
      ...createMockSecretBackend(),
      retrieve: () => Promise.resolve(new Uint8Array([0xff])),
    }
    await assert.rejects(() => bindings.__testJsSecretBackendRetrieve(backend, 'binary'), {
      vaultErrorCode: 'vault-error',
      message: /Cannot return secret as text.*requires UTF-8.*Use a UTF-8 secret/,
    })
  })

  it('list() rejects with a typed NotCapableError when the mock omits list()', async () => {
    const bindings = await loadDiagnosticBindings()
    const backend = createMockSecretBackend({ withList: false })
    await assert.rejects(
      () => bindings.__testJsSecretBackendList(backend),
      (thrown: unknown) => {
        assert.ok(isBridgeErrorShape(thrown))
        const err = mapWasmError(thrown)
        assert.ok(
          err instanceof NotCapableError,
          `expected NotCapableError, got ${err.constructor.name}`,
        )
        assert.equal(err.backendType, 'mock-backend')
        assert.equal(err.capability, 'list')
        return true
      },
    )
  })

  it('retrieve() of a missing id propagates the JS rejection as an error', async () => {
    const bindings = await loadDiagnosticBindings()
    const backend = createMockSecretBackend()
    await assert.rejects(() => bindings.__testJsSecretBackendRetrieve(backend, 'does-not-exist'))
  })
})

/**
 * Regression tests for code-review findings on this PR: `JsSecretBackend`
 * (crates/vaultkeeper-wasm/src/wasm_impl.rs) originally coerced host-callback
 * results too leniently — `retrieve()` handed a possibly non-`Uint8Array`
 * result blind to `Uint8Array::new`, `exists()` defaulted any non-boolean
 * result to `false` via `unwrap_or`, and `list()` handed a possibly
 * non-array result blind to `js_sys::Array::from` and silently dropped
 * non-string entries. Each of these host-contract violations must now
 * surface as an error rather than silently producing misleading data (or
 * crashing on an uncaught JS exception).
 */
describe('JsSecretBackend scaffold — rejects malformed host-callback results', () => {
  function baseSecretBackendFields(): { type: string; displayName: string } {
    return { type: 'malformed-backend', displayName: 'Malformed Backend' }
  }

  it('retrieve() rejects a non-Uint8Array result instead of coercing it', async () => {
    const bindings = await loadDiagnosticBindings()
    const backend: HostSecretBackend = {
      ...baseSecretBackendFields(),
      isAvailable: () => Promise.resolve(true),
      store: () => Promise.resolve(),
      // @ts-expect-error -- deliberately violating the HostSecretBackend contract to test the Rust-side guard
      retrieve: () => Promise.resolve('not-a-uint8array'),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(true),
    }
    await assert.rejects(() => bindings.__testJsSecretBackendRetrieve(backend, 'id'))
  })

  it('exists() rejects a non-boolean result instead of defaulting to false', async () => {
    const bindings = await loadDiagnosticBindings()
    const backend: HostSecretBackend = {
      ...baseSecretBackendFields(),
      isAvailable: () => Promise.resolve(true),
      store: () => Promise.resolve(),
      retrieve: () => Promise.resolve(new Uint8Array()),
      delete: () => Promise.resolve(),
      // @ts-expect-error -- deliberately violating the HostSecretBackend contract to test the Rust-side guard
      exists: () => Promise.resolve('true'),
    }
    await assert.rejects(() => bindings.__testJsSecretBackendExists(backend, 'id'))
  })

  it('list() rejects a non-array result instead of throwing or silently returning []', async () => {
    const bindings = await loadDiagnosticBindings()
    const backend: HostSecretBackend = {
      ...baseSecretBackendFields(),
      isAvailable: () => Promise.resolve(true),
      store: () => Promise.resolve(),
      retrieve: () => Promise.resolve(new Uint8Array()),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(true),
      // @ts-expect-error -- deliberately violating the HostSecretBackend contract to test the Rust-side guard
      list: () => Promise.resolve(42),
    }
    await assert.rejects(() => bindings.__testJsSecretBackendList(backend))
  })

  it('list() rejects an array containing a non-string entry instead of silently dropping it', async () => {
    const bindings = await loadDiagnosticBindings()
    const backend: HostSecretBackend = {
      ...baseSecretBackendFields(),
      isAvailable: () => Promise.resolve(true),
      store: () => Promise.resolve(),
      retrieve: () => Promise.resolve(new Uint8Array()),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(true),
      // @ts-expect-error -- deliberately violating the HostSecretBackend contract (list() must resolve string[]) to test the Rust-side guard
      list: () => Promise.resolve(['good-id', 42, 'other-good-id']),
    }
    await assert.rejects(() => bindings.__testJsSecretBackendList(backend))
  })
})

describe('__testHttpFetch — rejects a malformed request.body (js_value_to_http_request)', () => {
  it('rejects a non-Uint8Array request.body instead of coercing it', async () => {
    const bindings = await loadDiagnosticBindings()
    const host = {
      ...baseHost(),
      httpFetch: () => Promise.reject(new Error('should not be called')),
    }
    await assert.rejects(() =>
      bindings.__testHttpFetch(host, {
        method: 'GET',
        url: 'https://example.test/x',
        headers: {},
        body: 'not-bytes',
      }),
    )
  })
})

// ---------------------------------------------------------------------------
// issue #241 group B: handle-based entry points reject a malformed
// `handleId` before allocating/looking it up.
// ---------------------------------------------------------------------------

/** The subset of `WasmVaultKeeper`'s handle-based entry points under test. */
interface HandleEntryPoints {
  resolveSecretClaims: (handleId: string) => unknown
  releaseHandle: (handleId: string) => boolean
}

interface HandleBindings {
  createVaultKeeper: (host: unknown, options: unknown) => Promise<HandleEntryPoints>
}

async function loadHandleBindings(): Promise<HandleBindings> {
  return import('../../wasm/vaultkeeper_wasm.js')
}

async function withTempConfigDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), 'vk-wasm-handle-shape-test-'))
  try {
    await fn(dir)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

describe('WasmVaultKeeper handle-based entry points reject a malformed handleId (issue #241 group B)', () => {
  // A real HandleId is always the canonical 36-character hyphenated string
  // form of a UUID v4 (crates/vaultkeeper-core/src/identity/handles.rs).
  // Neither of these could ever be one.
  const overLong = 'x'.repeat(10_000)
  const wrongShape = 'not-a-uuid-at-all'

  for (const malformed of [overLong, wrongShape]) {
    const label = malformed === overLong ? 'an over-long string' : 'a wrong-shape string'

    it(`resolveSecretClaims() rejects ${label} with a typed AuthorizationDeniedError`, async () => {
      await withTempConfigDir(async (dir) => {
        const bindings = await loadHandleBindings()
        const host = createNodeHost(dir)
        const vault = await bindings.createVaultKeeper(host, { skipDoctor: true })
        assert.throws(
          () => vault.resolveSecretClaims(malformed),
          (err: unknown) => mapWasmError(err) instanceof AuthorizationDeniedError,
        )
      })
    })

    it(`releaseHandle() rejects ${label} with a typed AuthorizationDeniedError`, async () => {
      await withTempConfigDir(async (dir) => {
        const bindings = await loadHandleBindings()
        const host = createNodeHost(dir)
        const vault = await bindings.createVaultKeeper(host, { skipDoctor: true })
        assert.throws(
          () => vault.releaseHandle(malformed),
          (err: unknown) => mapWasmError(err) instanceof AuthorizationDeniedError,
        )
      })
    })
  }
})

describe('persistent keys on the WASM host bridge', () => {
  it('preserves a dangling state symlink without creating a wrapping key', async () => {
    if (process.platform === 'win32') return
    await withTempConfigDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const state = join(dir, 'keys.enc')
      await symlink('missing-target', state)
      await assert.rejects(createVaultKeeper(createNodeHost(dir), { skipDoctor: true }))
      assert.equal(await readlink(state), 'missing-target')
      await assert.rejects(lstat(join(dir, '.keys.wrap')), { code: 'ENOENT' })
    })
  })

  it('reopens when a custom publisher copies borrowed content', async () => {
    await withTempConfigDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const host = createNodeHost(dir)
      const files = new Map<string, Uint8Array>()
      const custom = {
        ...host,
        publishFileIfAbsent(path: string, content: Uint8Array): Promise<boolean> {
          if (files.has(path)) return Promise.resolve(false)
          files.set(path, Uint8Array.from(content))
          return Promise.resolve(true)
        },
        async readFile(path: string): Promise<Uint8Array> {
          const bytes = files.get(path)
          return bytes === undefined ? host.readFile(path) : Uint8Array.from(bytes)
        },
      }
      const first = await createVaultKeeper(custom, { skipDoctor: true })
      first.free()
      const reopened = await createVaultKeeper(custom, { skipDoctor: true })
      reopened.free()
      assert.ok(files.has(join(dir, '.keys.wrap')))
      assert.ok(files.has(join(dir, 'keys.enc')))
    })
  })
  it('keeps a LockingNotSupportedError from a custom publisher typed', async () => {
    await withTempConfigDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const host = createNodeHost(dir)
      const custom = {
        ...host,
        publishFileIfAbsent(): Promise<boolean> {
          return Promise.reject(new LockingNotSupportedError('no create-if-absent here'))
        },
      }
      await assert.rejects(
        createVaultKeeper(custom, { skipDoctor: true }),
        (error: unknown) => mapWasmError(error) instanceof LockingNotSupportedError,
      )
      await assert.rejects(lstat(join(dir, '.keys.wrap')), { code: 'ENOENT' })
    })
  })
  it('refuses key rotation and revocation on a host without tryCreateLockFile', async () => {
    await withTempConfigDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const custom: Record<string, unknown> = { ...createNodeHost(dir) }
      Reflect.deleteProperty(custom, 'tryCreateLockFile')
      const vault = await createVaultKeeper(custom, { skipDoctor: true })
      try {
        const before = await readFile(join(dir, 'keys.enc'))
        for (const update of [() => vault.rotateKey(), () => vault.revokeKey()]) {
          await assert.rejects(
            update(),
            (error: unknown) => mapWasmError(error) instanceof LockingNotSupportedError,
          )
        }
        assert.deepEqual(await readFile(join(dir, 'keys.enc')), before)
      } finally {
        vault.free()
      }
    })
  })
  it('creates the key-state lock exclusively and owner-only', async () => {
    await withTempConfigDir(async (dir) => {
      const host = createNodeHost(dir)
      assert.ok(typeof host.tryCreateLockFile === 'function')
      const path = join(dir, 'keys.enc.lock')
      await host.tryCreateLockFile(path, new TextEncoder().encode('1'))
      await assert.rejects(host.tryCreateLockFile(path, new TextEncoder().encode('2')), {
        code: 'EEXIST',
      })
      assert.equal(await readFile(path, 'utf8'), '1')
      if (process.platform !== 'win32') assert.equal((await stat(path)).mode & 0o777, 0o600)
      // The marker is staged in a temp sibling and linked into place; no temp
      // file outlives either attempt.
      assert.deepEqual(
        (await readdir(dir)).filter((name) => name.startsWith('keys.enc.lock')),
        ['keys.enc.lock'],
      )
    })
  })
  it('reports file modification times for stale-lock recovery', async () => {
    await withTempConfigDir(async (dir) => {
      const host = createNodeHost(dir)
      assert.ok(typeof host.fileModifiedMs === 'function')
      const path = join(dir, 'f')
      assert.equal(await host.fileModifiedMs(path), undefined)
      await writeFile(path, '')
      await utimes(path, 1_700_000_000, 1_700_000_000)
      assert.equal(await host.fileModifiedMs(path), 1_700_000_000_000)
    })
  })
  it('reports no modification time for a symbolic link or a directory', async (t) => {
    if (process.platform === 'win32') {
      t.skip('symbolic links need extra privileges on Windows')
      return
    }
    await withTempConfigDir(async (dir) => {
      const host = createNodeHost(dir)
      assert.ok(typeof host.fileModifiedMs === 'function')
      const target = join(dir, 'target')
      await writeFile(target, '')
      const link = join(dir, 'keys.enc.lock.0123456789abcdef.stale')
      await symlink(target, link)
      const sub = join(dir, 'sub')
      await mkdir(sub)
      assert.equal(typeof (await host.fileModifiedMs(target)), 'number')
      // The key-state lock's sweep reads an entry only after this reports a
      // time for it, so it never reads through a link.
      assert.equal(await host.fileModifiedMs(link), undefined)
      assert.equal(await host.fileModifiedMs(sub), undefined)
    })
  })
  it('reclaims an abandoned empty key-state lock by its age', async () => {
    await withTempConfigDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const vault = await createVaultKeeper(createNodeHost(dir), { skipDoctor: true })
      try {
        // A writer killed between creating the lock and writing its marker.
        const lockPath = join(dir, 'keys.enc.lock')
        await writeFile(lockPath, '')
        const old = Date.now() / 1000 - 120
        await utimes(lockPath, old, old)
        const before = await readFile(join(dir, 'keys.enc'))
        await vault.revokeKey()
        assert.notDeepEqual(await readFile(join(dir, 'keys.enc')), before)
        await assert.rejects(stat(lockPath), { code: 'ENOENT' })
      } finally {
        vault.free()
      }
    })
  })
  it('publishes owner-readable files under a restrictive umask', async () => {
    if (process.platform === 'win32') return
    await withTempConfigDir(async (dir) => {
      const host = createNodeHost(dir)
      assert.ok(typeof host.publishFileIfAbsent === 'function')
      const path = join(dir, 'key')
      const previous = process.umask(0o400)
      try {
        assert.equal(await host.publishFileIfAbsent(path, new Uint8Array([1])), true)
        assert.equal((await stat(path)).mode & 0o777, 0o600)
        assert.deepEqual(await host.readFile(path), new Uint8Array([1]))
      } finally {
        process.umask(previous)
      }
    })
  })
  it('accepts a Uint8Array from another realm when reopening state', async () => {
    await withTempConfigDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const host = createNodeHost(dir)
      const first = await createVaultKeeper(host, { skipDoctor: true })
      first.free()
      const crossRealm = {
        ...host,
        async readFile(path: string): Promise<Uint8Array> {
          const bytes = await host.readFile(path)
          const result: unknown = runInNewContext('new Uint8Array(values)', {
            values: Array.from(bytes),
          })
          assert.ok(types.isUint8Array(result))
          return result
        },
      }
      const reopened = await createVaultKeeper(crossRealm, { skipDoctor: true })
      reopened.free()
    })
  })
  it('rejects a malformed key read without publishing replacement state', async () => {
    await withTempConfigDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const host = createNodeHost(dir)
      const statePath = join(dir, 'keys.enc')
      const malformed = {
        ...host,
        readFile: (path: string) =>
          path === statePath ? Promise.resolve('invalid byte result') : host.readFile(path),
      }

      await assert.rejects(createVaultKeeper(malformed, { skipDoctor: true }), (err: unknown) => {
        const mapped = mapWasmError(err)
        return mapped instanceof FilesystemError && mapped.code === 'EINVAL'
      })
      await assert.rejects(stat(join(dir, '.keys.wrap')), { code: 'ENOENT' })
    })
  })

  it(
    'adopts both persisted keys and token state after overlapping first use',
    { timeout: 5000 },
    async () => {
      await withTempConfigDir(async (dir) => {
        const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
        const host = createNodeHost(dir)
        const gates = new Map(
          ['keys.enc', '.keys.wrap'].map((file) => {
            let release: () => void = () => undefined
            const promise = new Promise<void>((resolve) => {
              release = resolve
            })
            return [join(dir, file), { promise, release, seen: 0 }]
          }),
        )
        const shared = {
          ...host,
          async readFile(path: string): Promise<Uint8Array> {
            try {
              return await host.readFile(path)
            } catch (err) {
              const gate = gates.get(path)
              if (
                gate !== undefined &&
                err instanceof Error &&
                'code' in err &&
                err.code === 'ENOENT'
              ) {
                gate.seen++
                if (gate.seen === 2) gate.release()
                await gate.promise
              }
              throw err
            }
          },
        }

        const options = { skipDoctor: true }
        const first = createVaultKeeper(shared, options)
        const second = createVaultKeeper(shared, options)
        const [one, two] = await Promise.all([first, second])
        try {
          const records = ['one', 'two']
          const [left, right] = await Promise.allSettled([
            one.store('one', 'one'),
            two.store('two', 'two'),
          ])
          if (left.status === 'rejected') {
            assert.ok(mapWasmError(left.reason).message.includes('File store is busy'))
            await one.store('one', 'one')
          }
          if (right.status === 'rejected') {
            assert.ok(mapWasmError(right.reason).message.includes('File store is busy'))
            await two.store('two', 'two')
          }
          const tokens = await Promise.all(
            [one, two].map((vault, index) => {
              const record = records[index] ?? 'unexpected'
              return vault.setup(record, record, { skipTrust: true })
            }),
          )
          const reopened = await createVaultKeeper(host, options)
          try {
            for (const [index, token] of tokens.entries()) {
              const record = records[index] ?? 'unexpected'
              assert.equal(await reopened.retrieve(record), record)
              const auth = await reopened.authorize(token)
              try {
                assert.equal(auth.readSecret(), record)
              } finally {
                auth.free()
              }
            }

            const key = join(dir, 'file', '.key')
            await unlink(key)
            await assert.rejects(reopened.retrieve('one'), (err: unknown) => {
              const mapped = mapWasmError(err)
              return (
                mapped instanceof DecryptionError && mapped.message.includes('Missing key material')
              )
            })
            await assert.rejects(stat(key), { code: 'ENOENT' })
          } finally {
            reopened.free()
          }
        } finally {
          one.free()
          two.free()
        }
      })
    },
  )
})

describe('trust manifest locking', () => {
  it('releases a host lock that reports no directory and refuses to publish', async () => {
    await withTempConfigDir(async (dir) => {
      const bindings = await import('../../wasm/vaultkeeper_wasm.js')
      const executablePath = join(dir, 'app')
      await writeFile(executablePath, 'executable')
      let released = false
      const host = {
        ...createNodeHost(dir),
        lockTrustManifest: () =>
          Promise.resolve({
            directory: '',
            release() {
              released = this.directory === ''
            },
          }),
      }
      const vault = await bindings.createVaultKeeper(host, { skipDoctor: true })
      try {
        await assert.rejects(
          () => vault.setup('s', 'v', { executablePath }),
          (error: unknown) => mapWasmError(error) instanceof VaultError,
        )
        assert.equal(released, true)
        await assert.rejects(readFile(join(dir, 'trust-manifest.json')), { code: 'ENOENT' })
      } finally {
        vault.free()
      }
    })
  })

  it('a host without locking rejects new approvals and allows previously trusted hashes', async () => {
    await withTempConfigDir(async (dir) => {
      const bindings = await import('../../wasm/vaultkeeper_wasm.js')
      const host = createNodeHost(dir)
      const executablePath = join(dir, 'app')
      await writeFile(executablePath, 'executable')
      const options = { executablePath }

      const unlockedHost = { ...host }
      delete unlockedHost.lockTrustManifest
      const unlocked = await bindings.createVaultKeeper(unlockedHost, { skipDoctor: true })
      try {
        await assert.rejects(
          () => unlocked.setup('s', 'v', options),
          (error: unknown) => mapWasmError(error) instanceof LockingNotSupportedError,
        )
        await assert.rejects(readFile(join(dir, 'trust-manifest.json')), { code: 'ENOENT' })

        const locked = await bindings.createVaultKeeper(host, { skipDoctor: true })
        try {
          await locked.setup('s', 'v', options)
        } finally {
          locked.free()
        }
        await unlocked.setup('s', 'v', options)
      } finally {
        unlocked.free()
      }
    })
  })
})
