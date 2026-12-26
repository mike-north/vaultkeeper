/** Exercises the shipped SDK and its raw WASM host contract for governed custody and release. */
import * as assert from 'node:assert/strict'
import { execFile, execFileSync } from 'node:child_process'
import {
  createCipheriv,
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
} from 'node:crypto'
import { chmod, link, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { promisify } from 'node:util'
import { appendKeeperAudit, auditDirectory } from '../node-audit.js'
import type { TestContext } from 'node:test'
import type { HostSigningOutcome } from '@vaultkeeper/wasm'
import {
  createNodeHost,
  VaultKeeper,
  AuthorizationDeniedError,
  TokenExpiredError,
  AccessorConsumedError,
  KeyRevokedError,
  HostCustody,
  VaultError,
} from '@vaultkeeper/wasm'
import { createVaultKeeper } from '../../wasm/vaultkeeper_wasm.js'

/** Sink-level tests can exercise a fresh audit file without opening a vault. */
async function auditFixture(t: TestContext) {
  const dir = await mkdtemp(join(tmpdir(), 'vk-keeper-release-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  return { dir, path: join(dir, 'keeper-audit-node.jsonl') }
}

await test('host read copies the bounded view without reading its properties', async (t) => {
  const { dir, path } = await auditFixture(t)
  const view = new Uint8Array([0, 11, 22, 0]).subarray(1, 3)
  Object.defineProperty(view, 'length', { get: () => assert.fail('host length getter') })
  Object.defineProperty(view, 'buffer', { get: () => assert.fail('host buffer getter') })
  const custody = new HostCustody(
    {
      type: 'fixture',
      displayName: 'Fixture',
      store: () => Promise.resolve(),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(true),
      retrieve: () => Promise.resolve(view),
    },
    dir,
  )
  assert.deepEqual(await custody.retrieve('secret'), new Uint8Array([11, 22]))
  assert.match(await readFile(path, 'utf8'), /"outcome":"released"/)
})

for (const detached of [false, true]) {
  await test(`host read records and redacts ${detached ? 'detached bytes' : 'a throwing getter'}`, async (t) => {
    const { dir, path } = await auditFixture(t)
    const view = new Uint8Array([11, 22])
    structuredClone(view, { transfer: [view.buffer] })
    const backend = {
      type: 'fixture',
      displayName: 'Fixture',
      store: () => Promise.resolve(),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(true),
      get retrieve() {
        if (!detached) throw new Error('private host getter detail')
        return () => Promise.resolve(view)
      },
    }
    await assert.rejects(new HostCustody(backend, dir).retrieve('secret'), (error: unknown) => {
      assert.ok(error instanceof VaultError)
      assert.doesNotMatch(String(error), /private host getter detail/)
      assert.equal(error.cause, undefined)
      return true
    })
    const log = await readFile(path, 'utf8')
    assert.match(log, /"outcome":"backend-failed"/)
    assert.doesNotMatch(log, /"outcome":"released"/)
  })
}

await test('a scoped read capability probe exposes only the acknowledged snapshot', async (t) => {
  const { dir } = await auditFixture(t)
  let reads = 0
  const custody = new HostCustody(
    {
      type: 'fixture',
      displayName: 'Fixture',
      store: () => Promise.resolve(),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(false),
      getCapabilities: () =>
        Promise.resolve({
          get presencePerUse() {
            reads++
            if (reads !== 1) throw new Error('private capability getter detail')
            return true
          },
        }),
    },
    dir,
  )
  const report = await custody.getCapabilitiesFor('secret', 'read')
  assert.equal(report.presencePerUse, true)
  assert.equal(reads, 1)
})

await test('a backend may transfer the custody bytes after committing a write', async (t) => {
  const { dir } = await auditFixture(t)
  let stored: Uint8Array | undefined
  const custody = new HostCustody(
    {
      type: 'test',
      displayName: 'Test',
      store: (_id, value) => {
        assert.ok(value.buffer instanceof ArrayBuffer)
        stored = structuredClone(value, { transfer: [value.buffer] })
        return Promise.resolve()
      },
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(false),
    },
    dir,
  )
  await custody.store('secret', new Uint8Array([1, 2, 3]))
  assert.deepEqual(stored, new Uint8Array([1, 2, 3]))
})

await test('a throwing signing port is redacted and recorded as a backend failure', async (t) => {
  const { dir, path } = await auditFixture(t)
  const custody = new HostCustody(
    {
      type: 'test',
      displayName: 'Test',
      store: () => Promise.resolve(),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(false),
      get signing(): never {
        throw new Error('distinctive private signing detail')
      },
    },
    dir,
  )
  await assert.rejects(custody.getSigningPublicKey('key'), (error: unknown) => {
    assert.ok(error instanceof VaultError)
    assert.doesNotMatch(String(error), /distinctive private signing detail/)
    assert.equal(error.cause, undefined)
    return true
  })
  assert.match(await readFile(path, 'utf8'), /"outcome":"backend-failed"/)
})

for (const operation of ['read', 'signing'] as const) {
  await test(`${operation} redacts host VaultErrors without inspecting their causes`, async (t) => {
    const { dir, path } = await auditFixture(t)
    for (const cause of ['error', 'getter', 'proxy'] as const) {
      const failure = new VaultError('HOST-SECRET-A')
      const getCause = () => {
        throw new Error('HOST-SECRET-GETTER')
      }
      if (cause === 'getter') {
        Object.defineProperty(failure, 'cause', { get: getCause })
      } else {
        failure.cause = new Error('HOST-SECRET-CAUSE')
      }
      const rejected =
        cause === 'proxy' ? new Proxy(failure, { getPrototypeOf: getCause }) : failure
      const custody = new HostCustody(
        {
          type: 'test',
          displayName: 'Test',
          store: () => Promise.resolve(),
          delete: () => Promise.resolve(),
          exists: () => Promise.resolve(false),
          retrieve: () => Promise.reject(rejected),
          get signing(): never {
            throw rejected
          },
        },
        dir,
      )
      const result =
        operation === 'read' ? custody.retrieve('secret') : custody.getSigningPublicKey('key')
      await assert.rejects(result, (error: unknown) => {
        assert.ok(error instanceof VaultError)
        assert.doesNotMatch(String(error), /HOST-SECRET/)
        assert.equal(error.cause, undefined)
        return true
      })
    }
    const log = await readFile(path, 'utf8')
    assert.equal(log.match(/"outcome":"backend-failed"/g)?.length, 3)
    assert.doesNotMatch(log, /HOST-SECRET|"outcome":"released"/)
  })
}

await test('signing redacts a throwing backend metadata accessor', async (t) => {
  const { dir } = await auditFixture(t)
  const custody = new HostCustody(
    {
      get type(): string {
        throw new Error('private metadata detail')
      },
      displayName: 'Test',
      store: () => Promise.resolve(),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(false),
    },
    dir,
  )
  await assert.rejects(
    custody.sign('key', 'kid', 'ML-DSA-87', new Uint8Array()),
    (error: unknown) => {
      assert.ok(error instanceof VaultError)
      assert.doesNotMatch(String(error), /private metadata detail/)
      assert.equal(error.cause, undefined)
      return true
    },
  )
})

/** Supply real signing material so release exercises the keeper's independent verification. */
async function signingFixture(
  t: TestContext,
  outcome: (input: Uint8Array, signature: Buffer) => HostSigningOutcome = (_input, signature) => ({
    signature,
  }),
) {
  const { dir, path } = await auditFixture(t)
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87')
  const spki = publicKey.export({ type: 'spki', format: 'der' })
  const kid = createHash('sha384').update(spki).digest('base64url')
  const suite = 'ML-DSA-87'
  const custody = new HostCustody(
    {
      type: 'test',
      displayName: 'Test',
      store: () => Promise.resolve(),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(false),
      signing: {
        signingSuites: () => Promise.resolve([suite]),
        generateSigningKey: () => Promise.resolve(),
        getPublicKey: () =>
          Promise.resolve({
            kid,
            algorithm: suite,
            publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
          }),
        signForKey: (_id, _kid, _suite, input) =>
          Promise.resolve(outcome(input, sign(null, input, privateKey))),
      },
    },
    dir,
  )
  return {
    path,
    sign: (payload: Uint8Array) => custody.sign('key', kid, suite, payload),
    verifies(jws: string, payload: Uint8Array) {
      const [header, , signature] = jws.split('.')
      assert.ok(header && signature)
      return verify(
        null,
        Buffer.concat([Buffer.from(`${header}.`), payload]),
        publicKey,
        Buffer.from(signature, 'base64url'),
      )
    },
  }
}

for (const field of ['version', 'evidence'] as const) {
  await test(`signing owns the returned bytes before reading ${field}`, async (t) => {
    let reads = 0
    const signer = await signingFixture(t, (_input, bytes) => {
      const signature = new Uint8Array(bytes)
      return {
        signature,
        get [field]() {
          reads++
          structuredClone(signature.buffer, { transfer: [signature.buffer] })
          return undefined
        },
      }
    })
    const payload = new Uint8Array([0, 255, 128, 46])
    assert.ok(signer.verifies(await signer.sign(payload), payload))
    assert.equal(reads, 1)
    assert.deepEqual(events(await readFile(signer.path, 'utf8')), [
      ['allow', 'decision', 'allowed'],
      ['allow', 'released', 'allowed'],
    ])
  })
}

await test('signing snapshots the actual view without reading its length property', async (t) => {
  const signer = await signingFixture(t, (_input, bytes) => {
    const backing = new Uint8Array(bytes.length + 2)
    backing.set(bytes, 1)
    const signature = backing.subarray(1, -1)
    Object.defineProperty(signature, 'length', {
      get() {
        throw new Error('private view detail')
      },
    })
    return { signature }
  })
  const payload = new Uint8Array([42])
  assert.ok(signer.verifies(await signer.sign(payload), payload))
})

await test('signing redacts and audits an unreadable result field', async (t) => {
  const signer = await signingFixture(t, (_input, signature) => ({
    signature,
    get evidence(): never {
      throw new Error('private result detail')
    },
  }))
  await assert.rejects(signer.sign(new Uint8Array([1])), (error: unknown) => {
    assert.ok(error instanceof AuthorizationDeniedError)
    assert.doesNotMatch(error.message, /private result detail/)
    assert.equal(error.cause, undefined)
    return true
  })
  assert.deepEqual(events(await readFile(signer.path, 'utf8')), [
    ['allow', 'decision', 'allowed'],
    ['allow', 'backend-failed', 'allowed'],
  ])
})

await test('signing erases its input without calling a host view method', async (t) => {
  let handedOff: Uint8Array | undefined
  const signer = await signingFixture(t, (input, signature) => {
    handedOff = input
    Object.defineProperty(input, 'fill', {
      value() {
        throw new Error('private cleanup detail')
      },
    })
    return { signature }
  })
  const payload = new Uint8Array([42])
  assert.ok(signer.verifies(await signer.sign(payload), payload))
  assert.ok(handedOff && handedOff.length > payload.length)
  assert.deepEqual(handedOff, new Uint8Array(handedOff.length))
})

await test('HostCustody signs and audits the payload bytes present at invocation', async (t) => {
  const signer = await signingFixture(t)
  const original = new Uint8Array([0, 255, 128, 46])
  await signer.sign(original)
  const payload = new Uint8Array(original)
  const pending = signer.sign(payload)
  payload.fill(1)
  const jws = await pending
  assert.ok(signer.verifies(jws, original))
  assert.equal(signer.verifies(jws, payload), false)

  const digests = (await readFile(signer.path, 'utf8'))
    .trimEnd()
    .split('\n')
    .map((line) => {
      const record: unknown = JSON.parse(line)
      assert.ok(record && typeof record === 'object' && 'requestDigest' in record)
      assert.ok(typeof record.requestDigest === 'string' && record.requestDigest.length > 0)
      return record.requestDigest
    })
  assert.equal(digests.length, 4)
  assert.ok(digests.every((digest) => digest === digests[0]))
})

await test('capability inspection preserves the backend report and its extensions', async (t) => {
  const { dir } = await auditFixture(t)
  const report = {
    presencePerUse: true,
    presenceEnforcedOperations: ['store'] as const,
    vendor: { mode: 'touch' },
  }
  const custody = new HostCustody(
    {
      type: 'test',
      displayName: 'Test',
      store: () => Promise.resolve(),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(false),
      getCapabilities: () => Promise.resolve(report),
    },
    dir,
  )
  assert.strictEqual(await custody.getCapabilities(), report)
})

/** Each test owns its vault so both the audit file and the admission ledger are isolated. */
async function fixture(t: TestContext) {
  const { dir, path } = await auditFixture(t)
  const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
  t.after(() => {
    vault.dispose()
  })
  return { dir, vault, path }
}

await test('inherited Node audit follows the active host config directory', async (t) => {
  const original = await auditFixture(t)
  const active = await auditFixture(t)
  const host = { ...createNodeHost(original.dir), configDir: () => active.dir }
  const vault = await createVaultKeeper(host, { skipDoctor: true })
  try {
    assert.ok((await stat(join(active.dir, 'keys.enc'))).isFile())
    assert.deepEqual(events(await readFile(active.path, 'utf8')), [
      ['allow', 'decision', 'allowed'],
    ])
    await assert.rejects(stat(original.path), { code: 'ENOENT' })
  } finally {
    vault.free()
  }
})

await test('audit directory uses Windows drive-relative resolution and preserves POSIX parent segments', () => {
  assert.equal(auditDirectory('C:relative', 'win32', 'C:\\base'), 'C:\\base\\relative')
  assert.equal(auditDirectory('link/../vault', 'posix', '/base'), '/base/link/../vault')
})

await test('a new config directory can receive the audit record before key publication', async (t) => {
  const { dir } = await auditFixture(t)
  const config = join(dir, 'config', 'vaultkeeper')
  const vault = await VaultKeeper.create({ skipDoctor: true }, config)
  try {
    assert.deepEqual(events(await readFile(join(config, 'keeper-audit-node.jsonl'), 'utf8')), [
      ['allow', 'decision', 'allowed'],
    ])
    assert.ok((await stat(join(config, 'keys.enc'))).isFile())
    if (process.platform !== 'win32') assert.equal((await stat(config)).mode & 0o777, 0o700)
  } finally {
    vault.dispose()
  }
})

await test('failed audit leaves a fresh vault without persisted key material', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'vk-keeper-bootstrap-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const host = createNodeHost(dir)
  Object.assign(host, { recordAudit: () => false })
  await assert.rejects(createVaultKeeper(host, { skipDoctor: true }), {
    vaultErrorCode: 'authorization-denied',
    message: /audit record was not acknowledged.*retry/i,
  })
  await assert.rejects(stat(join(dir, 'keys.enc')), { code: 'ENOENT' })
  await assert.rejects(stat(join(dir, '.keys.wrap')), { code: 'ENOENT' })
})

await test('administrative audit refusal prevents store, delete and rotation, while revoke still ends tokens', async (t) => {
  const { dir, vault, path } = await fixture(t)
  const original = 'sentinel-original'
  const replacement = 'sentinel-replacement'
  await vault.store('existing', original)
  const token = await vault.setup('sealed', original, { skipTrust: true })
  const before = await readFile(join(dir, 'keys.enc'))
  const audit = await readFile(path, 'utf8')
  assert.deepEqual(events(audit), [
    ['allow', 'decision', 'allowed'],
    ['allow', 'decision', 'allowed'],
  ])
  assert.ok(!audit.includes(original) && !audit.includes('existing'))
  const host = createNodeHost(dir)
  let attempts = 0
  Object.assign(host, {
    recordAudit: () => {
      attempts++
      return false
    },
  })
  const raw = await createVaultKeeper(host, { skipDoctor: true })
  try {
    const denied = {
      vaultErrorCode: 'authorization-denied',
      message: /audit record was not acknowledged.*retry/i,
    }
    await assert.rejects(raw.store('existing', replacement), denied)
    await assert.rejects(raw.delete('existing'), denied)
    await assert.rejects(raw.rotateKey(), denied)
    assert.deepEqual(await readFile(join(dir, 'keys.enc')), before)
    assert.equal(await vault.retrieve('existing'), original)
    await raw.revokeKey()
    assert.equal(attempts, 4, 'each administrative operation has its own decision')
    await assert.rejects(vault.authorize(token), KeyRevokedError)
  } finally {
    raw.free()
  }
})

/** Extract only the fields this contract checks from each independent record. */
function events(lines: string) {
  return lines
    .trimEnd()
    .split('\n')
    .map((line) => {
      const event: unknown = JSON.parse(line)
      assert.ok(typeof event === 'object' && event !== null)
      assert.ok('outcome' in event && 'decision' in event && 'reason' in event)
      return [event.decision, event.outcome, event.reason]
    })
}

await test('store and sealed-token reads acknowledge both records before returning text', async (t) => {
  const { vault, path } = await fixture(t)
  const secret = 'sentinel\0🙈'
  await vault.store('stored', secret)
  assert.equal(await vault.retrieve('stored'), secret)
  const direct = await readFile(path, 'utf8')
  const allowedRelease = [
    ['allow', 'decision', 'allowed'],
    ['allow', 'released', 'allowed'],
  ]
  const preparation = [
    ['allow', 'decision', 'allowed'],
    ['allow', 'decision', 'allowed'],
  ]
  assert.deepEqual(events(direct), [...preparation, ...allowedRelease])

  const jwe = await vault.setup('sealed', secret, { skipTrust: true, useLimit: 1 })
  const { secret: accessor, claims } = await vault.authorize(jwe)
  assert.equal(Object.hasOwn(claims, 'val'), false)
  assert.equal(await readFile(path, 'utf8'), direct, 'the accessor is still pending')
  assert.equal(
    accessor.read((value) => value),
    secret,
  )
  assert.throws(
    () => accessor.read(() => assert.fail('accessor called twice')),
    AccessorConsumedError,
  )
  const both = await readFile(path, 'utf8')
  assert.ok(both.startsWith(direct))
  assert.deepEqual(events(both), [...preparation, ...allowedRelease, ...allowedRelease])
  assert.ok(!both.includes('sentinel') && !both.includes(jwe))
  if (process.platform !== 'win32') assert.equal((await stat(path)).mode & 0o777, 0o600)
})

await test('a missing host audit sink is a typed refusal', async (t) => {
  const { dir } = await fixture(t)
  const host = createNodeHost(dir)
  Reflect.deleteProperty(host, 'recordAudit')
  await assert.rejects(createVaultKeeper(host, { skipDoctor: true }), {
    vaultErrorCode: 'authorization-denied',
    message: /audit sink.*recordAudit.*retry/i,
  })
})

await test('the keeper records allow before custody reads and refuses custody without it', async (t) => {
  const { dir, vault } = await fixture(t)
  await vault.store('present', 'withhold-this')
  const host = createNodeHost(dir)
  const read = host.readRegularFile?.bind(host)
  assert.ok(read)
  const trace: string[] = []
  let accept = false
  host.recordAudit = (line) => {
    trace.push(line)
    if (!accept) throw new Error('unavailable audit fixture')
    return true
  }
  host.readRegularFile = (path, maxBytes) => {
    trace.push('custody')
    return read(path, maxBytes)
  }
  const raw = await createVaultKeeper(host, { skipDoctor: true })
  try {
    trace.length = 0
    await assert.rejects(raw.retrieve('present'), { vaultErrorCode: 'authorization-denied' })
    assert.deepEqual(events(trace.join('')), [['allow', 'decision', 'allowed']])
    accept = true
    trace.length = 0
    assert.equal(await raw.retrieve('present'), 'withhold-this')
    assert.ok(trace.includes('custody'))
    assert.deepEqual(events(trace[0] ?? ''), [['allow', 'decision', 'allowed']])
    assert.deepEqual(events(trace.at(-1) ?? ''), [['allow', 'released', 'allowed']])
  } finally {
    raw.free()
  }
})

await test('explicit handle cancellation withholds pending plaintext', async (t) => {
  const { dir, vault } = await fixture(t)
  const token = await vault.setup('sealed', 'withhold-this', { skipTrust: true })
  const raw = await createVaultKeeper(createNodeHost(dir), { skipDoctor: true })
  try {
    const auth = await raw.authorize(token)
    try {
      assert.equal(raw.releaseHandle(auth.handleId), true)
      assert.throws(() => auth.readSecret(), { vaultErrorCode: 'authorization-denied' })
    } finally {
      auth.free()
    }
  } finally {
    raw.free()
  }
})

await test('freeing an accessor during a vault operation eventually releases its handle', async (t) => {
  const { dir, vault } = await fixture(t)
  const token = await vault.setup('sealed', 'pending plaintext', { skipTrust: true })
  const host = createNodeHost(dir)
  const original = host.tryCreateLockFile?.bind(host)
  assert.ok(original)
  let unblock!: () => void
  let entered!: () => void
  const blocked = new Promise<void>((resolve) => {
    unblock = resolve
  })
  const started = new Promise<void>((resolve) => {
    entered = resolve
  })
  let pause = false
  host.tryCreateLockFile = async (path, content) => {
    if (pause) {
      pause = false
      entered()
      await blocked
    }
    return original(path, content)
  }
  const raw = await createVaultKeeper(host, { skipDoctor: true })
  try {
    const auth = await raw.authorize(token)
    const id = auth.handleId
    pause = true
    const operation = raw.rotateKey()
    await started
    auth.free()
    unblock()
    await operation
    await new Promise<void>((resolve) => setImmediate(resolve))
    assert.throws(() => raw.resolveSecretClaims(id), { vaultErrorCode: 'authorization-denied' })
  } finally {
    unblock()
    raw.free()
  }
})

await test('audit creation works when hard links are unsupported', async (t) => {
  const { dir, path } = await auditFixture(t)
  if (process.platform === 'darwin')
    execFileSync('/bin/chmod', ['+a', 'everyone allow read,file_inherit,directory_inherit', dir])
  const moduleUrl = new URL('../node-audit.js', import.meta.url).href
  const code = `
    import fs from 'node:fs'; import { syncBuiltinESMExports } from 'node:module';
    fs.linkSync = () => { throw Object.assign(new Error('unsupported'), { code: 'ENOTSUP' }) };
    syncBuiltinESMExports();
    const { appendKeeperAudit } = await import(${JSON.stringify(moduleUrl)});
    appendKeeperAudit(process.argv[1], '{}\\n');
  `
  await promisify(execFile)(process.execPath, ['--input-type=module', '-e', code, dir])
  assert.equal(await readFile(path, 'utf8'), '{}\n')
  if (process.platform !== 'win32') assert.equal((await stat(path)).mode & 0o777, 0o600)
  if (process.platform === 'darwin')
    assert.doesNotMatch(execFileSync('/bin/ls', ['-led', path], { encoding: 'utf8' }), /\n\s*\d+:/)
})

await test('audit refuses acknowledgement if the directory cannot be opened for sync', async (t) => {
  const { dir } = await auditFixture(t)
  const moduleUrl = new URL('../node-audit.js', import.meta.url).href
  const code = `
    import fs from 'node:fs'; import { syncBuiltinESMExports } from 'node:module';
    const original = fs.openSync;
    fs.openSync = (path, ...args) => { if (path === process.argv[1]) throw Object.assign(new Error('denied'), { code: 'EACCES' }); return original(path, ...args) };
    syncBuiltinESMExports();
    const { appendKeeperAudit } = await import(${JSON.stringify(moduleUrl)});
    try { appendKeeperAudit(process.argv[1], '{}\\n'); process.exitCode = 1 } catch (error) { if (error.name !== 'AuthorizationDeniedError') throw error }
  `
  await promisify(execFile)(process.execPath, ['--input-type=module', '-e', code, dir])
})

await test('audit failures and false acknowledgements withhold the value', async (t) => {
  const { dir, vault } = await fixture(t)
  await vault.store('present', 'withhold-this')
  const jwe = await vault.setup('sealed', 'withhold-this', { skipTrust: true })
  const host = createNodeHost(dir)
  let count = 0
  Object.assign(host, {
    recordAudit: () => {
      count++
      if (count === 2) throw new Error('private sink detail')
      if (count === 4) return Promise.reject(new Error('asynchronous sink detail'))
      return true
    },
  })
  const raw = await createVaultKeeper(host, { skipDoctor: true })
  try {
    const denied = {
      vaultErrorCode: 'authorization-denied',
      message: /audit record.*retry/i,
    }
    await assert.rejects(raw.retrieve('present'), denied)
    count = 2
    const auth = await raw.authorize(jwe)
    try {
      assert.throws(() => auth.readSecret(), denied)
      assert.throws(() => auth.readSecret(), { vaultErrorCode: 'accessor-consumed' })
    } finally {
      auth.free()
    }
  } finally {
    raw.free()
  }
})

await test('expiry after the release acknowledgement voids the keeper attempt', async (t) => {
  const { dir, vault } = await fixture(t)
  const jwe = await vault.setup('sealed', 'withhold-this', { skipTrust: true })
  const { claims } = await vault.authorize(jwe)
  const lines: string[] = []
  const host = createNodeHost(dir)
  Object.assign(host, {
    recordAudit(line: string) {
      lines.push(line)
      if (lines.length === 2) t.mock.method(Date, 'now', () => claims.exp * 1_000)
      return true
    },
  })
  const raw = await createVaultKeeper(host, { skipDoctor: true })
  try {
    const auth = await raw.authorize(jwe)
    try {
      assert.throws(() => auth.readSecret(), { vaultErrorCode: 'token-expired' })
      assert.deepEqual(events(lines.join('')), [
        ['allow', 'decision', 'allowed'],
        ['allow', 'released', 'allowed'],
        ['allow', 'voided', 'lease-ended'],
      ])
    } finally {
      auth.free()
    }
  } finally {
    raw.free()
  }
})

await test('a signing lease presented for secret release is refused before any audit or accessor', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'vk-keeper-wrong-kind-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const keys = new URL(
    '../../../../crates/vaultkeeper-core/tests/fixtures/ts-written-keystate/',
    import.meta.url,
  )
  for (const name of ['.keys.wrap', 'keys.enc']) {
    await writeFile(join(dir, name), await readFile(new URL(name, keys)), { mode: 0o600 })
  }
  const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
  t.after(() => {
    vault.dispose()
  })
  const key = Buffer.from(Array.from({ length: 32 }, (_, index) => 0x10 + index))
  const header = Buffer.from(
    JSON.stringify({ alg: 'dir', enc: 'A256GCM', kid: 'k-fixture-1705314600000-abcd' }),
  ).toString('base64url')
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  key.fill(0)
  cipher.setAAD(Buffer.from(header, 'ascii'))
  const iat = Math.floor(Date.now() / 1_000)
  const payload = {
    jti: 'wrong-kind',
    iat,
    exp: iat + 60,
    sub: 'signer',
    exe: 'dev',
    tid: 3,
    ref: 'signer',
    kty: 'signing-key',
    kid: 'signer',
    kgen: 1,
  }
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(payload)), cipher.final()])
  const token = [
    header,
    '',
    iv.toString('base64url'),
    ciphertext.toString('base64url'),
    cipher.getAuthTag().toString('base64url'),
  ].join('.')
  await assert.rejects(vault.authorize(token), (error: unknown) => {
    assert.ok(error instanceof AuthorizationDeniedError)
    assert.match(error.message, /signing-key lease.*secret token.*path/i)
    return true
  })
  await assert.rejects(readFile(join(dir, 'keeper-audit-node.jsonl')), { code: 'ENOENT' })
})

await test('the public accessor checks expiry at the synchronous read boundary', async (t) => {
  const { vault } = await fixture(t)
  const jwe = await vault.setup('sealed', 'withhold-this', { skipTrust: true })
  const { secret, claims } = await vault.authorize(jwe)
  t.mock.method(Date, 'now', () => claims.exp * 1_000)
  assert.throws(() => secret.read(() => assert.fail('expired token released')), TokenExpiredError)
})

await test('same-vault key revocation voids a pending release', async (t) => {
  const { vault, path } = await fixture(t)
  const jwe = await vault.setup('sealed', 'withhold-this', { skipTrust: true })
  const { secret } = await vault.authorize(jwe)
  await vault.revokeKey()
  assert.throws(() => secret.read(() => assert.fail('revoked key released')), KeyRevokedError)
  const records = events(await readFile(path, 'utf8'))
  assert.deepEqual(records.at(-1), ['allow', 'voided', 'lease-ended'])
})

await test(
  'the Node sink refuses to append to unsafe files',
  { skip: process.platform === 'win32' },
  async (t) => {
    const { dir, path, vault } = await fixture(t)
    await vault.store('present', 'withhold-this')
    const target = join(dir, 'other-file')
    await writeFile(target, 'seed\n', { mode: 0o600 })
    await rm(path)
    await symlink(target, path)
    await assert.rejects(vault.retrieve('present'), AuthorizationDeniedError)
    await rm(path)
    await link(target, path)
    await assert.rejects(vault.retrieve('present'), AuthorizationDeniedError)
    assert.equal(await readFile(target, 'utf8'), 'seed\n')
    await rm(path)
    await writeFile(path, 'seed\n', { mode: 0o600 })
    await chmod(path, 0o644)
    await assert.rejects(vault.retrieve('present'), AuthorizationDeniedError)
    assert.equal(await readFile(path, 'utf8'), 'seed\n')
  },
)

await test(
  'macOS audit creation and append remove ACL grants',
  { skip: process.platform !== 'darwin' },
  async (t) => {
    const { dir, path, vault } = await fixture(t)
    await vault.store('present', 'kept-private')
    await rm(path)
    execFileSync('/bin/chmod', ['+a', 'everyone allow read,file_inherit,directory_inherit', dir])
    assert.equal(await vault.retrieve('present'), 'kept-private')
    const first = await readFile(path, 'utf8')
    assert.doesNotMatch(execFileSync('/bin/ls', ['-led', path], { encoding: 'utf8' }), /\n\s*\d+:/)
    execFileSync('/bin/chmod', ['+a', 'everyone allow read', path])
    assert.equal(await vault.retrieve('present'), 'kept-private')
    assert.ok((await readFile(path, 'utf8')).startsWith(first))
    assert.doesNotMatch(execFileSync('/bin/ls', ['-led', path], { encoding: 'utf8' }), /\n\s*\d+:/)
  },
)

await test('Node audit is independent of the native CLI audit file', async (t) => {
  const { dir, path } = await auditFixture(t)
  const native = join(dir, 'keeper-audit.jsonl')
  await writeFile(native, 'native incomplete', { mode: 0o600 })
  assert.equal(appendKeeperAudit(dir, '{"node":true}\n'), true)
  assert.equal(await readFile(native, 'utf8'), 'native incomplete')
  assert.equal(await readFile(path, 'utf8'), '{"node":true}\n')
})

/** Check every writer's complete sequence, allowing only empty recovery separators between records. */
function assertConcurrentAudit(text: string, writers: number, perWriter: number): void {
  assert.ok(text.endsWith('\n'), 'every record must end in a newline')
  const groups = new Map<number, number[]>()
  for (const line of text.split('\n')) {
    if (line === '') continue
    const record: unknown = JSON.parse(line)
    assert.ok(typeof record === 'object' && record !== null && 'process' in record && 'i' in record)
    assert.deepEqual(Object.keys(record).sort(), ['i', 'process'])
    assert.ok(typeof record.process === 'number' && Number.isSafeInteger(record.process))
    assert.ok(typeof record.i === 'number' && Number.isSafeInteger(record.i))
    const indices = groups.get(record.process) ?? []
    indices.push(record.i)
    groups.set(record.process, indices)
  }
  assert.equal(groups.size, writers)
  const expected = Array.from({ length: perWriter }, (_, index) => index)
  for (const indices of groups.values())
    assert.deepEqual(
      indices.sort((a, b) => a - b),
      expected,
    )
}

await test('concurrent audit validation tolerates separators but detects lost or damaged records', () => {
  const valid =
    '{"process":1,"i":0}\n\n{"process":1,"i":1}\n{"process":2,"i":0}\n{"process":2,"i":1}\n'
  assert.doesNotThrow(() => {
    assertConcurrentAudit(valid, 2, 2)
  })
  assert.throws(() => {
    assertConcurrentAudit(valid.replace('{"process":2,"i":1}\n', ''), 2, 2)
  })
  assert.throws(() => {
    assertConcurrentAudit(valid.replace('{"process":2,"i":1}', '{"process":2,"i":0}'), 2, 2)
  })
  assert.throws(() => {
    assertConcurrentAudit(valid.replace('{"process":2,"i":1}', 'broken'), 2, 2)
  })
  assert.throws(() => {
    assertConcurrentAudit(valid.slice(0, -1), 2, 2)
  })
})

await test('two writers recovering the same torn tail retain both records', async (t) => {
  const { dir, path } = await auditFixture(t)
  await writeFile(path, 'fragment', { mode: 0o600 })
  const moduleUrl = new URL('../node-audit.js', import.meta.url).href
  // Both writers inspect the same fragment before either may append. This
  // forces the duplicate separator without relying on scheduler timing.
  const code = `
    import fs from 'node:fs';
    import { join } from 'node:path';
    import { syncBuiltinESMExports } from 'node:module';
    const dir = process.argv[1], own = process.argv[2], other = process.argv[3];
    const read = fs.readSync;
    fs.readSync = (...args) => {
      const result = read(...args);
      if (args[2] === 0 && args[3] === 1 && args[4] === 7) {
        fs.writeFileSync(join(dir, own), 'ready');
        const deadline = Date.now() + 10000;
        while (!fs.existsSync(join(dir, other))) {
          if (Date.now() > deadline) throw new Error('writer barrier timed out');
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
        }
      }
      return result;
    };
    syncBuiltinESMExports();
    const { appendKeeperAudit } = await import(${JSON.stringify(moduleUrl)});
    appendKeeperAudit(dir, JSON.stringify({ process: process.pid, i: 0 }) + '\\n');
  `
  await Promise.all([
    promisify(execFile)(process.execPath, [
      '--input-type=module',
      '-e',
      code,
      dir,
      'first',
      'second',
    ]),
    promisify(execFile)(process.execPath, [
      '--input-type=module',
      '-e',
      code,
      dir,
      'second',
      'first',
    ]),
  ])
  const text = await readFile(path, 'utf8')
  assert.ok(text.startsWith('fragment\n'))
  assert.ok(text.includes('\n\n'), 'each writer separated the observed torn tail')
  assertConcurrentAudit(text.slice('fragment\n'.length), 2, 1)
})

await test('concurrent processes append whole independent records', async (t) => {
  const { dir, path } = await auditFixture(t)
  const moduleUrl = new URL('../node-audit.js', import.meta.url).href
  const code = `import { appendKeeperAudit } from ${JSON.stringify(moduleUrl)}; for (let i = 0; i < 50; i++) appendKeeperAudit(process.argv[1], JSON.stringify({ process: process.pid, i }) + '\\n')`
  await Promise.all(
    Array.from({ length: 6 }, () =>
      promisify(execFile)(process.execPath, ['--input-type=module', '-e', code, dir]),
    ),
  )
  assertConcurrentAudit(await readFile(path, 'utf8'), 6, 50)
})

await test(
  'a search-only directory refuses an audit acknowledgement',
  { skip: process.platform === 'win32' },
  async (t) => {
    const { dir } = await auditFixture(t)
    assert.equal(appendKeeperAudit(dir, '{}\n'), true)
    await chmod(dir, 0o300)
    try {
      assert.throws(() => appendKeeperAudit(dir, '{"second":true}\n'), AuthorizationDeniedError)
    } finally {
      await chmod(dir, 0o700)
    }
  },
)

await test('the sink spawns only the macOS chmod helper', async (t) => {
  const { dir } = await auditFixture(t)
  const moduleUrl = new URL('../node-audit.js', import.meta.url).href
  const code = `
    import child from 'node:child_process'
    import { syncBuiltinESMExports } from 'node:module'
    const original = child.spawnSync
    child.spawnSync = (command, ...args) => {
      if (command !== '/bin/chmod') throw new Error('unexpected process: ' + command)
      return original(command, ...args)
    }
    syncBuiltinESMExports()
    const { appendKeeperAudit } = await import(${JSON.stringify(moduleUrl)})
    appendKeeperAudit(process.argv[1], '{}\\n')
  `
  await promisify(execFile)(process.execPath, ['--input-type=module', '-e', code, dir])
})

await test('a record after a torn append starts on its own line', async (t) => {
  const { dir, path } = await auditFixture(t)
  await writeFile(path, '{"torn":', { mode: 0o600 })
  assert.equal(appendKeeperAudit(dir, '{"next":true}\n'), true)
  assert.equal(await readFile(path, 'utf8'), '{"torn":\n{"next":true}\n')
})

void test('a backend with unreadable metadata fails with a typed error (regression)', async () => {
  const custody = new HostCustody(
    {
      get type(): string {
        throw new TypeError('unreadable')
      },
      displayName: 'broken',
      store: () => Promise.resolve(),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(false),
    },
    tmpdir(),
  )
  await assert.rejects(custody.exists('name'), VaultError)
})
