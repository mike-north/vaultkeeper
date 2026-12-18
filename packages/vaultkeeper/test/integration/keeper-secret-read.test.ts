/** The TypeScript SDK hands secret material out only through acknowledged keeper releases. */
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { mkdir, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { AuthorizationDeniedError, VaultKeeper } from '../../src/index.js'

let dir: string
let audit: string
let vault: VaultKeeper
const value = 'secret keeper fixture'
const retrieve = vi.fn(() => Promise.resolve(value))

beforeEach(async () => {
  retrieve.mockClear()
  dir = await mkdtemp(join(tmpdir(), 'vk-ts-read-'))
  audit = join(dir, 'keeper-audit-node.jsonl')
  vault = await VaultKeeper.init({
    configDir: dir,
    skipDoctor: true,
    backend: {
      type: 'fixture',
      displayName: 'Fixture',
      isAvailable: () => Promise.resolve(true),
      store: () => Promise.resolve(),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(true),
      retrieve,
    },
  })
})

afterEach(async () => {
  vi.unstubAllGlobals()
  await rm(dir, { recursive: true, force: true })
})

/** Reproduce the framed digest without retaining clear audit identifiers. */
function digest(...fields: string[]): string {
  const hash = createHash('sha384')
  for (const field of fields) {
    const bytes = Buffer.from(field)
    const length = Buffer.alloc(8)
    length.writeBigUInt64BE(BigInt(bytes.length))
    hash.update(length).update(bytes)
  }
  return hash.digest('hex')
}

it('does not touch setup custody when its decision cannot be acknowledged', async () => {
  await mkdir(audit)
  await expect(vault.setup('asset', { skipTrust: true })).rejects.toBeInstanceOf(
    AuthorizationDeniedError,
  )
  expect(retrieve).not.toHaveBeenCalled()
})

it('withholds a setup token when custody makes the release log unavailable', async () => {
  retrieve.mockImplementationOnce(async () => {
    expect(readFileSync(audit, 'utf8')).toContain('"outcome":"decision"')
    await rm(audit)
    await mkdir(audit)
    return value
  })
  await expect(vault.setup('asset', { skipTrust: true })).rejects.toBeInstanceOf(
    AuthorizationDeniedError,
  )
})

it('binds accessor, fetch and exec releases to the exact operation, asset and token', async () => {
  const jwe = await vault.setup('asset', { skipTrust: true, useLimit: 1 })
  const { token } = await vault.authorize(jwe)
  const accessor = vault.getSecret(token)
  const recordsBeforeRead = readFileSync(audit, 'utf8')
  expect(recordsBeforeRead).not.toContain(
    digest('vaultkeeper-ts-sealed-release-v1', 'read', '"asset"', jwe),
  )
  expect(accessor.read((secret) => secret.toString())).toBe(value)
  const fetch = vi.fn(() => Promise.resolve(new Response('ok')))
  vi.stubGlobal('fetch', fetch)
  await vault.fetch(token, { url: 'https://example.invalid', headers: { secret: '{{secret}}' } })
  await vault.exec(token, {
    command: process.execPath,
    args: ['-e', ''],
    env: { SECRET: '{{secret}}' },
  })
  const records = readFileSync(audit, 'utf8')
  for (const operation of ['read', 'fetch', 'exec']) {
    const matching = records
      .split('\n')
      .filter((line) =>
        line.includes(digest('vaultkeeper-ts-sealed-release-v1', operation, '"asset"', jwe)),
      )
    expect(matching).toHaveLength(2)
    expect(matching[0]).toContain('"outcome":"decision"')
    expect(matching[1]).toContain('"outcome":"released"')
  }
  expect(records).not.toContain(value)
  expect(records).not.toContain(jwe)
})

it('refuses delivery if the log fails after authorization and accessor creation', async () => {
  const jwe = await vault.setup('asset', { skipTrust: true })
  const { token } = await vault.authorize(jwe)
  const accessor = vault.getSecret(token)
  await rm(audit)
  await mkdir(audit)
  const receive = vi.fn<(bytes: Buffer) => void>()
  const fetch = vi.fn(() => Promise.resolve(new Response('ok')))
  vi.stubGlobal('fetch', fetch)
  expect(() => {
    accessor.read(receive)
  }).toThrow(AuthorizationDeniedError)
  await expect(vault.fetch(token, { url: 'https://example.invalid' })).rejects.toBeInstanceOf(
    AuthorizationDeniedError,
  )
  await expect(
    vault.exec(token, { command: process.execPath, args: ['-e', ''] }),
  ).rejects.toBeInstanceOf(AuthorizationDeniedError)
  expect(receive).not.toHaveBeenCalled()
  expect(fetch).not.toHaveBeenCalled()
})
