/**
 * The store key rests wrapped under a passphrase, never as a plain key file,
 * unless the development flag is set.
 */

/* eslint-disable @typescript-eslint/no-floating-promises -- node:test it() returns Promise but is not meant to be awaited inside describe() */

import { describe, it } from 'node:test'
import * as assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { VaultKeeper } from '../index.js'

async function withEnv<T>(
  env: Record<string, string | undefined>,
  run: () => Promise<T>,
): Promise<T> {
  const saved: Record<string, string | undefined> = {}
  for (const [name, value] of Object.entries(env)) {
    saved[name] = process.env[name]
    if (value === undefined) Reflect.deleteProperty(process.env, name)
    else process.env[name] = value
  }
  try {
    return await run()
  } finally {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) Reflect.deleteProperty(process.env, name)
      else process.env[name] = value
    }
  }
}

async function openVault(dir: string): Promise<VaultKeeper> {
  await writeFile(
    join(dir, 'config.json'),
    JSON.stringify({
      version: 1,
      backends: [{ type: 'file', enabled: true }],
      keyRotation: { gracePeriodDays: 7 },
      defaults: { ttlMinutes: 60, trustTier: '3' },
    }),
  )
  return VaultKeeper.create({ skipDoctor: true }, dir)
}

describe('store key unlock', () => {
  it('wraps the key under the passphrase and reopens only with it', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'vk-wasm-unlock-'))
    try {
      const locked = { VAULTKEEPER_DEV_PLAIN_KEY: undefined }
      await withEnv({ ...locked, VAULTKEEPER_PASSPHRASE: 'correct horse' }, async () => {
        await (await openVault(dir)).store('a', 'value')
      })
      const key = await readFile(join(dir, 'file', '.key'), 'utf8')
      assert.ok(key.startsWith('vkkey1:argon2id:'))
      await withEnv({ ...locked, VAULTKEEPER_PASSPHRASE: 'correct horse' }, async () => {
        assert.equal(await (await openVault(dir)).retrieve('a'), 'value')
      })
      await withEnv({ ...locked, VAULTKEEPER_PASSPHRASE: 'wrong' }, async () => {
        await assert.rejects(openVault(dir), { name: 'BackendLockedError' })
      })
      await withEnv({ ...locked, VAULTKEEPER_PASSPHRASE: undefined }, async () => {
        await assert.rejects(openVault(dir), { name: 'BackendLockedError' })
      })
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })
})
