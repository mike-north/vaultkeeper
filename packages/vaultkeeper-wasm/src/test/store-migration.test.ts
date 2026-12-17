/**
 * The store migrator runs in the Rust core and is exposed as pure functions
 * over a vault of still-encrypted entries. These tests drive it through the
 * wasm build with entries sealed the way an older store wrote them.
 */

/* eslint-disable @typescript-eslint/no-floating-promises -- node:test it() returns Promise but is not meant to be awaited inside describe() */

import { describe, it } from 'node:test'
import * as assert from 'node:assert/strict'
import * as crypto from 'node:crypto'
import { migrateStoreVault, verifyStoreVault } from '../store-migration.js'

const KEY = crypto.randomBytes(32)

/** An entry envelope in the first format: `iv:tag:ciphertext`, no associated data. */
function legacyEnvelope(plaintext: string): string {
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv, { authTagLength: 16 })
  const sealed = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
  return [iv, cipher.getAuthTag(), sealed].map((part) => part.toString('base64')).join(':')
}

interface VaultShape {
  version: number
  entries: { id: string; envelope: string }[]
}

function parseVault(json: string): VaultShape {
  const parsed: unknown = JSON.parse(json)
  assert.ok(
    typeof parsed === 'object' && parsed !== null && 'version' in parsed && 'entries' in parsed,
  )
  const { version, entries } = parsed
  assert.ok(typeof version === 'number' && Array.isArray(entries))
  return {
    version,
    entries: entries.map((entry: unknown) => {
      assert.ok(typeof entry === 'object' && entry !== null && 'id' in entry && 'envelope' in entry)
      const { id, envelope } = entry
      assert.ok(typeof id === 'string' && typeof envelope === 'string')
      return { id, envelope }
    }),
  }
}

function vaultOf(...entries: [string, string][]): string {
  const vault: VaultShape = {
    version: 1,
    entries: entries.map(([id, text]) => ({ id, envelope: legacyEnvelope(text) })),
  }
  return JSON.stringify(vault)
}

describe('store migration', () => {
  it('upgrades older entries and the result verifies under each id', async () => {
    const migrated = await migrateStoreVault(KEY, vaultOf(['alpha', 'one'], ['beta', 'two']))
    const parsed = parseVault(migrated)
    assert.equal(parsed.version, 2)
    for (const entry of parsed.entries) assert.ok(entry.envelope.startsWith('v2:'))
    await verifyStoreVault(KEY, migrated)
  })

  it('rejects a vault whose entries were swapped after migration', async () => {
    const migrated = parseVault(
      await migrateStoreVault(KEY, vaultOf(['alpha', 'one'], ['beta', 'two'])),
    )
    const [first, second] = migrated.entries
    assert.ok(first && second)
    const swapped = {
      ...migrated,
      entries: [
        { id: first.id, envelope: second.envelope },
        { id: second.id, envelope: first.envelope },
      ],
    }
    await assert.rejects(verifyStoreVault(KEY, JSON.stringify(swapped)))
  })

  it('refuses an entry that does not authenticate under the key', async () => {
    const other = crypto.randomBytes(32)
    await assert.rejects(migrateStoreVault(other, vaultOf(['alpha', 'one'])))
  })

  it('refuses a vault from a future format version', async () => {
    const future = JSON.stringify({ version: 99, entries: [] })
    await assert.rejects(migrateStoreVault(KEY, future))
  })
})
