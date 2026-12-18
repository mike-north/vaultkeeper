import { strict as assert } from 'node:assert'
import { createCipheriv } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { HostSealedSecret } from '../index.js'

// Exported key material must be erased even when decryption cannot be initialized.
void test('sealed delivery clears exported key bytes on success and failure', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'wasm-sealed-key-'))
  try {
    const key = Buffer.alloc(32, 7)
    const iv = Buffer.alloc(12, 3)
    const header = Buffer.from('{"alg":"dir","enc":"A256GCM"}').toString('base64url')
    const cipher = createCipheriv('aes-256-gcm', key, iv)
    cipher.setAAD(Buffer.from(header))
    const ciphertext = Buffer.concat([
      cipher.update(JSON.stringify({ val: 'secret', sub: 'asset', exp: 100 })),
      cipher.final(),
    ])
    const sealed = [
      header,
      '',
      iv.toString('base64url'),
      ciphertext.toString('base64url'),
      cipher.getAuthTag().toString('base64url'),
    ].join('.')
    for (const length of [32, 1]) {
      const exported = Buffer.alloc(length, 7)
      const delivery = await HostSealedSecret.prepare(
        dir,
        'original-token',
        sealed,
        { export: () => exported },
        'asset',
        100,
      )
      if (length === 32)
        assert.equal(
          delivery.release('read', () => 0),
          'secret',
        )
      else assert.throws(() => delivery.release('read', () => 0))
      assert.ok(exported.every((byte) => byte === 0))
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
