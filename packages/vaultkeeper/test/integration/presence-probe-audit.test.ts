/** Presence probes must identify the operation and target they guard. */
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, it } from 'vitest'
import { VaultKeeper } from '../../src/index.js'
import { NotCapableError } from '../../src/errors.js'
import { MockPresenceBackend } from '../helpers/presence-backend.js'

/** Reproduce the keeper's length framing for exact request assertions. */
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

it('binds setup and signing probes to their targets while leaving inspection unscoped', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'vk-probe-audit-'))
  try {
    const backend = new MockPresenceBackend({ presencePerUse: false })
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: dir })
    await vault.createSigningKey('approval', 'ML-DSA-87')
    const token = await vault.authorizeSigningKey('approval')
    await vault.getActiveBackendCapabilities()
    await expect(
      vault.setup('secret', { skipTrust: true, requirePresencePerUse: true }),
    ).rejects.toBeInstanceOf(NotCapableError)
    await expect(
      vault.sign(token, { payload: 'a' }, { requirePresencePerUse: true }),
    ).rejects.toBeInstanceOf(NotCapableError)
    const records = (await readFile(join(dir, 'keeper-audit-node.jsonl'), 'utf8'))
      .trim()
      .split('\n')
      // eslint-disable-next-line @typescript-eslint/consistent-type-assertions -- The keeper owns this record shape.
      .map((line) => JSON.parse(line) as { requestDigest: string })
    const administrative = [
      'vaultkeeper-secret-administration-v1',
      'mock-presence',
      'probe-capabilities',
    ]
    const target = 'signing-key:approval'
    const digests = records.map((record) => record.requestDigest)
    expect(digests).toEqual([
      digest('vaultkeeper-signing-key-enrollment-v1', 'mock-presence', target, 'ML-DSA-87'),
      digest('vaultkeeper-signing-key-lookup-v1', 'mock-presence', target),
      digest(...administrative, '', ''),
      digest(...administrative, 'secret', 'read'),
      expect.any(String),
      digest('vaultkeeper-sign-presence-probe-v1', 'mock-presence', target),
      digests[4],
    ])
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
