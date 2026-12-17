/** Presence probes must identify the operation and target they guard. */
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, it } from 'vitest'
import { VaultKeeper } from '../../src/index.js'
import { NotCapableError } from '../../src/errors.js'
import { MockPresenceBackend } from '../helpers/presence-backend.js'

/** Reproduce the documented length-framed administrative digest. */
function digest(target: string, operation: string): string {
  const hash = createHash('sha384')
  for (const field of [
    'vaultkeeper-secret-administration-v1',
    'mock-presence',
    'probe-capabilities',
    target,
    operation,
  ]) {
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
    expect(records.map((record) => record.requestDigest)).toEqual([
      digest('', ''),
      digest('secret', 'read'),
      digest('signing-key:approval', 'sign'),
    ])
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
