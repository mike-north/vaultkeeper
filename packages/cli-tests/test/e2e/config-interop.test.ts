/**
 * Cross-package interop UAT for the config wire format (issue #200).
 *
 * A config directory produced by the documented `vaultkeeper config init` flow
 * must be readable by every consumer that reads it: the TS library
 * (`vaultkeeper`) and the WASM SDK (`@vaultkeeper/wasm`, backed by Rust core).
 * The regression this guards: `config init` writes `"trustTier": 3` as a bare
 * JSON number (matching the README example), but the Rust-core reader used to
 * require a string-encoded number, so `createVaultKeeper()` threw
 * `Failed to parse config` on a CLI-produced config dir.
 *
 * This test round-trips a *real* `config init` output — it does not hand-write
 * the config — so it fails if the CLI writer and any reader ever diverge again.
 */
import { describe, it, expect, afterEach } from 'vitest'
import * as crypto from 'node:crypto'
import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import { createCliTestEnv } from '@vaultkeeper/cli-test-helpers'
import type { CliTestEnv } from '@vaultkeeper/cli-test-helpers'
import { loadConfig } from 'vaultkeeper'
import { createVaultKeeper } from '@vaultkeeper/wasm'
import { FileBackend } from '../../../vaultkeeper/src/backend/file-backend.js'

/** Encode the AES-GCM envelope shared by Rust and TypeScript file storage. */
function fileEnvelope(key: Buffer, plaintext: string): string {
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
  return [iv, cipher.getAuthTag(), ciphertext].map((part) => part.toString('base64')).join(':')
}

describe('config init cross-package interop (issue #200)', () => {
  let env: CliTestEnv | undefined

  afterEach(async () => {
    if (env !== undefined) {
      await env.cleanup()
      env = undefined
    }
  })

  /** Create an env and remove the config.json that createCliTestEnv seeds. */
  async function freshEnv(): Promise<CliTestEnv> {
    const created = await createCliTestEnv()
    await fs.rm(path.join(created.configDir, 'config.json'))
    return created
  }

  it('writes trustTier as a bare JSON number, the canonical wire form', async () => {
    env = await freshEnv()
    const result = await env.run(['config', 'init', '--backend', 'file'])
    expect(result.exitCode).toBe(0)

    // Assert against the raw text: the field must be a number token (`3`),
    // never a quoted string (`"3"`). This is the canonical form the README
    // and TS library also use.
    const raw = await fs.readFile(path.join(env.configDir, 'config.json'), 'utf8')
    expect(raw).toMatch(/"trustTier":\s*3\b/)
    expect(raw).not.toMatch(/"trustTier":\s*"3"/)

    const parsed: unknown = JSON.parse(raw)
    expect(parsed).toMatchObject({ defaults: { trustTier: 3 } })
  })

  it('the TS library loadConfig() reads a config init directory', async () => {
    env = await freshEnv()
    const result = await env.run(['config', 'init', '--backend', 'file'])
    expect(result.exitCode).toBe(0)

    const config = await loadConfig(env.configDir)
    expect(config.version).toBe(1)
    expect(config.defaults.trustTier).toBe(3)
  })

  it('the WASM SDK createVaultKeeper() reads a config init directory', async () => {
    env = await freshEnv()
    const result = await env.run(['config', 'init', '--backend', 'file'])
    expect(result.exitCode).toBe(0)

    // Before the fix this threw `VaultError: Failed to parse config` because the
    // Rust-core reader rejected the numeric trustTier.
    const vault = await createVaultKeeper({ skipDoctor: true }, env.configDir)
    try {
      expect(vault.config().version).toBe(1)
    } finally {
      vault.dispose()
    }
  })
})

describe('configured file storage cross-package interop (issue #422)', () => {
  let env: CliTestEnv | undefined

  afterEach(async () => {
    if (env !== undefined) {
      await env.cleanup()
      env = undefined
    }
  })

  it('lets TypeScript retrieve and delete a WASM secret stored in the signing directory', async () => {
    env = await createCliTestEnv()
    const storageDir = path.join(env.configDir, 'signing')
    await fs.writeFile(
      path.join(env.configDir, 'config.json'),
      JSON.stringify({
        version: 1,
        backends: [{ type: 'file', enabled: true, path: storageDir }],
        keyRotation: { gracePeriodDays: 7 },
        defaults: { ttlMinutes: 60, trustTier: 3 },
      }),
    )

    const wasmVault = await createVaultKeeper({ skipDoctor: true }, env.configDir)
    try {
      await wasmVault.store('shared', 'wasm-written-value')
    } finally {
      wasmVault.dispose()
    }

    // A shared native signing directory uses the secret-only suffix so an
    // equal signing-key id remains a separate resource in the same directory.
    expect(await fs.readdir(storageDir)).toContain('736861726564.sec')

    const wrapKey = crypto.randomBytes(32)
    const sealKey = Buffer.from(
      crypto.hkdfSync(
        'sha256',
        wrapKey,
        Buffer.alloc(0),
        Buffer.from('vaultkeeper-core/backend/file/signing-key/v1', 'utf8'),
        32,
      ),
    )
    const { privateKey } = crypto.generateKeyPairSync('ed25519')
    const exportedPrivateKey = privateKey.export({ type: 'pkcs8', format: 'pem' })
    const privateKeyPem =
      typeof exportedPrivateKey === 'string'
        ? exportedPrivateKey
        : exportedPrivateKey.toString('utf8')
    const signingEnvelope = fileEnvelope(sealKey, privateKeyPem)
    try {
      await fs.writeFile(path.join(env.configDir, '.keys.wrap'), wrapKey, { mode: 0o600 })
      await fs.writeFile(path.join(storageDir, '736861726564.enc'), signingEnvelope, {
        mode: 0o600,
      })
    } finally {
      wrapKey.fill(0)
      sealKey.fill(0)
    }

    const typescriptBackend = new FileBackend(storageDir, env.configDir)
    await expect(typescriptBackend.retrieve('shared')).resolves.toBe('wasm-written-value')
    await expect(typescriptBackend.list()).resolves.toEqual(['shared'])
    await expect(typescriptBackend.exists('shared')).resolves.toBe(true)
    await typescriptBackend.delete('shared')
    await expect(typescriptBackend.list()).resolves.toEqual([])
    await expect(typescriptBackend.exists('shared')).resolves.toBe(false)
    await expect(typescriptBackend.retrieve('shared')).rejects.toThrow('Secret not found')
    await expect(typescriptBackend.delete('shared')).rejects.toThrow('Secret not found')
    await expect(fs.readFile(path.join(storageDir, '736861726564.enc'), 'utf8')).resolves.toBe(
      signingEnvelope,
    )

    await typescriptBackend.store('shared', 'typescript-recreated-value')
    await expect(typescriptBackend.retrieve('shared')).resolves.toBe('typescript-recreated-value')
    await expect(fs.readFile(path.join(storageDir, '736861726564.enc'), 'utf8')).resolves.toBe(
      signingEnvelope,
    )
  })
})
