/**
 * Cross-client trust-manifest path interoperability tests.
 *
 * Every VaultKeeper client must derive the same physical manifest and lock
 * location from a config path, including paths whose `..` follows a symlink.
 * A lexical normalization would select a different directory and silently
 * split first-use trust between the TypeScript SDK and native CLI.
 */

import { ok } from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import * as fsSync from 'node:fs'
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { VaultKeeper } from 'vaultkeeper'
import type { VaultConfig } from 'vaultkeeper'
import { describe, expect, it } from 'vitest'
import { lockTrustManifest } from '../../../vaultkeeper-wasm/host/trust-lock.js'

/** Configuration sufficient for SDK trust operations without a live backend. */
const TRUST_ONLY_CONFIG: VaultConfig = {
  version: 1,
  backends: [{ type: 'not-registered', enabled: true }],
  keyRotation: { gracePeriodDays: 1 },
  defaults: { ttlMinutes: 5, trustTier: 3 },
}

/** Independent digest used to describe the expected persisted trust identity. */
function sha256Hex(content: string): string {
  return createHash('sha256').update(content).digest('hex')
}

/**
 * Locate the native CLI built by Cargo, honoring the explicit CI override.
 * Returning null lets ordinary TypeScript-only test runs skip this interop gate.
 */
function findRustBinary(): string | null {
  const configured = process.env.VAULTKEEPER_BIN
  if (configured !== undefined && configured !== '') return configured

  const extension = process.platform === 'win32' ? '.exe' : ''
  const testDirectory = path.dirname(fileURLToPath(import.meta.url))
  const workspaceRoot = path.resolve(testDirectory, '..', '..', '..', '..')
  for (const profile of ['debug', 'release']) {
    const candidate = path.join(workspaceRoot, 'target', profile, `vaultkeeper${extension}`)
    if (fsSync.existsSync(candidate)) return candidate
  }
  return null
}

/** Outcome needed to diagnose a failed native approval without losing stderr. */
interface NativeApprovalResult {
  exitCode: number
  stderr: string
}

/** Run one native approval against the supplied config-directory spelling. */
async function approveWithNativeCli(
  binary: string,
  configDir: string,
  executable: string,
): Promise<NativeApprovalResult> {
  return new Promise((resolve) => {
    execFile(
      binary,
      ['approve', '--path', executable],
      { env: { ...process.env, VAULTKEEPER_CONFIG_DIR: configDir } },
      (error, _stdout, stderr) => {
        resolve({
          exitCode: error === null ? 0 : typeof error.code === 'number' ? error.code : 1,
          stderr,
        })
      },
    )
  })
}

/** Read and validate the persisted manifest entry namespace map. */
async function readManifestEntries(configDir: string): Promise<Record<string, unknown>> {
  const raw = await fs.readFile(path.join(configDir, 'trust-manifest.json'), 'utf8')
  const parsed: unknown = JSON.parse(raw)
  ok(
    typeof parsed === 'object' &&
      parsed !== null &&
      'entries' in parsed &&
      typeof parsed.entries === 'object' &&
      parsed.entries !== null,
    'trust manifest has no entries object',
  )
  return { ...parsed.entries }
}

const RUST_BINARY = findRustBinary()

describe.skipIf(RUST_BINARY === null || process.platform === 'win32')(
  'trust manifest path interoperability',
  () => {
    it('shares one filesystem-resolved manifest across TypeScript and native clients', async () => {
      const binary = RUST_BINARY
      ok(binary !== null, 'native CLI binary disappeared after test discovery')

      const root = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-trust-alias-'))
      try {
        const realRoot = path.join(root, 'real')
        const canonicalConfigDir = path.join(realRoot, 'config')
        await fs.mkdir(path.join(realRoot, 'nested'), { recursive: true })
        await fs.mkdir(canonicalConfigDir)
        await fs.symlink(path.join(realRoot, 'nested'), path.join(root, 'link'))

        const aliasConfigDir = `${root}/link/../config`
        const typescriptExecutable = path.join(root, 'typescript-executable')
        const nativeExecutable = path.join(root, 'native-executable')
        const typescriptBytes = 'typescript approved bytes'
        const typescriptHash = sha256Hex(typescriptBytes)
        await fs.writeFile(typescriptExecutable, typescriptBytes)
        await fs.writeFile(nativeExecutable, 'native approved bytes')

        const vault = await VaultKeeper.init({
          skipDoctor: true,
          config: TRUST_ONLY_CONFIG,
          configDir: aliasConfigDir,
        })
        const { release } = await lockTrustManifest(
          path.join(canonicalConfigDir, 'trust-manifest.json.lock'),
        )
        let approvalCompleted = false
        const typescriptApproval = vault.approveExecutable(typescriptExecutable).then(() => {
          approvalCompleted = true
        })
        try {
          await delay(200)
          expect(approvalCompleted, 'TypeScript must wait for the canonical manifest lock').toBe(
            false,
          )
        } finally {
          release()
          await typescriptApproval
        }

        expect(await vault.checkExecutableTrust(typescriptExecutable)).toMatchObject({
          trusted: true,
          hashMismatch: false,
          approvedHashes: [typescriptHash],
        })

        const nativeApproval = await approveWithNativeCli(binary, aliasConfigDir, nativeExecutable)
        expect(nativeApproval, nativeApproval.stderr).toMatchObject({ exitCode: 0 })

        const entries = await readManifestEntries(canonicalConfigDir)
        expect(Object.keys(entries).sort()).toEqual([typescriptExecutable, nativeExecutable].sort())
        await expect(fs.access(path.join(root, 'config'))).rejects.toMatchObject({ code: 'ENOENT' })

        const changedBytes = 'lexical sibling approved bytes'
        const changedHash = sha256Hex(changedBytes)
        await fs.writeFile(typescriptExecutable, changedBytes)
        const lexicalConfigDir = path.join(root, 'config')
        await fs.mkdir(lexicalConfigDir)
        await fs.writeFile(
          path.join(lexicalConfigDir, 'trust-manifest.json'),
          JSON.stringify({
            version: 1,
            entries: {
              [typescriptExecutable]: { hashes: [changedHash], trustTier: 3 },
            },
          }),
        )

        // The lexical sibling must not override the canonical manifest's
        // identity mismatch for this changed executable.
        expect(await vault.checkExecutableTrust(typescriptExecutable)).toMatchObject({
          trusted: false,
          hashMismatch: true,
          approvedHashes: [typescriptHash],
        })
      } finally {
        await fs.rm(root, { recursive: true, force: true })
      }
    })
  },
)
