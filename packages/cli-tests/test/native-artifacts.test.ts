/** Tests the native artifact availability contract independently of Cargo output. */
import { mkdtempSync, writeFileSync, chmodSync, rmSync } from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import { findRustBinary, resolveArtifact } from './native-artifacts.js'

describe('native artifact discovery', () => {
  it('returns a present executable in either mode', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'vk-artifact-'))
    try {
      const binary = path.join(dir, 'binary')
      writeFileSync(binary, 'fixture')
      chmodSync(binary, 0o755)
      expect(resolveArtifact([binary], false)).toBe(binary)
      expect(resolveArtifact([binary], true)).toBe(binary)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('skips missing artifacts locally and fails when required', () => {
    const missing = path.join(os.tmpdir(), 'vk-nonexistent-artifact', 'binary')
    expect(resolveArtifact([missing], false)).toBeNull()
    expect(() => resolveArtifact([missing], true)).toThrow(/native artifact/i)
  })

  it('requires an explicitly configured binary even when native artifacts are optional', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'vk-artifact-'))
    try {
      const binary = path.join(dir, 'binary')
      vi.stubEnv('VAULTKEEPER_REQUIRE_NATIVE_ARTIFACTS', '0')
      vi.stubEnv('VAULTKEEPER_BIN', binary)
      expect(() => findRustBinary()).toThrow(/native artifact/i)
      writeFileSync(binary, 'fixture', { mode: 0o755 })
      expect(findRustBinary()).toBe(binary)
      vi.stubEnv('VAULTKEEPER_BIN', '')
      expect(() => findRustBinary()).toThrow(/native artifact/i)
    } finally {
      vi.unstubAllEnvs()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it.skipIf(process.platform === 'win32')('rejects a non-executable artifact when required', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'vk-artifact-'))
    try {
      const binary = path.join(dir, 'binary')
      writeFileSync(binary, 'fixture', { mode: 0o600 })
      expect(resolveArtifact([binary], false)).toBeNull()
      expect(() => resolveArtifact([binary], true)).toThrow(/native artifact/i)
      vi.stubEnv('VAULTKEEPER_REQUIRE_NATIVE_ARTIFACTS', '0')
      vi.stubEnv('VAULTKEEPER_BIN', binary)
      expect(() => findRustBinary()).toThrow(/native artifact/i)
    } finally {
      vi.unstubAllEnvs()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
