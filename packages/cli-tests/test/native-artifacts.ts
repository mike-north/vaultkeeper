/** Native test artifact discovery, with a fail-closed mode for CI lanes. */
import { accessSync, constants } from 'node:fs'
import * as path from 'node:path'
import { fileURLToPath } from 'node:url'

/** Select the first executable candidate, or require one when tests cannot skip. */
export function resolveArtifact(candidates: string[], required: boolean): string | null {
  for (const candidate of candidates) {
    try {
      accessSync(candidate, constants.X_OK)
      return candidate
    } catch {
      // Try the next build profile.
    }
  }
  if (required) throw new Error(`Required native artifact unavailable: ${candidates.join(', ')}`)
  return null
}

/** Workspace root, independent of the process's current working directory. */
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..')
const extension = process.platform === 'win32' ? '.exe' : ''

/** Resolve the native CLI; an explicitly configured path must be executable. */
export function findRustBinary(): string | null {
  const configured = process.env.VAULTKEEPER_BIN
  const candidates = configured !== undefined
    ? [configured]
    : ['debug', 'release'].map((profile) =>
        path.join(root, 'target', profile, `vaultkeeper${extension}`),
      )
  return resolveArtifact(
    candidates,
    configured !== undefined || process.env.VAULTKEEPER_REQUIRE_NATIVE_ARTIFACTS === '1',
  )
}

/** Resolve a compiled stub tool used through a test-scoped PATH. */
export function findStubBinary(tool: string): string | null {
  return resolveArtifact(
    [path.join(root, 'target', 'debug', `vk-stub-${tool}${extension}`)],
    process.env.VAULTKEEPER_REQUIRE_NATIVE_ARTIFACTS === '1',
  )
}
