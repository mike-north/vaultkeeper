/**
 * Packaging test for issue #311 acceptance criterion 7: asserts
 * `@vaultkeeper/test-helpers` — the home of `PresenceSimulatorBackend`, a
 * presence forger deliberately kept unreachable from production (see
 * `packages/test-helpers/src/presence-simulator-backend.ts`) — appears in no
 * runtime dependency graph anywhere in this monorepo.
 *
 * Scans the production `dependencies` field of each workspace package.
 * `devDependencies` and `peerDependencies` can reference the test helpers.
 * The installed-tree check lives in dependency-closure.test.ts.
 *
 * See https://github.com/mike-north/vaultkeeper/issues/311 and the accepted
 * shape proposal on https://github.com/mike-north/vaultkeeper/issues/307.
 */
import { describe, it, expect } from 'vitest'
import { readdir, readFile } from 'node:fs/promises'
import * as path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, '..', '..', '..', '..')

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype &&
    Object.getOwnPropertySymbols(value).length === 0
  )
}

interface MinimalPackageJson {
  name: string
  dependencies?: Record<string, string>
}

function isMinimalPackageJson(value: unknown): value is MinimalPackageJson {
  if (!isPlainObject(value) || typeof value.name !== 'string') {
    return false
  }
  if (value.dependencies !== undefined) {
    if (!isPlainObject(value.dependencies)) {
      return false
    }
    if (!Object.values(value.dependencies).every((v) => typeof v === 'string')) {
      return false
    }
  }
  return true
}

const TEST_HELPERS_PACKAGE_NAME = '@vaultkeeper/test-helpers'

describe('@vaultkeeper/test-helpers — never a runtime dependency', () => {
  it('is absent from the production `dependencies` field of every package in the workspace', async () => {
    const packagesDir = path.join(repoRoot, 'packages')
    const packageDirs = await readdir(packagesDir, { withFileTypes: true })

    const offenders: string[] = []
    for (const entry of packageDirs) {
      if (!entry.isDirectory()) {
        continue
      }
      const packageJsonPath = path.join(packagesDir, entry.name, 'package.json')
      let raw: string
      try {
        raw = await readFile(packageJsonPath, 'utf8')
      } catch {
        continue
      }
      const parsed: unknown = JSON.parse(raw)
      if (!isMinimalPackageJson(parsed)) {
        throw new Error(`Malformed package.json for packages/${entry.name}`)
      }
      if (
        parsed.dependencies !== undefined &&
        Object.prototype.hasOwnProperty.call(parsed.dependencies, TEST_HELPERS_PACKAGE_NAME)
      ) {
        offenders.push(parsed.name)
      }
    }

    expect(
      offenders,
      `${TEST_HELPERS_PACKAGE_NAME} must never appear in a production "dependencies" ` +
        `field — found in: ${offenders.join(', ')}`,
    ).toEqual([])
  })
})
