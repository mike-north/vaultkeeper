/**
 * Conformance test runner for the built TypeScript CLI.
 *
 * Loads data-driven test cases exported from `vaultkeeper-conformance` (Rust crate)
 * and runs the shared CLI cases against the published entry point.
 *
 * @see crates/vaultkeeper-conformance/src/lib.rs — case definitions
 * @see crates/vaultkeeper-conformance/tests/run_conformance.rs — Rust-side runner
 */

import { execFile } from 'node:child_process'
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { fileURLToPath } from 'node:url'
import { ConfigValidationError, ExecError } from 'vaultkeeper'
import { describe, it, expect } from 'vitest'
import { matchesOutput, type OutputMatcher } from './matches-output.js'

// ─── Types mirroring the Rust ConformanceCase / OutputMatcher ────

type TypeScriptCase =
  | { type: 'NativeOnly' }
  | { type: 'Shared' }
  | { type: 'SharedWithOutput'; stdout?: OutputMatcher; stderr?: OutputMatcher }

interface ConformanceCase {
  name: string
  typescript: TypeScriptCase
  command: string[]
  stdin: string | null
  needsConfig: boolean
  expectedExitCode: number
  expectedStdout: OutputMatcher
  expectedStderr: OutputMatcher
  expectedConfigFile: OutputMatcher | null
  /** [path relative to the config dir, content] pairs, written before running. */
  extraFiles: [string, string][]
}

// ─── Load cases ──────────────────────────────────────────────────

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const casesPath = path.join(__dirname, 'cases.json')
// eslint-disable-next-line @typescript-eslint/no-unsafe-assignment -- JSON.parse returns any; validated by conformance crate
const cases: ConformanceCase[] = JSON.parse(await fs.readFile(casesPath, 'utf8'))
const cliEntryPoint = fileURLToPath(new URL('../../../cli/dist/bin.js', import.meta.url))
const sharedCases = cases.filter(({ typescript }) => typescript.type !== 'NativeOnly')

// ─── Default test config ─────────────────────────────────────────

const DEFAULT_CONFIG = JSON.stringify(
  {
    version: 1,
    backends: [{ type: 'file', enabled: true }],
    keyRotation: { gracePeriodDays: 7 },
    defaults: { ttlMinutes: 60, trustTier: '3' },
  },
  null,
  2,
)

// ─── Fixture path validation ──────────────────────────────────────

/**
 * Reject any `extraFiles` path that is absolute or contains a
 * parent-directory (`..`) segment, so a malicious/malformed conformance case
 * can never write outside the case's isolated temp directory.
 */
function validateExtraFilePath(relPath: string): void {
  if (path.isAbsolute(relPath)) {
    throw new ConfigValidationError(
      `extraFiles path ${JSON.stringify(relPath)} must be relative, not absolute`,
      'extraFiles',
    )
  }
  // Mirrors the Rust runner's `Component::Normal`-only rule: every segment
  // must be a plain name, so '.', '..', and empty segments are all rejected.
  const segments = relPath.split(/[/\\]/)
  const isSafeRelative =
    segments.length > 0 && segments.every((s) => s !== '' && s !== '.' && s !== '..')
  if (!isSafeRelative) {
    throw new ConfigValidationError(
      `extraFiles path ${JSON.stringify(relPath)} must be relative and contain no '.', '..', or empty path segments`,
      'extraFiles',
    )
  }
}

// ─── Run a single case ───────────────────────────────────────────

interface RunResult {
  stdout: string
  stderr: string
  exitCode: number
  /** Contents of config.json after the run, or null if it doesn't exist. */
  configFileContent: string | null
}

async function runCase(testCase: ConformanceCase): Promise<RunResult> {
  const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-conformance-'))
  const configPath = path.join(configDir, 'config.json')

  try {
    if (testCase.needsConfig) {
      await fs.writeFile(configPath, DEFAULT_CONFIG + '\n', {
        mode: 0o600,
      })
    }

    for (const [relPath, content] of testCase.extraFiles) {
      validateExtraFilePath(relPath)
      const filePath = path.join(configDir, relPath)
      await fs.mkdir(path.dirname(filePath), { recursive: true })
      await fs.writeFile(filePath, content)
    }

    const { stdout, stderr, exitCode } = await new Promise<Omit<RunResult, 'configFileContent'>>(
      (resolve, reject) => {
        const args = testCase.command.map((arg) =>
          arg === '__SELF_BINARY__' ? cliEntryPoint : arg,
        )

        const child = execFile(
          process.execPath,
          [cliEntryPoint, ...args],
          {
            timeout: 15_000,
            env: {
              ...process.env,
              VAULTKEEPER_CONFIG_DIR: configDir,
              HOME: configDir,
              USERPROFILE: configDir,
            },
          },
          (error, stdout, stderr) => {
            if (error === null) {
              resolve({ stdout, stderr, exitCode: 0 })
            } else if (typeof error.code === 'number') {
              resolve({ stdout, stderr, exitCode: error.code })
            } else {
              reject(new ExecError(error.message, cliEntryPoint))
            }
          },
        )

        if (child.stdin !== null) {
          // A usage error may close the pipe before the child reads stdin.
          child.stdin.on('error', (error: NodeJS.ErrnoException) => {
            if (error.code !== 'EPIPE')
              reject(new ExecError(`stdin: ${error.message}`, cliEntryPoint))
          })
          if (testCase.stdin !== null) {
            child.stdin.write(testCase.stdin)
          }
          child.stdin.end()
        }
      },
    )

    let configFileContent: string | null = null
    if (testCase.expectedConfigFile !== null) {
      configFileContent = await fs.readFile(configPath, 'utf8').catch(() => null)
    }

    return { stdout, stderr, exitCode, configFileContent }
  } finally {
    await fs.rm(configDir, { recursive: true, force: true })
  }
}

// ─── Test suite ──────────────────────────────────────────────────

describe('validateExtraFilePath', () => {
  it('accepts a plain relative path', () => {
    expect(() => {
      validateExtraFilePath('profiles/empty-profile.json')
    }).not.toThrow()
  })

  it('rejects an absolute path', () => {
    expect(() => {
      validateExtraFilePath('/etc/passwd')
    }).toThrow(/must be relative/)
  })

  it('rejects a parent-directory traversal', () => {
    expect(() => {
      validateExtraFilePath('../../etc/passwd')
    }).toThrow(/\.\./)
  })

  it('rejects a parent-directory segment in the middle of the path', () => {
    expect(() => {
      validateExtraFilePath('profiles/../../escape.json')
    }).toThrow(/\.\./)
  })

  it('rejects an empty path', () => {
    expect(() => {
      validateExtraFilePath('')
    }).toThrow()
  })

  it("rejects a leading './' current-directory segment", () => {
    expect(() => {
      validateExtraFilePath('./profiles/x.json')
    }).toThrow(/'\.'/)
  })

  it("rejects a './' segment in the middle of the path", () => {
    expect(() => {
      validateExtraFilePath('a/./b')
    }).toThrow(/'\.'/)
  })

  it('rejects a doubled path separator (empty segment)', () => {
    expect(() => {
      validateExtraFilePath('a//b')
    }).toThrow(/empty/)
  })
})

describe('TypeScript CLI conformance', () => {
  it.each(sharedCases.map((c): [string, ConformanceCase] => [c.name, c]))(
    '%s',
    async (_name, testCase) => {
      const result = await runCase(testCase)
      const errors: string[] = []
      const overrides =
        testCase.typescript.type === 'SharedWithOutput' ? testCase.typescript : undefined
      const expectedStdout = overrides?.stdout ?? testCase.expectedStdout
      const expectedStderr = overrides?.stderr ?? testCase.expectedStderr

      // Check exit code (-1 means don't check)
      if (testCase.expectedExitCode !== -1 && result.exitCode !== testCase.expectedExitCode) {
        errors.push(
          `exit code: expected ${String(testCase.expectedExitCode)}, got ${String(result.exitCode)}`,
        )
      }

      if (!matchesOutput(expectedStdout, result.stdout)) {
        errors.push(
          `stdout mismatch: expected ${JSON.stringify(expectedStdout)}, got ${JSON.stringify(result.stdout.slice(0, 200))}`,
        )
      }

      if (!matchesOutput(expectedStderr, result.stderr)) {
        errors.push(
          `stderr mismatch: expected ${JSON.stringify(expectedStderr)}, got ${JSON.stringify(result.stderr.slice(0, 200))}`,
        )
      }

      if (testCase.expectedConfigFile !== null) {
        if (result.configFileContent === null) {
          errors.push('config file mismatch: expected config.json to exist, but it was not found')
        } else if (!matchesOutput(testCase.expectedConfigFile, result.configFileContent)) {
          errors.push(
            `config file mismatch: expected ${JSON.stringify(testCase.expectedConfigFile)}, got ${JSON.stringify(result.configFileContent.slice(0, 300))}`,
          )
        }
      }

      if (errors.length > 0) {
        const detail = [
          `stdout: ${JSON.stringify(result.stdout.slice(0, 300))}`,
          `stderr: ${JSON.stringify(result.stderr.slice(0, 300))}`,
          `exit: ${String(result.exitCode)}`,
        ].join('\n  ')

        expect.fail(`${errors.join('\n')}\n  ${detail}`)
      }
    },
  )
})
