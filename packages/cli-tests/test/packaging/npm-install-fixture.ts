/**
 * Builds and installs tarballs for isolated consumer projects.
 */
import { ok } from 'node:assert/strict'
import { execFile } from 'node:child_process'
import * as path from 'node:path'
import { promisify } from 'node:util'

const execFileAsync = promisify(execFile)

/** pnpm resolves workspace ranges before the tarballs leave the workspace. */
export async function packTarball(packageDir: string, destDir: string): Promise<string> {
  const { stdout } = await execFileAsync(
    'pnpm',
    ['pack', '--pack-destination', destDir, '--json'],
    { cwd: packageDir },
  )
  const output: unknown = JSON.parse(stdout)
  const message = `Unexpected pnpm pack output for ${packageDir}: ${stdout}`
  ok(typeof output === 'object' && output !== null && !Array.isArray(output), message)

  // pnpm versions have emitted either a full `filename` or a `tarball` basename.
  const filename = 'filename' in output ? output.filename : undefined
  const tarball = 'tarball' in output ? output.tarball : undefined
  ok(filename === undefined || typeof filename === 'string', message)
  ok(tarball === undefined || typeof tarball === 'string', message)
  const tarballPath = filename ?? tarball
  ok(tarballPath !== undefined, message)
  return path.resolve(destDir, tarballPath)
}

/**
 * The parent package manager can export an npmrc `allow-scripts` setting into
 * script environments. npm treats that environment setting like a CLI flag and
 * rejects it for project installs. Drop only that inherited override so npm
 * still reads its normal config files and applies its usual lifecycle policy.
 */
export async function installTarballs(projectDir: string, ...tarballs: string[]): Promise<void> {
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => !/^npm_config_allow[-_]scripts$/i.test(key)),
  )
  await execFileAsync('npm', ['install', '--no-save', '--no-audit', '--no-fund', ...tarballs], {
    cwd: projectDir,
    env,
  })
}
