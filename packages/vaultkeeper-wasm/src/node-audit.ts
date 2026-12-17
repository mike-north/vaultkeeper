/** Synchronous private, durable audit storage for the Node host. */
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  closeSync,
  constants,
  copyFileSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  mkdtempSync,
  openSync,
  readSync,
  rmSync,
  writeSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { AuthorizationDeniedError } from './errors.js'

/** Separate from the native CLI so concurrent writers need no shared lock. */
const auditFile = 'keeper-audit-node.jsonl'
const flags =
  constants.O_RDWR |
  constants.O_APPEND |
  // Keeps each write durable where Node's permission model disables fsync.
  (process.platform === 'win32' ? 0 : constants.O_SYNC) |
  constants.O_NOFOLLOW |
  constants.O_NONBLOCK |
  constants.O_NOCTTY

/** Only recognized filesystem errors can be handled as expected conditions. */
function errno(error: unknown, code: string): boolean {
  return error instanceof Error && 'code' in error && error.code === code
}

/** Publish an empty file created beneath an ACL-free private staging directory. */
function publishEmpty(path: string): void {
  const stage = mkdtempSync(join(dirname(path), '.vk-audit-'))
  try {
    chmodSync(stage, 0o700)
    if (process.platform === 'darwin' && spawnSync('/bin/chmod', ['-h', '-N', stage]).status !== 0)
      throw refusal(path)
    const source = join(stage, 'audit')
    const fd = openSync(source, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600)
    try {
      try {
        fchmodSync(fd, 0o600)
      } catch (error) {
        if (!errno(error, 'ERR_ACCESS_DENIED')) throw error
        chmodSync(source, 0o600)
      }
      try {
        linkSync(source, path)
      } catch (error) {
        if (errno(error, 'EEXIST')) return
        // An exclusive copy of the empty, ACL-free stage is safe to race
        // with another publisher and does not overwrite an existing entry.
        if (
          ['ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EPERM'].some((code) => errno(error, code)) ||
          (process.platform === 'win32' && errno(error, 'EISDIR'))
        ) {
          try {
            copyFileSync(source, path, constants.COPYFILE_EXCL)
          } catch (copyError) {
            if (!errno(copyError, 'EEXIST')) throw copyError
          }
        } else throw error
      }
    } finally {
      closeSync(fd)
    }
  } finally {
    rmSync(stage, { recursive: true })
  }
}

/** Flush a descriptor. The permission model disables `fsync`; on POSIX the
 * audit descriptor is already synchronous, so only that refusal is tolerated. */
function sync(fd: number): void {
  try {
    fsyncSync(fd)
  } catch (error) {
    if (process.platform === 'win32' || !errno(error, 'ERR_ACCESS_DENIED')) throw error
  }
}

/** Make publication durable where directory descriptors are available. */
function syncDirectory(dir: string): void {
  if (process.platform === 'win32') return
  const fd = openSync(dir, constants.O_RDONLY)
  try {
    sync(fd)
  } finally {
    closeSync(fd)
  }
}

/** Give host consumers an actionable, fail-closed refusal. */
function refusal(path: string): AuthorizationDeniedError {
  return new AuthorizationDeniedError(
    `Could not acknowledge a keeper audit record at ${path}. Ensure the audit file is owner-only and writable, then retry.`,
  )
}

/** @internal Append a complete record in one operation and acknowledge its sync. */
export function appendKeeperAudit(configDir: string, line: string): true {
  const path = resolve(configDir, auditFile)
  const bytes = Buffer.from(line)
  if (line.indexOf('\n') !== line.length - 1 || bytes.length < 2) throw refusal(path)
  try {
    let fd: number
    try {
      fd = openSync(path, flags)
    } catch (error) {
      if (!errno(error, 'ENOENT')) throw error
      publishEmpty(path)
      fd = openSync(path, flags)
    }
    try {
      let metadata = fstatSync(fd)
      // A competing publisher briefly retains its staging link.
      for (let retry = 0; metadata.nlink > 1 && retry < 50; retry++) {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10)
        metadata = fstatSync(fd)
      }
      if (
        !metadata.isFile() ||
        metadata.nlink !== 1 ||
        (process.platform !== 'win32' &&
          (metadata.uid !== process.geteuid?.() || (metadata.mode & 0o7777) !== 0o600))
      )
        throw refusal(path)
      if (process.platform === 'darwin' && spawnSync('/bin/chmod', ['-h', '-N', path]).status !== 0)
        throw refusal(path)
      // A short write leaves an unterminated fragment. Start a new line after
      // one so that every acknowledged record is whole.
      const last = Buffer.alloc(1)
      const size = metadata.size
      const torn = size > 0 && readSync(fd, last, 0, 1, size - 1) === 1 && last[0] !== 0x0a
      const record = torn ? Buffer.concat([Buffer.from('\n'), bytes]) : bytes
      if (writeSync(fd, record, 0, record.length) !== record.length) throw refusal(path)
      sync(fd)
      syncDirectory(dirname(path))
    } finally {
      closeSync(fd)
    }
  } catch {
    throw refusal(path)
  }
  return true
}
