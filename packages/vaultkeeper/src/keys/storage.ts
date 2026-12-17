/**
 * Persistence for {@link KeyManager} state.
 *
 * @remarks
 * Key material is written under the vaultkeeper config directory, encrypted at
 * rest with AES-256-GCM via the shared {@link encryptGcm}/{@link decryptGcm}
 * helpers (the same authenticated cipher the {@link FileBackend} uses — no
 * bespoke crypto). Two owner-only (mode `0o600`) files are used:
 *
 * - `keys.enc` — the AES-256-GCM envelope of the JSON-serialized key state.
 * - `.keys.wrap` — the random 32-byte wrapping key that protects `keys.enc`.
 *
 * Persisting key material lets a JWE minted by one CLI process be authorized by
 * a later process within the token's validity window: the `kid` a token embeds
 * still resolves to a known key after the minting process exits. Without this,
 * every process generated fresh keys, so a cached token always failed
 * authorization with {@link KeyRevokedError}.
 *
 * @internal
 */

import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import {
  authenticatesUnderKeyFile,
  entryIdFromPath,
  encryptGcm,
  decryptGcm,
  hardLinkedFile,
  openWrapKeyUnlessSealed,
  readFileThroughHandle,
  readRegularFile,
  readWrapKey,
} from '../util/at-rest.js'
import {
  afterPublicationSettles,
  hasErrorCode,
  makeOwnerOnlyDir,
  publishKeyFile,
  settleExistingFile,
} from '../util/publish-file.js'
import { DecryptionError, FilesystemError, toFilesystemError } from '../errors.js'
import { KeyManager } from './manager.js'
import { withKeyStateLock } from './state-lock.js'
import type { KeyMaterial, KeyStateSnapshot } from './types.js'

const KEY_STATE_FILE = 'keys.enc'
const KEY_WRAP_FILE = '.keys.wrap'

/**
 * Identity and attributes of the regular file published at the token-key path.
 *
 * @internal
 */
export interface KeyStateFingerprint {
  readonly dev: bigint
  readonly ino: bigint
  readonly size: bigint
  readonly mtimeNs: bigint
}

/**
 * Sample the same target as the key-state reader in one stat. Atomic replacement
 * changes the inode even when two envelopes have the same size and timestamp.
 *
 * @internal
 */
export async function statKeyState(configDir: string): Promise<KeyStateFingerprint | undefined> {
  const statePath = path.join(configDir, KEY_STATE_FILE)
  // Linking does not change the stored fingerprint. Check the count in the
  // same stat before allowing the vault to reuse cached state for that inode.
  const sample = async (): Promise<KeyStateFingerprint> => {
    const { nlink, dev, ino, size, mtimeNs } = await fs.stat(statePath, { bigint: true })
    if (nlink > 1n) throw hardLinkedFile(statePath, 'key state file')
    return { dev, ino, size, mtimeNs }
  }
  const fingerprint = await sample()
    .catch((err: unknown) => {
      if (err instanceof FilesystemError && err.code === 'EMLINK') {
        return afterPublicationSettles(statePath, sample)
      }
      throw err
    })
    .catch((err: unknown) => {
      if (hasErrorCode(err, 'ENOENT')) return undefined
      throw keyStateReadFailure(statePath, 'check', err)
    })
  if (fingerprint === undefined) return undefined
  if (fingerprint.ino === 0n) {
    throw new FilesystemError(
      `Cannot check token keys at ${statePath}: the filesystem did not report a file identity. ` +
        'Use a filesystem that reports file identities for the vault configuration and retry.',
      statePath,
      'read',
    )
  }
  return fingerprint
}

/**
 * Read only published state. A disappeared store must never initialize a new key.
 *
 * @internal
 */
export async function reloadKeyState(configDir: string): Promise<KeyStateSnapshot> {
  const statePath = path.join(configDir, KEY_STATE_FILE)
  const snapshot = await loadKeyState(configDir).catch((err: unknown) => {
    if (err instanceof FilesystemError) throw keyStateReadFailure(statePath, 'reload', err)
    throw err
  })
  if (snapshot === undefined) throw keyStateReadFailure(statePath, 'reload')
  return snapshot
}

/** Explain how to recover access without creating a replacement store on the read path. */
function keyStateReadFailure(
  statePath: string,
  action: 'check' | 'reload',
  cause?: unknown,
): FilesystemError {
  // A hard-link refusal already names the affected inode's path and how to recover it.
  if (cause instanceof FilesystemError && cause.code === 'EMLINK') return cause
  const detail = cause instanceof Error ? cause.message : 'the key state file is missing'
  return new FilesystemError(
    `Cannot ${action} token keys at ${statePath}: ${detail.replace(/\.+$/, '')}. ` +
      'Restore access to keys.enc and .keys.wrap, or restore both from the same backup, then retry.',
    statePath,
    'read',
    cause,
  )
}

/**
 * Require an existing store for calls on an already-initialized vault.
 *
 * @internal
 */
export async function checkKeyState(configDir: string): Promise<KeyStateFingerprint> {
  const fingerprint = await statKeyState(configDir)
  if (fingerprint === undefined)
    throw keyStateReadFailure(path.join(configDir, KEY_STATE_FILE), 'check')
  return fingerprint
}

/** On-disk JSON shape for a single key (raw bytes base64-encoded). */
interface RawKeyMaterial {
  id: string
  key: string
  createdAt: string
}

/** On-disk JSON shape for the whole key state. */
interface RawKeyState {
  version: number
  current: RawKeyMaterial
  previous?: RawKeyMaterial
  gracePeriodExpiresAt?: number
}

function serializeKey(key: KeyMaterial): RawKeyMaterial {
  return {
    id: key.id,
    key: Buffer.from(key.key.buffer, key.key.byteOffset, key.key.byteLength).toString('base64'),
    createdAt: key.createdAt.toISOString(),
  }
}

/**
 * Type guard for a single {@link RawKeyMaterial}. Validates every field so a
 * corrupt or truncated file is treated as "no persisted state" rather than
 * yielding a malformed key.
 */
function isRawKeyMaterial(value: unknown): value is RawKeyMaterial {
  if (typeof value !== 'object' || value === null) return false
  if (!('id' in value) || typeof value.id !== 'string' || value.id === '') return false
  if (!('key' in value) || typeof value.key !== 'string' || value.key === '') return false
  if (!('createdAt' in value) || typeof value.createdAt !== 'string') return false
  return true
}

function deserializeKey(raw: RawKeyMaterial): KeyMaterial | undefined {
  const bytes = Buffer.from(raw.key, 'base64')
  const createdAt = new Date(raw.createdAt)
  if (bytes.byteLength !== 32 || Number.isNaN(createdAt.getTime())) {
    bytes.fill(0)
    return undefined
  }
  return {
    id: raw.id,
    key: new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength),
    createdAt,
  }
}

/**
 * Type guard for {@link RawKeyState}.
 */
function isRawKeyState(value: unknown): value is RawKeyState {
  if (typeof value !== 'object' || value === null) return false
  if (!('version' in value) || typeof value.version !== 'number') return false
  if (!('current' in value) || !isRawKeyMaterial(value.current)) return false
  if ('previous' in value && value.previous !== undefined && !isRawKeyMaterial(value.previous)) {
    return false
  }
  if (
    'gracePeriodExpiresAt' in value &&
    value.gracePeriodExpiresAt !== undefined &&
    typeof value.gracePeriodExpiresAt !== 'number'
  ) {
    return false
  }
  return true
}

/**
 * An existing `keys.enc` that cannot be authenticated or parsed fails closed:
 * replacing it would discard its revocation state. Say how to recover.
 */
function unusableKeyState(reason: string, statePath: string): DecryptionError {
  return new DecryptionError(
    `${reason}. ${statePath} exists but cannot be authenticated or parsed with .keys.wrap, ` +
      'so vaultkeeper will not replace it. Restore keys.enc and .keys.wrap, together with the ' +
      'signing/ identities sealed under .keys.wrap, from the same backup, or ' +
      'delete keys.enc to start a fresh key state; every token issued so far then stops working',
    statePath,
  )
}

/**
 * Largest `keys.enc` read. Far above any real store (two keys plus the Rust
 * core's revocation metadata), so only a file that is not a key store is
 * refused, without being read into memory.
 */
const MAX_STATE_FILE_BYTES = 16 * 1024 * 1024

/**
 * Read `keys.enc` through one non-blocking handle, refusing anything but a
 * regular file (issue #383): a directory, FIFO or device there is not a key
 * store, but it is not an absent one either, so it must neither be read as
 * one nor replaced. Links are followed, as the Rust core follows them.
 *
 * @returns The envelope, or `undefined` when nothing exists at the path (or
 *   a link there names a missing file).
 */
async function readStateFile(
  statePath: string,
  settleHardLinks = true,
): Promise<string | undefined> {
  const result = await readFileThroughHandle(statePath, 'key state file', {
    follow: true,
    maxBytes: MAX_STATE_FILE_BYTES,
    settleHardLinks,
  })
  switch (result.kind) {
    case 'absent':
      return undefined
    case 'not-regular':
      throw new DecryptionError(
        `${statePath} is not a regular file, so vaultkeeper will not read or replace it. ` +
          'Move it aside and restore keys.enc and .keys.wrap, together with the signing/ ' +
          'identities sealed under .keys.wrap, from the same backup, or remove it to start a ' +
          'fresh key state; every token issued so far then stops working',
        statePath,
      )
    case 'too-large':
      throw unusableKeyState(
        `Key state file is larger than ${String(MAX_STATE_FILE_BYTES)} bytes`,
        statePath,
      )
    case 'file':
      return result.data.toString('utf8')
  }
}

/**
 * Load persisted key state from `configDir`, or `undefined` when no valid state
 * exists yet (first run).
 * @internal
 */
export async function loadKeyState(configDir: string): Promise<KeyStateSnapshot | undefined> {
  return (await readKeyState(configDir))?.snapshot
}

/**
 * The decoded store: its usable key material, the exact plaintext JSON, and
 * the sealed envelope it was read from.
 */
interface LoadedKeyState {
  snapshot: KeyStateSnapshot
  json: string
  sealed: string
}

async function readKeyState(configDir: string): Promise<LoadedKeyState | undefined> {
  const statePath = path.join(configDir, KEY_STATE_FILE)

  let envelope = await readStateFile(statePath)
  if (envelope === undefined) {
    try {
      // A dangling symlink occupies the destination even though reading it
      // reports it absent; it must not trigger creation of a wrapping key.
      await fs.lstat(statePath)
    } catch (probeError) {
      if (hasErrorCode(probeError, 'ENOENT')) return undefined
      throw toFilesystemError(probeError, 'key state file', statePath, 'read')
    }
    // A concurrent publisher may have filled the path after the first read.
    envelope = await readStateFile(statePath)
    if (envelope === undefined) {
      throw new FilesystemError(
        `Failed to read key state file at ${statePath}: it is a link to a missing file`,
        statePath,
        'read',
        Object.assign(new Error('Link target is missing'), { code: 'ENOENT' }),
      )
    }
  }

  // A linker's initial `keys.enc` can appear after a rename-fallback
  // initializer found it absent under `.vkl`; that initializer then renames
  // over it. Adopting the displaced state would issue tokens under a key that
  // no reopened process will know, so only a read made once `.vkl` is seen
  // free (or inside it) is used.
  envelope = await settleExistingFile(
    statePath,
    envelope,
    async () => {
      const reread = await readStateFile(statePath, false)
      if (reread === undefined) {
        throw new FilesystemError(
          `Failed to read key state file at ${statePath}: it disappeared while being read`,
          statePath,
          'read',
          Object.assign(new Error('Key state file disappeared'), { code: 'ENOENT' }),
        )
      }
      return reread
    },
    () => undefined,
  )

  const sealed = envelope
  // A missing or malformed `.keys.wrap` beside an existing `keys.enc` is the
  // same unusable state as a mismatched one (issue #383): say how to recover.
  let wrapKey: Buffer
  try {
    wrapKey = await readWrapKey(path.join(configDir, KEY_WRAP_FILE))
  } catch (err) {
    if (err instanceof DecryptionError) {
      throw unusableKeyState(`${err.message} at ${err.path}`, statePath)
    }
    // A directory, FIFO or device in place of `.keys.wrap` (see
    // notRegularKeyFile) is the same unusable state.
    if (err instanceof FilesystemError && err.code === 'ELOOP') {
      throw unusableKeyState(err.message, statePath)
    }
    throw err
  }
  try {
    envelope = decryptGcm(wrapKey, envelope, statePath)
  } catch (err) {
    if (err instanceof DecryptionError) throw unusableKeyState(err.message, statePath)
    throw err
  } finally {
    wrapKey.fill(0)
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(envelope)
  } catch {
    throw unusableKeyState('Invalid key state JSON', statePath)
  }

  if (!isRawKeyState(parsed) || parsed.version !== 1) {
    throw unusableKeyState('Invalid key state', statePath)
  }
  const json = envelope

  const current = deserializeKey(parsed.current)
  if (current === undefined) throw unusableKeyState('Invalid current token key', statePath)

  const snapshot: KeyStateSnapshot = { current }

  // The previous key and its grace expiry are written together or not at all;
  // one without the other is invalid state (issue #383).
  if ((parsed.previous === undefined) !== (parsed.gracePeriodExpiresAt === undefined)) {
    current.key.fill(0)
    throw unusableKeyState(
      'Invalid key state: previous and gracePeriodExpiresAt must appear together',
      statePath,
    )
  }
  // Only surface the previous key while its grace period is still active. An
  // expired one can no longer verify anything, so it is dropped unparsed, as
  // the Rust core drops it; the next update then omits it.
  if (
    parsed.previous !== undefined &&
    parsed.gracePeriodExpiresAt !== undefined &&
    Date.now() < parsed.gracePeriodExpiresAt
  ) {
    // An authenticated but invalid previous key still in its grace period is
    // invalid state, not an absent one: dropping it would let the next update
    // erase a key that tokens may still need (issue #383).
    const previous = deserializeKey(parsed.previous)
    if (previous === undefined) {
      current.key.fill(0)
      throw unusableKeyState('Invalid previous token key', statePath)
    }
    snapshot.previous = previous
    snapshot.gracePeriodExpiresAt = parsed.gracePeriodExpiresAt
  }

  return { snapshot, json, sealed }
}

/**
 * Create the persisted key state in `configDir` from `snapshot`, creating the
 * directory if necessary. The state file and its wrapping key are both written
 * owner-only (`0o600`).
 *
 * Create-only (issue #382): an existing store is never replaced from a
 * caller-held snapshot, which may predate another process revoking or rotating
 * a key. Update an existing store with {@link mutateKeyManager}.
 * @internal
 */
export async function saveKeyState(configDir: string, snapshot: KeyStateSnapshot): Promise<void> {
  if (!(await persistKeyState(configDir, snapshot, false))) {
    const statePath = path.join(configDir, KEY_STATE_FILE)
    throw new FilesystemError(
      `Key state already exists at ${statePath}; update it by rotating or revoking the key`,
      statePath,
      'write',
      Object.assign(new Error('Key state already exists'), { code: 'EEXIST' }),
    )
  }
}

/**
 * Publish initial token state and load the winner if another initializer got there first.
 *
 * @internal
 */
export async function initializeKeyState(
  configDir: string,
  snapshot: KeyStateSnapshot,
  dangerouslySkipAclCheck = false,
): Promise<KeyStateSnapshot> {
  if (await persistKeyState(configDir, snapshot, false, dangerouslySkipAclCheck)) return snapshot
  const winner = await loadKeyState(configDir)
  if (winner === undefined) {
    throw new DecryptionError('Initial key state disappeared', path.join(configDir, KEY_STATE_FILE))
  }
  return winner
}

async function persistKeyState(
  configDir: string,
  snapshot: KeyStateSnapshot,
  replace: boolean,
  dangerouslySkipAclCheck = false,
): Promise<boolean> {
  // Creating the config directory can fail (e.g. its parent is read-only) on
  // the first `store`, which persists key state before any secret is written.
  // Surface a typed FilesystemError rather than leaking the raw Node
  // `EACCES: … mkdir '<path>'` text (issue #228).
  try {
    await makeOwnerOnlyDir(configDir)
  } catch (err) {
    throw toFilesystemError(err, 'config directory', configDir, 'create')
  }

  const raw: RawKeyState = {
    version: 1,
    current: serializeKey(snapshot.current),
  }
  if (snapshot.previous !== undefined && snapshot.gracePeriodExpiresAt !== undefined) {
    raw.previous = serializeKey(snapshot.previous)
    raw.gracePeriodExpiresAt = snapshot.gracePeriodExpiresAt
  }

  const statePath = path.join(configDir, KEY_STATE_FILE)
  const wrapPath = path.join(configDir, KEY_WRAP_FILE)
  // An update must use the already-established key if the state exists.
  let stateExists = false
  if (replace) {
    try {
      await fs.lstat(statePath)
      stateExists = true
    } catch (err) {
      if (!hasErrorCode(err, 'ENOENT')) {
        throw toFilesystemError(err, 'key state file', statePath, 'read')
      }
    }
  }
  const wrapKey = stateExists
    ? await readWrapKey(wrapPath)
    : // `.keys.wrap` seals `keys.enc` and, for the Rust core sharing this
      // config directory, legacy `signing/*.enc` identities and every current
      // identity published at `signing/*.sig`. A configured file store can
      // share that directory; a secret
      // it sealed at an `.enc` name under its own `.key` does not count.
      await openWrapKeyUnlessSealed(
        wrapPath,
        'ordinary',
        `${wrapPath}.r`,
        {
          files: [statePath],
          dirs: [
            {
              path: path.join(configDir, 'signing'),
              suffixes: ['.enc', '.sig'],
              isForeign: async (entryPath) => {
                if (!entryPath.endsWith('.enc')) return false
                const entry = await readRegularFile(entryPath, 'signing entry')
                if (entry === undefined) return false
                return authenticatesUnderKeyFile(
                  path.join(path.dirname(entryPath), '.key'),
                  entry.toString('utf8'),
                  entryIdFromPath(entryPath),
                )
              },
            },
          ],
        },
        { dangerouslySkipAclCheck },
      )
  let envelope: string
  try {
    envelope = encryptGcm(wrapKey, JSON.stringify(raw))
  } finally {
    wrapKey.fill(0)
  }

  return publishKeyFile(
    statePath,
    envelope,
    'key state file',
    stateExists ? 'replace' : 'ordinary',
    dangerouslySkipAclCheck,
  )
}

/** Members of the key-state JSON object that this module owns. */
const KEY_FIELDS = new Set(['version', 'current', 'previous', 'gracePeriodExpiresAt'])

/** Largest value of the Rust core's `u64` `revStateGen`. */
const MAX_REV_STATE_GEN = (1n << 64n) - 1n

/**
 * The members of the key-state JSON object that this module does not own —
 * the Rust core's lease-revocation metadata (`revStateGen`, `jti`,
 * `keyGenerations`) and anything a newer version adds — as their exact
 * source text. Copying the text rather than a parsed value keeps 64-bit
 * integers that a JavaScript number cannot represent exactly.
 *
 * `json` has already passed `JSON.parse`, so scanning string literals and
 * bracket depth is enough to find the top-level member boundaries.
 */
function retainMetadata(json: string): string[] {
  const retained: string[] = []
  const first = json.indexOf('{') + 1
  let start = first
  let depth = 0
  for (const token of json.slice(first).matchAll(/"(?:[^"\\]|\\[\s\S])*"|[{}[\],]/g)) {
    const index = first + token.index
    if (depth === 0 && (token[0] === ',' || token[0] === '}')) {
      const member = json.slice(start, index).trim()
      const name = /^("(?:[^"\\]|\\[\s\S])*")\s*:/.exec(member)?.[1]
      if (name !== undefined) {
        const decoded: unknown = JSON.parse(name)
        if (typeof decoded === 'string' && !KEY_FIELDS.has(decoded)) retained.push(member)
      }
      start = index + 1
    } else if (token[0] === '{' || token[0] === '[') {
      depth++
    } else if (token[0] === '}' || token[0] === ']') {
      depth--
    }
  }
  return retained
}

/**
 * Advance the anti-rollback counter `revStateGen` (saturating at the Rust
 * core's `u64` maximum), adding it when the store has none yet. A lease
 * validator that saw this write then rejects a restored copy from before it.
 */
function bumpRevStateGen(members: string[]): string[] {
  const bumped: string[] = []
  let found = false
  for (const member of members) {
    const value = /^"revStateGen"\s*:\s*(\d+)$/.exec(member)?.[1]
    if (value === undefined) {
      bumped.push(member)
      continue
    }
    found = true
    const next = BigInt(value) + 1n
    bumped.push(`"revStateGen":${String(next > MAX_REV_STATE_GEN ? MAX_REV_STATE_GEN : next)}`)
  }
  if (!found) bumped.push('"revStateGen":1')
  return bumped
}

/**
 * Apply a token-key mutation (rotation or emergency revocation) to the
 * authoritative on-disk key state under the key-state lock shared with the
 * native CLI and the WASM SDK, then make `liveManager` match what was
 * published (issue #382).
 *
 * The mutation starts from `keys.enc` as it is once the lock is held, never
 * from `liveManager`'s copy, so an instance opened before another process
 * revoked or rotated a key cannot write the revoked key back, and a rotation
 * another process already made makes this one fail with
 * `RotationInProgressError`. Lease-revocation metadata written by the Rust
 * core is carried forward byte-for-byte, with `revStateGen` advanced.
 *
 * Displaced key buffers are wiped once publication succeeds; in-flight token
 * operations use their own copies (see `jwe/token.ts`).
 * @internal
 */
export async function mutateKeyManager(
  configDir: string,
  liveManager: KeyManager,
  mutate: (manager: KeyManager) => void,
  dangerouslySkipAclCheck = false,
): Promise<void> {
  await withKeyStateLock(configDir, async (confirmHeld) => {
    const statePath = path.join(configDir, KEY_STATE_FILE)
    const loaded = await readKeyState(configDir)
    if (loaded === undefined) {
      throw new DecryptionError(
        'Cannot update the token keys: no key state has been persisted yet',
        statePath,
      )
    }
    // No grace timer: this manager only lives for the transaction.
    const manager = new KeyManager(false)
    manager.hydrate(loaded.snapshot)
    let updated: KeyStateSnapshot | undefined
    let published = false
    try {
      mutate(manager)
      updated = manager.snapshot()
      await writeExistingKeyState(
        configDir,
        updated,
        bumpRevStateGen(retainMetadata(loaded.json)),
        async () => {
          await confirmHeld()
          await confirmUnchanged(statePath, loaded.sealed)
        },
        dangerouslySkipAclCheck,
      )
      liveManager.hydrate(updated)
      published = true
    } finally {
      const adopted = published ? liveManager.snapshot() : undefined
      const kept = [adopted?.current, adopted?.previous]
      for (const key of [
        loaded.snapshot.current,
        loaded.snapshot.previous,
        updated?.current,
        updated?.previous,
      ]) {
        if (key !== undefined && !kept.includes(key)) key.key.fill(0)
      }
    }
  })
}

/**
 * Fencing: refuse to publish when `keys.enc` no longer holds `sealed`, the
 * envelope this writer read under the lock — another writer that was
 * (wrongly) admitted to the lock published first.
 */
async function confirmUnchanged(statePath: string, sealed: string): Promise<void> {
  let current: string | undefined
  try {
    // Through the same non-blocking, regular-file-only read as the load, so
    // a FIFO swapped in cannot block the writer while it holds the lock.
    current = await readStateFile(statePath)
  } catch {
    current = undefined
  }
  if (current !== sealed) {
    throw new FilesystemError(
      `${statePath} changed while this update held the key-state lock, so nothing was ` +
        'written. Retry the operation',
      statePath,
      'lock',
    )
  }
}

/**
 * Replace an existing `keys.enc`, sealed under its established wrapping key.
 * `confirm` runs immediately before publication and rejects to abandon it.
 */
async function writeExistingKeyState(
  configDir: string,
  snapshot: KeyStateSnapshot,
  metadata: string[],
  confirm: () => Promise<void>,
  dangerouslySkipAclCheck: boolean,
): Promise<void> {
  const raw: RawKeyState = {
    version: 1,
    current: serializeKey(snapshot.current),
  }
  if (snapshot.previous !== undefined && snapshot.gracePeriodExpiresAt !== undefined) {
    raw.previous = serializeKey(snapshot.previous)
    raw.gracePeriodExpiresAt = snapshot.gracePeriodExpiresAt
  }
  const keys = JSON.stringify(raw)
  const json = metadata.length === 0 ? keys : `${keys.slice(0, -1)},${metadata.join(',')}}`

  const statePath = path.join(configDir, KEY_STATE_FILE)
  const wrapKey = await readWrapKey(path.join(configDir, KEY_WRAP_FILE))
  let envelope: string
  try {
    envelope = encryptGcm(wrapKey, json)
  } finally {
    wrapKey.fill(0)
  }
  await confirm()
  await publishKeyFile(statePath, envelope, 'key state file', 'replace', dangerouslySkipAclCheck)
}
