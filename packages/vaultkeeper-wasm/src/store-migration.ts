/**
 * Store migration over the wasm build: pure functions on a vault of
 * still-encrypted entries. The Node file-store host consumes this bridge
 * through the package's internal exports.
 */

import { mapWasmError } from './errors.js'

type WasmBindings = typeof import('../wasm/vaultkeeper_wasm.js')

let bindings: WasmBindings | undefined

async function load(): Promise<WasmBindings> {
  bindings ??= await import('../wasm/vaultkeeper_wasm.js')
  return bindings
}

/** Check the ownership of a ciphertext candidate without converting it.
 * @internal
 */
export async function _authenticatesStoreRecovery(
  key: Uint8Array,
  id: string,
  envelope: string,
  marked: boolean,
): Promise<boolean> {
  const wasm = await load()
  try {
    return wasm.authenticatesStoreRecovery(key, id, envelope, marked)
  } catch (thrown) {
    throw mapWasmError(thrown)
  }
}

function ensureString(value: unknown, label: string): asserts value is string {
  if (typeof value !== 'string') {
    throw new TypeError(`${label} must be a string`)
  }
}

/**
 * Upgrade a file store's still-encrypted entries to the current entry format.
 *
 * `vaultJson` is the whole store as `{"version":1,"entries":[{"id","envelope"}]}`.
 * No file IO happens here: the caller loads the vault, stages the result,
 * swaps it in atomically, keeps the old entries until {@link _verifyStoreVault}
 * passes, and clears `key` afterwards.
 *
 * @internal
 */
export async function _migrateStoreVault(
  key: Uint8Array,
  vaultJson: string,
  marked = false,
): Promise<string> {
  ensureString(vaultJson, 'vaultJson')
  const wasm = await load()
  try {
    return wasm.migrateStoreVault(key, vaultJson, marked)
  } catch (thrown) {
    throw mapWasmError(thrown)
  }
}

/**
 * Check that every entry of a serialized vault decrypts under its own id,
 * returning nothing.
 *
 * @internal
 */
export async function _verifyStoreVault(key: Uint8Array, vaultJson: string): Promise<void> {
  ensureString(vaultJson, 'vaultJson')
  const wasm = await load()
  try {
    wasm.verifyStoreVault(key, vaultJson)
  } catch (thrown) {
    throw mapWasmError(thrown)
  }
}
