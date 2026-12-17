/**
 * Store migration over the wasm build: pure functions on a vault of
 * still-encrypted entries. Internal until the migrate command lands; the
 * package index does not export them.
 */

import { mapWasmError } from './errors.js'

type WasmBindings = typeof import('../wasm/vaultkeeper_wasm.js')

let bindings: WasmBindings | undefined

async function load(): Promise<WasmBindings> {
  bindings ??= await import('../wasm/vaultkeeper_wasm.js')
  return bindings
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
 * swaps it in atomically, keeps the old entries until {@link verifyStoreVault}
 * passes, and clears `key` afterwards.
 *
 * @internal
 */
export async function migrateStoreVault(key: Uint8Array, vaultJson: string): Promise<string> {
  ensureString(vaultJson, 'vaultJson')
  const wasm = await load()
  try {
    return wasm.migrateStoreVault(key, vaultJson)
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
export async function verifyStoreVault(key: Uint8Array, vaultJson: string): Promise<void> {
  ensureString(vaultJson, 'vaultJson')
  const wasm = await load()
  try {
    wasm.verifyStoreVault(key, vaultJson)
  } catch (thrown) {
    throw mapWasmError(thrown)
  }
}
