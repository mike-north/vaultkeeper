// The committed WASM is published to npm, so it must not carry any builder's home directory.
// Rebuild with --remap-path-prefix (see packages/vaultkeeper-wasm/README.md) if this fails.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

test('committed WASM contains no home-directory paths', () => {
  const wasm = readFileSync(
    new URL('../packages/vaultkeeper-wasm/wasm/vaultkeeper_wasm_bg.wasm', import.meta.url),
  ).toString('latin1')
  assert.equal(/(\/Users\/|\/home\/|[A-Z]:\\Users\\)/.exec(wasm)?.[0], undefined)
})
