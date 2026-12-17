import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { KEYCHAIN_CONFIRM_MISS_SCRIPT } from '../../../src/backend/keychain-confirm-miss.js'
import { KEYCHAIN_UPDATE_SCRIPT } from '../../../src/backend/keychain-update.js'

/** The Rust core embeds the same JXA scripts with include_str!; the copies must not drift. */
describe('macOS Keychain JXA scripts', () => {
  const rustScript = (name: string): string =>
    readFileSync(
      new URL(`../../../../../crates/vaultkeeper-custody/src/backend/${name}`, import.meta.url),
      'utf8',
    )

  it('match the Rust custody copy of the update script', () => {
    expect(KEYCHAIN_UPDATE_SCRIPT).toBe(rustScript('keychain-update.js'))
  })

  it('match the Rust custody copy of the confirm-miss script', () => {
    expect(KEYCHAIN_CONFIRM_MISS_SCRIPT).toBe(rustScript('keychain-confirm-miss.js'))
  })
})
