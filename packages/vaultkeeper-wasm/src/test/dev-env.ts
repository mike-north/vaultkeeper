/** Isolate implicit test vaults and allow their plain store key files. */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const home = mkdtempSync(join(tmpdir(), 'vaultkeeper-wasm-test-home-'))
process.env.HOME = home
process.env.USERPROFILE = home
process.env.APPDATA = join(home, 'AppData', 'Roaming')
process.env.VAULTKEEPER_CONFIG_DIR = join(home, '.config', 'vaultkeeper')
process.env.VAULTKEEPER_DEV_PLAIN_KEY = '1'
process.on('exit', () => {
  rmSync(home, { recursive: true, force: true })
})
