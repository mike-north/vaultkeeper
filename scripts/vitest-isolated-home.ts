/** Give each test file a disposable default vault and home, including subprocesses. */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll } from 'vitest'

const home = mkdtempSync(join(tmpdir(), 'vaultkeeper-test-home-'))
process.env.HOME = home
process.env.USERPROFILE = home
process.env.APPDATA = join(home, 'AppData', 'Roaming')
process.env.VAULTKEEPER_CONFIG_DIR = join(home, '.config', 'vaultkeeper')

afterAll(() => rmSync(home, { recursive: true, force: true }))
