/** The suite's implicit custody audit must stay inside its disposable home. */
import { readFile } from 'node:fs/promises'
import { homedir, userInfo } from 'node:os'
import { join } from 'node:path'
import { expect, it } from 'vitest'
import { getDefaultConfigDir, getPlatformDefaultConfigDir } from '../../src/config.js'
import { VaultKeeper } from '../../src/vault.js'

it('redirects implicit backend audit writes away from the real user configuration', async () => {
  const realHome = userInfo().homedir
  const realConfig =
    process.platform === 'win32'
      ? join(realHome, 'AppData', 'Roaming', 'vaultkeeper')
      : join(realHome, '.config', 'vaultkeeper')
  expect(homedir()).not.toBe(realHome)
  expect(getPlatformDefaultConfigDir()).not.toBe(realConfig)
  const dir = getDefaultConfigDir()
  expect(dir).not.toBe(realConfig)
  const vault = await VaultKeeper.init({
    skipDoctor: true,
    backend: {
      type: 'test',
      displayName: 'Test',
      isAvailable: () => Promise.resolve(true),
      store: () => Promise.resolve(),
      retrieve: () => Promise.resolve(''),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(false),
    },
  })
  await vault.store('isolated', 'value')
  expect(await readFile(join(dir, 'keeper-audit-node.jsonl'), 'utf8')).toContain('allow')
})
