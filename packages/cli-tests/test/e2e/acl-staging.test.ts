/** Exercise the packaged TypeScript CLI's macOS key staging and explicit opt-in. */
import { execFileSync, spawnSync } from 'node:child_process'
import * as fs from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createCliTestEnv } from '@vaultkeeper/cli-test-helpers'
import { expect, it } from 'vitest'

it.skipIf(process.platform !== 'darwin')(
  'clears inherited ACLs and accepts bypass only on argv',
  async () => {
    const cli = await createCliTestEnv({
      config: {
        version: 1,
        backends: [{ type: 'file', enabled: true }],
        keyRotation: { gracePeriodDays: 7 },
        defaults: { ttlMinutes: 60, trustTier: 3 },
        dangerouslySkipAclCheck: true,
      },
    })
    try {
      execFileSync('/bin/chmod', [
        '+a',
        'everyone allow read,file_inherit,directory_inherit',
        cli.configDir,
      ])
      const store = ['store', '--name', 'example', '--skip-doctor']
      const runWithoutChmod = (args: string[]) =>
        spawnSync(
          '/usr/bin/sandbox-exec',
          [
            '-p',
            '(version 1) (allow default) (deny process-exec (literal "/bin/chmod"))',
            process.execPath,
            fileURLToPath(new URL('../../../cli/dist/bin.js', import.meta.url)),
            '--config-dir',
            cli.configDir,
            ...args,
          ],
          { encoding: 'utf8', input: 'fixture', env: { ...process.env, NODE_OPTIONS: '' } },
        )

      const refused = runWithoutChmod(store)
      expect(refused.error).toBeUndefined()
      expect(refused.status, refused.stderr).toBe(1)
      expect(refused.stderr).toContain('AclStagingError:')
      expect(refused.stderr).toMatch(
        /inherited ACL.*sharing change.*expose key files to other users/u,
      )
      expect(refused.stderr).toMatch(
        /chmod -N.*folder you own.*\/bin\/chmod.*--allow-child-process/u,
      )
      expect((await fs.readdir(cli.configDir)).sort()).toEqual(['config.json', 'secrets'])

      const safe = await cli.runWithStdin(['--dangerously-skip-acl-check', ...store], 'fixture')
      expect(safe.exitCode, safe.stderr).toBe(0)
      expect(safe.stderr).not.toContain('may be readable by other users')
      for (const path of [join(cli.configDir, '.keys.wrap'), join(cli.configDir, 'file', '.key')]) {
        expect((await fs.stat(path)).mode & 0o777).toBe(0o600)
        expect(execFileSync('/bin/ls', ['-led', path], { encoding: 'utf8' })).not.toMatch(
          /\n\s*\d+:/u,
        )
      }

      // A replacement-stage failure must surface the same guidance as initial key creation.
      const rotate = ['rotate-key', '--skip-doctor']
      const stateFile = join(cli.configDir, 'keys.enc')
      const state = await fs.readFile(stateFile)
      const replacement = runWithoutChmod(rotate)
      expect(replacement.status, replacement.stderr).toBe(1)
      expect(replacement.stderr).toMatch(/inherited ACL/u)
      expect(await fs.readFile(stateFile)).toEqual(state)
      const rotated = runWithoutChmod([...rotate, '--dangerously-skip-acl-check'])
      expect(rotated.status, rotated.stderr).toBe(0)
      expect(rotated.stderr.match(/may be readable by other users/gu)?.length).toBe(1)
      expect(await fs.readFile(stateFile)).not.toEqual(state)

      // The flag can allow key initialization, but never relaxes the audit
      // requirements for a custody write.
      await fs.rm(join(cli.configDir, 'file'), { recursive: true })
      await fs.unlink(join(cli.configDir, '.keys.wrap'))
      await fs.unlink(join(cli.configDir, 'keys.enc'))
      const refusedByAudit = runWithoutChmod([...store, '--dangerously-skip-acl-check'])
      expect(refusedByAudit.status, refusedByAudit.stderr).toBe(1)
      expect(refusedByAudit.stderr).toMatch(/audit record was not acknowledged/u)
      expect(refusedByAudit.stderr).toMatch(/may be readable by other users/u)
      await expect(fs.stat(join(cli.configDir, 'file'))).rejects.toMatchObject({ code: 'ENOENT' })
    } finally {
      await cli.cleanup()
    }
  },
)
