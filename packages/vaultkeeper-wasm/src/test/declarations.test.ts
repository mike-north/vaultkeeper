import { strict as assert } from 'node:assert'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'

void test('published declarations do not reference node modules', () => {
  const dist = join(dirname(fileURLToPath(import.meta.url)), '..')
  for (const file of readdirSync(dist).filter((name) => name.endsWith('.d.ts'))) {
    assert.doesNotMatch(readFileSync(join(dist, file), 'utf8'), /["']node:/, file)
  }
})
