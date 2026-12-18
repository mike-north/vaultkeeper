import { execFileSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'

// Compile as an isolated consumer so ambient types from the workspace cannot mask leaks.
void test('package declarations compile without Node types', () => {
  const root = mkdtempSync(join(tmpdir(), 'wasm-declarations-'))
  try {
    const scope = join(root, 'node_modules', '@vaultkeeper')
    mkdirSync(scope, { recursive: true })
    symlinkSync(join(dirname(fileURLToPath(import.meta.url)), '../..'), join(scope, 'wasm'), 'dir')
    writeFileSync(join(root, 'package.json'), '{"type":"module"}')
    writeFileSync(
      join(root, 'tsconfig.json'),
      JSON.stringify({
        compilerOptions: {
          types: [],
          lib: ['ES2022'],
          module: 'NodeNext',
          moduleResolution: 'NodeNext',
          strict: true,
          skipLibCheck: false,
          noEmit: true,
        },
        files: ['consumer.ts'],
      }),
    )
    writeFileSync(
      join(root, 'consumer.ts'),
      "import { createNodeHost, HostSealedSecret } from '@vaultkeeper/wasm';\nvoid createNodeHost; void HostSealedSecret;\n",
    )
    const compiler = createRequire(import.meta.url).resolve('typescript/bin/tsc')
    execFileSync(process.execPath, [compiler, '-p', root], { stdio: 'inherit' })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
