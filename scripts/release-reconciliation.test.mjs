import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import { missingCrates, releaseBounds } from './release-reconciliation.mjs'

const npmUrl = 'https://registry.npmjs.org/%40vaultkeeper%2Fwasm/0.5.0'
const provenanceUrl = 'https://registry.npmjs.org/-/npm/v1/attestations/%40vaultkeeper%2Fwasm@0.5.0'
const custodyUrl = 'https://index.crates.io/va/ul/vaultkeeper-custody'
const keeperUrl = 'https://index.crates.io/va/ul/vaultkeeper-keeper'
const formatUrl = 'https://index.crates.io/va/ul/vaultkeeper-store-format'
const coreUrl = 'https://index.crates.io/va/ul/vaultkeeper-core'
const cliUrl = 'https://index.crates.io/va/ul/vaultkeeper-cli'
const provenanceType = 'https://slsa.dev/provenance/v1'
const tarballDigest = Buffer.alloc(64, 1)
const noRelease = { missing: [], source: null }

// The event boundaries stay fixed while later commits can change the working checkout.
function releaseFixture(
  t,
  {
    cargo = '0.5.0',
    wasm = cargo,
    laterTip = false,
    splitBump = false,
    manifestEdit = false,
    custodyAtRelease = false,
    custodyAtTip = false,
    formatAtRelease = false,
    keeperAtRelease = false,
    keeperUnpublished = false,
  } = {},
) {
  const cwd = mkdtempSync(join(tmpdir(), 'vaultkeeper-release-'))
  t.after(() => rmSync(cwd, { recursive: true, force: true }))
  const git = (...args) => execFileSync('git', args, { cwd, encoding: 'utf8' }).trim()
  git('init', '-q')
  git('config', 'user.name', 'Release Fixture')
  git('config', 'user.email', 'release@example.invalid')
  mkdirSync(join(cwd, 'packages/vaultkeeper-wasm'), { recursive: true })
  const wasmManifest = join(cwd, 'packages/vaultkeeper-wasm/package.json')

  // Return a SHA that remains usable after another commit changes the working tree.
  function commitFixture() {
    git('add', '.')
    git('commit', '-q', '--allow-empty', '-m', 'Fixture')
    return git('rev-parse', 'HEAD')
  }

  function commitVersions(cargoVersion, wasmVersion) {
    writeFileSync(
      join(cwd, 'Cargo.toml'),
      `[workspace]\r\n\r\n[workspace.package]\r\nversion = "${cargoVersion}"\r\n`,
    )
    writeFileSync(wasmManifest, JSON.stringify({ version: wasmVersion }))
    return commitFixture()
  }

  // Presence at the release source determines whether Cargo can package custody.
  function addCustodyCrate() {
    mkdirSync(join(cwd, 'crates/vaultkeeper-custody'), { recursive: true })
    writeFileSync(
      join(cwd, 'crates/vaultkeeper-custody/Cargo.toml'),
      '[package]\nname = "vaultkeeper-custody"\nversion.workspace = true\n',
    )
  }

  const before = commitVersions('0.4.0', '0.4.0')
  if (splitBump) commitVersions(cargo, '0.4.0')
  if (custodyAtRelease) addCustodyCrate()
  if (keeperAtRelease) {
    mkdirSync(join(cwd, 'crates/vaultkeeper-keeper'), { recursive: true })
    writeFileSync(
      join(cwd, 'crates/vaultkeeper-keeper/Cargo.toml'),
      `[package]\nname = "vaultkeeper-keeper"\n${keeperUnpublished ? 'publish = false\n' : ''}`,
    )
  }
  if (formatAtRelease) {
    mkdirSync(join(cwd, 'crates/vaultkeeper-store-format'), { recursive: true })
    writeFileSync(
      join(cwd, 'crates/vaultkeeper-store-format/Cargo.toml'),
      '[package]\nname = "vaultkeeper-store-format"\n',
    )
  }
  const releaseCommit = commitVersions(cargo, wasm)
  let docsBefore = releaseCommit
  if (manifestEdit) {
    writeFileSync(wasmManifest, JSON.stringify({ version: wasm, description: 'WASM SDK' }))
    docsBefore = commitFixture()
  }
  let commit = docsBefore
  if (laterTip) {
    writeFileSync(join(cwd, 'README.md'), 'Documentation follow-up\n')
    commit = commitFixture()
  }
  if (custodyAtTip) {
    addCustodyCrate()
    commit = commitFixture()
  }
  // The Changesets checkout can move beyond the push under evaluation.
  const laterCommit = commitVersions('0.6.0', '0.6.0')
  return { cwd, before, commit, releaseCommit, docsBefore, laterCommit, publishedPackages: [] }
}

test('fresh and partial releases include keeper in dependency order', async (t) => {
  const fixture = releaseFixture(t, {
    custodyAtRelease: true,
    formatAtRelease: true,
    keeperAtRelease: true,
  })
  const fresh = registry({ gitHead: fixture.releaseCommit })
  assert.deepEqual((await missingCrates({ ...fixture, request: fresh.request })).missing, [
    'vaultkeeper-store-format',
    'vaultkeeper-custody',
    'vaultkeeper-keeper',
    'vaultkeeper-core',
    'vaultkeeper-cli',
  ])
  assert.deepEqual(fresh.urls, [npmUrl, formatUrl, custodyUrl, keeperUrl, coreUrl, cliUrl])
  const partial = registry({
    gitHead: fixture.releaseCommit,
    formatVersions: ['0.5.0'],
    custodyVersions: ['0.5.0'],
  })
  assert.deepEqual((await missingCrates({ ...fixture, request: partial.request })).missing, [
    'vaultkeeper-keeper',
    'vaultkeeper-core',
    'vaultkeeper-cli',
  ])
  const resumed = registry({
    gitHead: fixture.releaseCommit,
    formatVersions: ['0.5.0'],
    custodyVersions: ['0.5.0'],
    keeperVersions: ['0.5.0'],
  })
  assert.deepEqual((await missingCrates({ ...fixture, request: resumed.request })).missing, [
    'vaultkeeper-core',
    'vaultkeeper-cli',
  ])
})

test('recovery skips the keeper while its source manifest forbids publication', async (t) => {
  const fixture = releaseFixture(t, { keeperAtRelease: true, keeperUnpublished: true })
  const { request, urls } = registry({ gitHead: fixture.releaseCommit })
  assert.deepEqual((await missingCrates({ ...fixture, request })).missing, [
    'vaultkeeper-core',
    'vaultkeeper-cli',
  ])
  assert.deepEqual(urls, [npmUrl, coreUrl, cliUrl])
})

test('the workflow schedules keeper alone and publishes it between custody and core', () => {
  const workflow = readFileSync(
    new URL('../.github/workflows/release.yml', import.meta.url),
    'utf8',
  )
  assert.match(workflow, /needs\.crates-state\.outputs\.keeper-missing == 'true'/)
  assert.match(workflow, /for layer in store-format custody keeper core cli; do/)
  assert.match(workflow, /keeper\) missing="\$KEEPER_MISSING"/)
  assert.match(workflow, /KEEPER_MISSING: \$\{\{ needs\.crates-state\.outputs\.keeper-missing \}\}/)
})

test('release validation packages the publishable dependency graph before npm publication', () => {
  const workflow = workflowText()
  const rust = jobText(workflow, 'rust')
  assert.match(rust, /cargo package .*--no-verify/)
  assert.match(rust, /for layer in store-format custody keeper; do/)
  assert.match(rust, /packages\+=\(-p "vaultkeeper-\$\{layer\}"\)/)
  assert.match(rust, /vaultkeeper-core/)
  assert.match(rust, /vaultkeeper-cli/)
  assert.equal(jobKey(jobText(workflow, 'ci'), 'needs'), '[validate, rust]')
  assert.equal(jobKey(jobText(workflow, 'release'), 'needs'), 'ci')
})

test('release includes store format first when present at the verified source', async (t) => {
  const fixture = releaseFixture(t, { custodyAtRelease: true, formatAtRelease: true })
  const { request, urls } = registry({ gitHead: fixture.releaseCommit, custodyVersions: [] })
  assert.deepEqual(await missingCrates({ ...fixture, request }), {
    missing: [
      'vaultkeeper-store-format',
      'vaultkeeper-custody',
      'vaultkeeper-core',
      'vaultkeeper-cli',
    ],
    source: fixture.releaseCommit,
  })
  assert.deepEqual(urls, [npmUrl, formatUrl, custodyUrl, coreUrl, cliUrl])
})

test('recovery binds missing crates to the npm source commit', async (t) => {
  const fixture = releaseFixture(t, { laterTip: true })
  const { request } = registry({ gitHead: fixture.releaseCommit, coreVersions: ['0.5.0'] })
  assert.deepEqual(await missingCrates({ ...fixture, request }), {
    missing: ['vaultkeeper-cli'],
    source: fixture.releaseCommit,
  })
})

test('release publishes custody first when the verified source contains it', async (t) => {
  const fixture = releaseFixture(t, { custodyAtRelease: true })
  const { request, urls } = registry({
    gitHead: fixture.releaseCommit,
    custodyVersions: [],
  })
  assert.deepEqual(await missingCrates({ ...fixture, request }), {
    missing: ['vaultkeeper-custody', 'vaultkeeper-core', 'vaultkeeper-cli'],
    source: fixture.releaseCommit,
  })
  assert.deepEqual(urls, [npmUrl, custodyUrl, coreUrl, cliUrl])
})

test('release recovery skips custody when only the later checkout contains it', async (t) => {
  const fixture = releaseFixture(t, { custodyAtTip: true })
  const { request, urls } = registry({ gitHead: fixture.releaseCommit })
  assert.deepEqual(await missingCrates({ ...fixture, request }), {
    missing: ['vaultkeeper-core', 'vaultkeeper-cli'],
    source: fixture.releaseCommit,
  })
  assert.deepEqual(urls, [npmUrl, coreUrl, cliUrl])
})

test('recovery rejects absent or unrelated npm source evidence', async (t) => {
  const fixture = releaseFixture(t)
  for (const gitHead of [undefined, 'f'.repeat(40), fixture.before, fixture.laterCommit]) {
    const { request, urls } = registry({ gitHead })
    await assert.rejects(missingCrates({ ...fixture, request }), /source|commit/i)
    assert.deepEqual(urls, [npmUrl])
  }
})

test('one push containing the bump and a docs follow-up supports publication and a full rerun', async (t) => {
  const fixture = releaseFixture(t, { laterTip: true })
  const publishedPackages = [{ name: '@vaultkeeper/wasm', version: '0.5.0' }]
  const initial = registry({ coreVersions: ['0.5.0'] })
  assert.deepEqual(
    await missingCrates({ ...fixture, request: initial.request, publishedPackages }),
    { missing: ['vaultkeeper-cli'], source: fixture.commit },
  )
  assert.deepEqual(initial.urls, [coreUrl, cliUrl])
  const rerun = registry({ gitHead: fixture.commit, coreVersions: ['0.5.0'] })
  assert.deepEqual(await missingCrates({ ...fixture, request: rerun.request }), {
    missing: ['vaultkeeper-cli'],
    source: fixture.commit,
  })
  assert.deepEqual(rerun.urls, [npmUrl, coreUrl, cliUrl])
})

test('a separate docs push can finish a fresh WASM release when the bump run was skipped', async (t) => {
  const fixture = releaseFixture(t, { laterTip: true })
  // The pending bump run was replaced. Changesets published WASM on the docs push.
  const { request, urls } = registry({ npmStatus: 404 })
  const publishedPackages = [{ name: '@vaultkeeper/wasm', version: '0.5.0' }]
  assert.deepEqual(
    await missingCrates({ ...fixture, before: fixture.releaseCommit, request, publishedPackages }),
    { missing: ['vaultkeeper-core', 'vaultkeeper-cli'], source: fixture.commit },
  )
  assert.deepEqual(urls, [coreUrl, cliUrl])
})

test('a version-preserving manifest edit between pushes does not hide the synchronized bump', async (t) => {
  const fixture = releaseFixture(t, { laterTip: true, manifestEdit: true })
  const { request } = registry({ gitHead: fixture.commit, coreVersions: ['0.5.0'] })
  assert.deepEqual(
    await missingCrates({ ...fixture, before: fixture.docsBefore, request, rerun: true }),
    { missing: ['vaultkeeper-cli'], source: fixture.commit },
  )
})

// npm's trusted-publishing provenance ties the exact tarball to the release workflow's commit.
function provenance(
  commit,
  { digest = tarballDigest.toString('hex'), ref = 'refs/heads/main' } = {},
) {
  const repository = 'https://github.com/mike-north/vaultkeeper'
  const statement = {
    _type: 'https://in-toto.io/Statement/v1',
    subject: [{ name: 'pkg:npm/%40vaultkeeper/wasm@0.5.0', digest: { sha512: digest } }],
    predicateType: provenanceType,
    predicate: {
      buildDefinition: {
        buildType: 'https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1',
        externalParameters: {
          workflow: { repository, ref, path: '.github/workflows/release.yml' },
        },
        resolvedDependencies: [{ uri: `git+${repository}@${ref}`, digest: { gitCommit: commit } }],
      },
    },
  }
  const payload = Buffer.from(JSON.stringify(statement)).toString('base64')
  return {
    attestations: [{ predicateType: provenanceType, bundle: { dsseEnvelope: { payload } } }],
  }
}

test('a trusted npm release with provenance and no gitHead can resume publishing', async (t) => {
  const fixture = releaseFixture(t, { laterTip: true })
  const { request, urls } = registry({
    coreVersions: ['0.5.0'],
    attestations: provenance(fixture.releaseCommit),
  })
  assert.deepEqual(await missingCrates({ ...fixture, request }), {
    missing: ['vaultkeeper-cli'],
    source: fixture.releaseCommit,
  })
  assert.deepEqual(urls, [npmUrl, provenanceUrl, coreUrl, cliUrl])
})

test('after the separate docs push published WASM, only its rerun can recover the missing CLI', async (t) => {
  const fixture = releaseFixture(t, { laterTip: true })
  const attestations = provenance(fixture.commit)
  const bump = registry({ attestations })
  await assert.rejects(
    missingCrates({
      ...fixture,
      commit: fixture.releaseCommit,
      request: bump.request,
      rerun: true,
    }),
    /outside the release push/,
  )
  assert.deepEqual(bump.urls, [npmUrl, provenanceUrl])

  const docs = registry({ attestations, coreVersions: ['0.5.0'] })
  assert.deepEqual(
    await missingCrates({
      ...fixture,
      before: fixture.releaseCommit,
      request: docs.request,
      rerun: true,
    }),
    { missing: ['vaultkeeper-cli'], source: fixture.commit },
  )
  assert.deepEqual(docs.urls, [npmUrl, provenanceUrl, coreUrl, cliUrl])
})

test('npm provenance must identify this tarball, workflow, and push', async (t) => {
  const fixture = releaseFixture(t)
  for (const attestations of [
    provenance(fixture.commit, { digest: '0'.repeat(128) }),
    provenance(fixture.commit, { ref: 'refs/heads/other' }),
    provenance(fixture.laterCommit),
  ]) {
    const { request, urls } = registry({ attestations })
    await assert.rejects(missingCrates({ ...fixture, request }), /source|commit/i)
    assert.deepEqual(urls, [npmUrl, provenanceUrl])
  }
})

// The registry fixtures mirror the exact-version npm endpoint and the crates.io sparse index.
function registry({
  npmStatus = 200,
  custodyVersions = [],
  keeperVersions = [],
  formatVersions = [],
  coreVersions = [],
  cliVersions = [],
  coreStatus,
  gitHead,
  attestations,
} = {}) {
  const urls = []
  const request = async (url) => {
    urls.push(url)
    if (url === npmUrl) {
      const dist = attestations && {
        integrity: `sha512-${tarballDigest.toString('base64')}`,
        attestations: { provenance: { predicateType: provenanceType } },
      }
      return Response.json(
        { name: '@vaultkeeper/wasm', version: '0.5.0', gitHead, dist },
        { status: npmStatus },
      )
    }
    if (url === provenanceUrl) return Response.json(attestations)
    assert.ok(
      url === formatUrl ||
        url === custodyUrl ||
        url === keeperUrl ||
        url === coreUrl ||
        url === cliUrl,
      `Unexpected URL: ${url}`,
    )
    if (url === coreUrl && coreStatus) {
      return new Response(null, { status: coreStatus })
    }
    const name = url.slice(url.lastIndexOf('/') + 1)
    const versions = {
      'vaultkeeper-store-format': formatVersions,
      'vaultkeeper-custody': custodyVersions,
      'vaultkeeper-keeper': keeperVersions,
      'vaultkeeper-core': coreVersions,
      'vaultkeeper-cli': cliVersions,
    }[name]
    if (!versions.length) {
      return new Response(null, { status: 404 })
    }
    return new Response(
      versions.map((vers) => JSON.stringify({ name, vers, yanked: true })).join('\n'),
    )
  }
  return { request, urls }
}

test('a full rerun resumes at the missing CLI after npm and core published', async (t) => {
  const fixture = releaseFixture(t)
  const { request, urls } = registry({
    gitHead: fixture.commit,
    coreVersions: ['0.4.0', '0.5.0'],
    cliVersions: ['0.4.0'],
  })
  assert.deepEqual(await missingCrates({ ...fixture, request }), {
    missing: ['vaultkeeper-cli'],
    source: fixture.commit,
  })
  assert.deepEqual(urls, [npmUrl, coreUrl, cliUrl])
})

test('an already complete release schedules neither crate', async (t) => {
  const fixture = releaseFixture(t)
  const { request } = registry({
    gitHead: fixture.commit,
    coreVersions: ['0.5.0'],
    cliVersions: ['0.5.0'],
  })
  assert.deepEqual((await missingCrates({ ...fixture, request })).missing, [])
})

test('an ordinary run schedules neither crate and never queries the registries', async (t) => {
  const fixture = releaseFixture(t, { cargo: '0.4.0' })
  const { request, urls } = registry()
  const publishedPackages = [{ name: '@vaultkeeper/wasm', version: '0.4.0' }]
  assert.deepEqual(await missingCrates({ ...fixture, request, publishedPackages }), noRelease)
  assert.deepEqual(urls, [])
})

test('an ordinary push after the release cannot recover an earlier push', async (t) => {
  const fixture = releaseFixture(t, { laterTip: true })
  const { request, urls } = registry({ gitHead: fixture.releaseCommit })
  assert.deepEqual(
    await missingCrates({ ...fixture, before: fixture.releaseCommit, request }),
    noRelease,
  )
  assert.deepEqual(urls, [])

  const rerun = registry({ gitHead: fixture.releaseCommit })
  assert.deepEqual(
    await missingCrates({
      ...fixture,
      before: fixture.releaseCommit,
      request: rerun.request,
      rerun: true,
    }),
    noRelease,
  )
  assert.deepEqual(rerun.urls, [npmUrl])
})

test('a Cargo-only version bump cannot publish crates', async (t) => {
  const fixture = releaseFixture(t, { wasm: '0.4.0' })
  const { request, urls } = registry()
  assert.deepEqual(await missingCrates({ ...fixture, request }), noRelease)
  assert.deepEqual(urls, [])
})

test('a same-version push cannot treat separate Cargo and WASM version changes as a synchronized bump', async (t) => {
  const fixture = releaseFixture(t, { laterTip: true, splitBump: true })
  const { request, urls } = registry()
  const publishedPackages = [{ name: '@vaultkeeper/wasm', version: '0.5.0' }]
  assert.deepEqual(
    await missingCrates({ ...fixture, before: fixture.releaseCommit, request, publishedPackages }),
    noRelease,
  )
  assert.deepEqual(urls, [])
})

test('a version-changing push cannot treat a Cargo-only then WASM-only bump as synchronized', async (t) => {
  // One push spans both halves: 0.4.0/0.4.0 -> 0.5.0/0.4.0 -> 0.5.0/0.5.0.
  const fixture = releaseFixture(t, { laterTip: true, splitBump: true })
  const fresh = registry()
  const warnings = []
  const publishedPackages = [{ name: '@vaultkeeper/wasm', version: '0.5.0' }]
  assert.deepEqual(
    await missingCrates({
      ...fixture,
      request: fresh.request,
      publishedPackages,
      warn: (message) => warnings.push(message),
    }),
    noRelease,
  )
  assert.deepEqual(fresh.urls, [])
  assert.match(warnings.join('\n'), /no commit in this push bumps Cargo and @vaultkeeper\/wasm/)
  // Npm evidence naming a commit inside the push cannot stand in for a synchronized bump either.
  for (const gitHead of [fixture.releaseCommit, fixture.commit]) {
    const rerun = registry({ gitHead })
    assert.deepEqual(
      await missingCrates({ ...fixture, request: rerun.request, rerun: true, warn: () => {} }),
      noRelease,
    )
    assert.deepEqual(rerun.urls, [])
  }
})

test('an unrelated npm publication cannot authorize publishing crates', async (t) => {
  const fixture = releaseFixture(t)
  const { request, urls } = registry({ npmStatus: 404 })
  const publishedPackages = [{ name: 'vaultkeeper', version: '0.5.0' }]
  assert.deepEqual(await missingCrates({ ...fixture, request, publishedPackages }), noRelease)
  assert.deepEqual(urls, [npmUrl])
})

test('a fresh matching Changesets publication schedules both missing crates', async (t) => {
  const fixture = releaseFixture(t)
  const { request, urls } = registry()
  const publishedPackages = [{ name: '@vaultkeeper/wasm', version: '0.5.0' }]
  assert.deepEqual(await missingCrates({ ...fixture, request, publishedPackages }), {
    missing: ['vaultkeeper-core', 'vaultkeeper-cli'],
    source: fixture.commit,
  })
  assert.deepEqual(urls, [coreUrl, cliUrl])
})

test('registry errors fail the release instead of scheduling a publish', async (t) => {
  const fixture = releaseFixture(t)
  const { request } = registry({ gitHead: fixture.commit, coreStatus: 503 })
  await assert.rejects(missingCrates({ ...fixture, request }), /HTTP 503/)
})

// Exercise the script with the same environment and output contract as the workflow step.
function reconciliationOutput({
  cwd,
  before,
  commit,
  source,
  attempt,
  eventName = 'push',
  ref = 'refs/heads/main',
  releaseCommit = '',
  published = '[]',
  npmStatus = 200,
}) {
  const registryMock = join(cwd, 'registry.mjs')
  writeFileSync(
    registryMock,
    `globalThis.fetch = async (url) => {
    if (url === ${JSON.stringify(npmUrl)}) {
      return Response.json(
        { name: '@vaultkeeper/wasm', version: '0.5.0', gitHead: '${source}' },
        { status: ${npmStatus} },
      )
    }
    if (url === ${JSON.stringify(coreUrl)}) {
      return Response.json({ name: 'vaultkeeper-core', vers: '0.5.0' })
    }
    if (url === ${JSON.stringify(cliUrl)}) return new Response(null, { status: 404 })
    throw new TypeError('Unexpected registry URL')
  }`,
  )
  const script = fileURLToPath(new URL('./release-reconciliation.mjs', import.meta.url))
  return execFileSync(process.execPath, ['--import', registryMock, script], {
    cwd,
    encoding: 'utf8',
    // Keep the warning annotations out of the asserted step outputs.
    stdio: ['ignore', 'pipe', 'ignore'],
    env: {
      ...process.env,
      GITHUB_EVENT_NAME: eventName,
      GITHUB_REF: ref,
      GITHUB_SHA: commit,
      PUSH_BEFORE: before,
      RELEASE_COMMIT: releaseCommit,
      PUBLISHED_PACKAGES: published,
      GITHUB_RUN_ATTEMPT: attempt,
    },
  })
}

test('the reconciliation entry point emits the validated source and both crate flags', (t) => {
  const fixture = releaseFixture(t, { laterTip: true })
  const { releaseCommit } = fixture
  assert.equal(
    reconciliationOutput({ ...fixture, source: releaseCommit, attempt: '1' }),
    `source=${releaseCommit}\nstore-format-missing=false\ncustody-missing=false\nkeeper-missing=false\ncore-missing=false\ncli-missing=true\n`,
  )
})

test('the reconciliation entry point recognizes a full rerun of the separate docs push', (t) => {
  const fixture = releaseFixture(t, { laterTip: true })
  const { commit, releaseCommit } = fixture
  assert.equal(
    reconciliationOutput({ ...fixture, before: releaseCommit, source: commit, attempt: '2' }),
    `source=${commit}\nstore-format-missing=false\ncustody-missing=false\nkeeper-missing=false\ncore-missing=false\ncli-missing=true\n`,
  )
})

function workflowText() {
  return readFileSync(new URL('../.github/workflows/release.yml', import.meta.url), 'utf8')
}

// Job order in release.yml.
const jobOrder = [
  'validate',
  'rust',
  'ci',
  'release',
  'crates-state',
  'publish-crates',
  'native-release',
  'native-binaries',
]

function jobText(workflow, name) {
  const next = jobOrder[jobOrder.indexOf(name) + 1]
  const body = workflow.split(`\n  ${name}:\n`)[1]
  assert.ok(body, `missing job ${name}`)
  return next ? body.split(`\n  ${next}:\n`)[0] : body
}

// Comments may mention a permission or environment; only the YAML that remains grants one.
function withoutComments(text) {
  return text.replace(/^\s*#.*\n?/gm, '')
}

function stepText(job, name) {
  return job.split(`- name: ${name}\n`)[1]?.split('\n      - ')[0]
}

// Job-level keys sit at four spaces; step keys are deeper.
function jobKey(job, key) {
  return new RegExp(`^    ${key}:(.*)$`, 'm').exec(job)?.[1]?.trim()
}

test('the workflow checks out the validated source to publish', () => {
  const workflow = workflowText()
  const state = jobText(workflow, 'crates-state')
  assert.match(state, /run: node scripts\/release-reconciliation\.mjs >> "\$GITHUB_OUTPUT"/)
  assert.match(state, /PUSH_BEFORE: \$\{\{ github\.event\.before \}\}/)
  assert.match(state, /source: \$\{\{ steps\.release-state\.outputs\.source \}\}/)
  assert.match(
    state,
    /store-format-missing: \$\{\{ steps\.release-state\.outputs\.store-format-missing \}\}/,
  )
  assert.match(state, /custody-missing: \$\{\{ steps\.release-state\.outputs\.custody-missing \}\}/)
  assert.match(state, /core-missing: \$\{\{ steps\.release-state\.outputs\.core-missing \}\}/)
  assert.match(state, /cli-missing: \$\{\{ steps\.release-state\.outputs\.cli-missing \}\}/)
  assert.match(
    state,
    /uses: actions\/checkout@v4\n\s+with:\n\s+ref: \$\{\{ github\.sha \}\}\n(?:\s+#[^\n]*\n)*\s+fetch-depth: 0/,
  )
  const publishJob = jobText(workflow, 'publish-crates')
  assert.match(
    publishJob,
    /uses: actions\/checkout@v4\n\s+with:\n\s+ref: \$\{\{ needs\.crates-state\.outputs\.source \}\}/,
  )
  assert.equal(jobKey(publishJob, 'needs'), '[rust, ci, crates-state]')
  assert.equal(
    jobKey(publishJob, 'if'),
    "${{ !cancelled() && needs.rust.result == 'success' && needs.ci.result == 'success' && needs.crates-state.result == 'success' && needs.crates-state.outputs.source != '' && (needs.crates-state.outputs.store-format-missing == 'true' || needs.crates-state.outputs.custody-missing == 'true' || needs.crates-state.outputs.keeper-missing == 'true' || needs.crates-state.outputs.core-missing == 'true' || needs.crates-state.outputs.cli-missing == 'true') }}",
    'publish-crates must run after a failed release job, but only with passing rust, ci, and crates-state',
  )
  assert.match(publishJob, /for layer in store-format custody keeper core cli; do/)
  assert.match(publishJob, /cargo publish -p "\$crate" --no-verify/)
  for (const layer of ['custody', 'keeper', 'core', 'cli']) {
    assert.ok(
      publishJob.includes(
        `${layer.toUpperCase()}_MISSING: \${{ needs.crates-state.outputs.${layer}-missing }}`,
      ),
    )
  }
})

test('crates release state is computed even when changeset publish failed after WASM published', () => {
  const workflow = workflowText()
  const releaseJob = jobText(workflow, 'release')
  assert.match(releaseJob, /uses: changesets\/action@v1\n\s+id: changesets\n/)
  assert.match(releaseJob, /changesets-outcome: \$\{\{ steps\.changesets\.outcome \}\}/)
  assert.match(
    releaseJob,
    /published-packages: \$\{\{ steps\.changesets\.outputs\.publishedPackages \}\}/,
  )
  const stateJob = jobText(workflow, 'crates-state')
  assert.equal(jobKey(stateJob, 'needs'), '[validate, rust, ci, release]')
  // No implicit success() gate on push (release may fail after WASM publishes), but Changesets
  // must have run; on dispatch, release must be skipped and every validation job passed.
  assert.equal(
    jobKey(stateJob, 'if'),
    "${{ !cancelled() && needs.validate.result == 'success' && needs.rust.result == 'success' && needs.ci.result == 'success' && ((github.event_name == 'push' && needs.release.result != 'skipped' && (needs.release.outputs.changesets-outcome == 'success' || needs.release.outputs.changesets-outcome == 'failure')) || (github.event_name == 'workflow_dispatch' && needs.release.result == 'skipped')) }}",
  )
  const state = stepText(stateJob, 'Determine crates release state')
  assert.ok(state, 'missing release-state step')
  assert.match(state, /^\s+id: release-state\n/)
  assert.match(state, /PUBLISHED_PACKAGES: \$\{\{ needs\.release\.outputs\.published-packages \}\}/)
})

test('the crates release state job is read-only and outside every environment', () => {
  const stateJob = jobText(workflowText(), 'crates-state')
  assert.match(stateJob, /\n    permissions:\n      contents: read\n    outputs:\n/)
  assert.equal(jobKey(stateJob, 'environment'), undefined)
  assert.doesNotMatch(withoutComments(stateJob), /environment:|id-token|: write|secrets\./)
})

test('publish-crates is read-only and builds the verified source', () => {
  const publishJob = jobText(workflowText(), 'publish-crates')
  assert.match(publishJob, /\n    permissions:\n      contents: read\n    steps:\n/)
  assert.doesNotMatch(publishJob, /id-token|contents: write|pull-requests/)
  assert.match(publishJob, /CARGO_REGISTRY_TOKEN: \$\{\{ secrets\.CARGO_TOKEN \}\}/)
})

test('a push cannot replace a queued manual recovery, and pushes still run one at a time', () => {
  const header = workflowText().split('\njobs:\n')[0]
  const concurrency = /\nconcurrency:\n((?: {2}.*\n)+)/.exec(header)?.[1]
  assert.ok(concurrency, 'missing workflow-level concurrency')
  // The event name separates dispatch from push groups; every push shares one group on main.
  assert.match(
    concurrency,
    /^ {2}group: \$\{\{ github\.workflow \}\}-\$\{\{ github\.event_name \}\}-\$\{\{ github\.ref \}\}$/m,
  )
  assert.match(concurrency, /^ {2}cancel-in-progress: false$/m)
})

test('the workflow grants no write access by default; only release and native assets write', () => {
  const workflow = workflowText()
  const header = workflow.split('\njobs:\n')[0]
  assert.match(header, /\npermissions:\n  contents: read\n(?:\n|#)/)
  assert.doesNotMatch(withoutComments(header), /write/)
  for (const name of jobOrder) {
    const job = jobText(workflow, name)
    if (name === 'release') {
      assert.match(job, /\n    permissions:\n      contents: write\n/)
      continue
    }
    if (name === 'native-binaries') {
      assert.match(
        job,
        /\n    permissions:\n      contents: write\n      id-token: write\n      attestations: write\n    uses:/,
      )
      continue
    }
    assert.doesNotMatch(withoutComments(job), /: write\b/, `${name} must not grant write access`)
  }
})

// Run the workflow's own tag step against a Changesets publishedPackages value.
function nativeReleaseTag(publishedPackages) {
  const step = stepText(jobText(workflowText(), 'native-release'), 'Resolve release tag')
  const script = step?.split('        run: |\n')[1]?.replace(/^ {10}/gm, '')
  assert.ok(script, 'missing tag script')
  const directory = mkdtempSync(join(tmpdir(), 'native-release-'))
  const output = join(directory, 'output')
  try {
    execFileSync('bash', ['-eo', 'pipefail', '-c', script], {
      env: {
        ...process.env,
        PUBLISHED_PACKAGES: JSON.stringify(publishedPackages),
        GITHUB_OUTPUT: output,
      },
      stdio: 'pipe',
    })
    return readFileSync(output, 'utf8')
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
}

// Changesets tags each package as <name>@<version>; the native CLI shares the WASM version.
test('native archives target the WASM release tag, not another published package', () => {
  const others = [
    { name: '@vaultkeeper/cli', version: '0.4.1' },
    { name: 'vaultkeeper', version: '0.10.1' },
  ]
  assert.equal(
    nativeReleaseTag([...others, { name: '@vaultkeeper/wasm', version: '0.7.0' }]),
    'tag=@vaultkeeper/wasm@0.7.0\n',
  )
  assert.throws(() => nativeReleaseTag(others))
})

test('a release calls the native binaries workflow instead of relying on a release event', () => {
  const workflow = workflowText()
  const resolve = jobText(workflow, 'native-release')
  assert.equal(jobKey(resolve, 'needs'), 'release')
  // Changesets can fail on one package after the WASM package was released.
  assert.equal(
    jobKey(resolve, 'if'),
    `\${{ !cancelled() && needs.release.result != 'skipped' && contains(needs.release.outputs.published-packages, '"@vaultkeeper/wasm"') }}`,
  )
  const native = jobText(workflow, 'native-binaries')
  assert.equal(jobKey(native, 'needs'), 'native-release')
  assert.equal(
    jobKey(native, 'if'),
    "${{ !cancelled() && needs.native-release.result == 'success' }}",
  )
  assert.equal(jobKey(native, 'uses'), './.github/workflows/native-binaries.yml')
  assert.match(native, /^      tag: \$\{\{ needs\.native-release\.outputs\.tag \}\}$/m)
  assert.match(native, /^      dry-run: false$/m)
})

test('the dispatched release commit is validated before any job builds it', () => {
  const workflow = workflowText()
  const validate = jobText(workflow, 'validate')
  assert.equal(jobKey(validate, 'needs'), undefined)
  assert.match(validate, /\n    permissions:\n      contents: read\n/)
  assert.match(validate, /commit: \$\{\{ steps\.bounds\.outputs\.commit \}\}/)
  assert.match(
    validate,
    /uses: actions\/checkout@v4\n\s+with:\n\s+ref: \$\{\{ github\.sha \}\}\n(?:\s+#[^\n]*\n)*\s+fetch-depth: 0\n/,
  )
  const bounds = stepText(validate, 'Resolve release commit')
  assert.match(bounds, /^\s+id: bounds\n/)
  assert.match(bounds, /RELEASE_COMMIT: \$\{\{ inputs\.release-commit \}\}/)
  assert.match(
    bounds,
    /run: node scripts\/release-reconciliation\.mjs --commit >> "\$GITHUB_OUTPUT"/,
  )
  assert.match(jobKey(jobText(workflow, 'rust'), 'needs'), /^(validate|\[validate\b.*\])$/)
  assert.match(jobKey(jobText(workflow, 'ci'), 'needs'), /^\[validate, rust\]$/)
  for (const job of ['rust', 'ci']) {
    assert.match(
      jobText(workflow, job),
      /uses: actions\/checkout@v4\n\s+with:\n\s+ref: \$\{\{ needs\.validate\.outputs\.commit \}\}\n/,
    )
  }
  // The raw input is only ever passed to the validation script through the environment.
  const inputUses = workflow
    .split('\n')
    .filter((line) => line.includes('inputs.') && !line.trim().startsWith('#'))
  assert.ok(inputUses.length > 0)
  for (const line of inputUses) {
    assert.match(line, /^\s+RELEASE_COMMIT: \$\{\{ inputs\.release-commit \}\}$/)
  }
  // Every checkout names a trusted ref: main's own SHA, the validated commit, or verified source.
  const refs = [
    ...workflow.matchAll(/uses: actions\/checkout@v4\n(?:\s+with:\n\s+ref: ([^\n]+)\n)?/g),
  ]
  assert.deepEqual(
    refs.map((match) => match[1]),
    [
      '${{ github.sha }}',
      '${{ needs.validate.outputs.commit }}',
      '${{ needs.validate.outputs.commit }}',
      undefined,
      '${{ github.sha }}',
      '${{ needs.crates-state.outputs.source }}',
    ],
  )
})

test('a manual recovery never saves caches or fails on newer Clippy lints', () => {
  const workflow = workflowText()
  const rustCaches = [...workflow.matchAll(/uses: Swatinem\/rust-cache@v2\n([^\n]*\n[^\n]*\n)?/g)]
  assert.equal(rustCaches.length, 2)
  for (const [, withBlock] of rustCaches) {
    assert.match(
      withBlock ?? '',
      /^\s+with:\n\s+save-if: \$\{\{ github\.event_name == 'push' \}\}\n$/,
    )
  }
  const setupNodes = [
    ...workflow.matchAll(/uses: actions\/setup-node@v\d+\n\s+with:\n((?:\s{10}[^\n]*\n)+)/g),
  ]
  assert.ok(setupNodes.length >= 3)
  for (const [, withBlock] of setupNodes) {
    const cache = /^\s+(?:cache|package-manager-cache): ([^\n]+)$/m.exec(withBlock)?.[1]
    if (cache === undefined || cache === 'false') continue
    assert.equal(cache, "${{ github.event_name == 'push' && 'pnpm' || '' }}")
  }
  const clippy = stepText(jobText(workflow, 'rust'), 'Clippy')
  assert.match(clippy, /^\s+if: github\.event_name == 'push'\n\s+run: cargo clippy /)
  assert.match(stepText(jobText(workflow, 'rust'), 'Test'), /^\s+run: cargo test\n?$/)
})

test('a manual recovery dispatch never runs install, build, Changesets, or npm-publish', () => {
  const workflow = workflowText()
  assert.match(
    workflow,
    /\n  workflow_dispatch:\n    inputs:\n      release-commit:\n[^\n]*\n        required: true\n        type: string\n/,
  )
  const releaseJob = jobText(workflow, 'release')
  assert.equal(jobKey(releaseJob, 'if'), "github.event_name == 'push'")
  assert.equal(jobKey(releaseJob, 'environment'), 'npm-publish')
  assert.match(
    releaseJob,
    /- if: github\.event_name == 'push'\n\s+run: pnpm install --frozen-lockfile\n/,
  )
  assert.match(releaseJob, /- if: github\.event_name == 'push'\n\s+run: pnpm build\n/)
  assert.match(
    releaseJob,
    /uses: changesets\/action@v1\n\s+id: changesets\n\s+if: github\.event_name == 'push'\n/,
  )
  // Every step that can reach npm is gated to push.
  const ungated = releaseJob
    .split('\n      - ')
    .map((step) => step.replace(/^\s*#.*$/gm, ''))
    .filter((step) =>
      /uses: changesets\/|run: [^\n]*(pnpm (install|build)|changeset|npm publish)/.test(step),
    )
    .filter((step) => !step.includes("if: github.event_name == 'push'"))
  assert.deepEqual(ungated, [])
  // Only the release job may enter npm-publish. Besides it, only native-binaries may mint an OIDC
  // token, for build attestations.
  for (const name of jobOrder.filter((job) => job !== 'release')) {
    const job = withoutComments(jobText(workflow, name))
    assert.doesNotMatch(job, /npm-publish/, name)
    if (name !== 'native-binaries') assert.doesNotMatch(job, /id-token/, name)
  }
  // A dispatch skips release, which skips native-release and then native-binaries.
  assert.match(
    jobKey(jobText(workflow, 'native-release'), 'if'),
    /&& needs\.release\.result != 'skipped' &&/,
  )
  assert.match(
    jobKey(jobText(workflow, 'native-binaries'), 'if'),
    /&& needs\.native-release\.result == 'success' \}\}$/,
  )
  const state = stepText(jobText(workflow, 'crates-state'), 'Determine crates release state')
  assert.match(state, /RELEASE_COMMIT: \$\{\{ inputs\.release-commit \}\}/)
  // The input reaches the script only through the environment, never the shell text.
  assert.doesNotMatch(state.split('run:')[1] ?? '', /inputs\./)
})

test('skipped publications with a version change or fresh WASM publish emit a warning', async (t) => {
  const cases = [
    // Cargo moved without WASM.
    [
      releaseFixture(t, { wasm: '0.4.0' }),
      {},
      [],
      /differs from @vaultkeeper\/wasm version 0\.4\.0/,
    ],
    // Cargo and WASM moved in separate commits within one push to a mismatched pair.
    [
      releaseFixture(t, { cargo: '0.5.0', wasm: '0.4.1' }),
      {},
      [{ name: '@vaultkeeper/wasm', version: '0.4.1' }],
      /differs from/,
    ],
    // Fresh WASM on a same-version push without a synchronized bump behind it.
    [
      releaseFixture(t, { laterTip: true, splitBump: true }),
      { useReleaseAsBefore: true },
      [{ name: '@vaultkeeper/wasm', version: '0.5.0' }],
      /no synchronized Cargo and @vaultkeeper\/wasm bump to 0\.5\.0/,
    ],
    // The bump was pushed but WASM never reached npm.
    [releaseFixture(t), { npmStatus: 404 }, [], /@vaultkeeper\/wasm@0\.5\.0 is not on npm/],
  ]
  for (const [fixture, { useReleaseAsBefore, npmStatus }, publishedPackages, pattern] of cases) {
    const warnings = []
    const { request } = registry({ npmStatus })
    const before = useReleaseAsBefore ? fixture.releaseCommit : fixture.before
    assert.deepEqual(
      await missingCrates({
        ...fixture,
        before,
        request,
        publishedPackages,
        warn: (message) => warnings.push(message),
      }),
      noRelease,
    )
    assert.equal(warnings.length, 1, String(pattern))
    assert.match(warnings[0], pattern)
    assert.match(warnings[0], /^Not publishing vaultkeeper crates for [a-f0-9]{40}: /)
  }
})

test('a separate Cargo version change records why crates were not published', async (t) => {
  const fixture = releaseFixture(t, { laterTip: true, splitBump: true })
  const warnings = []
  // The push spans only the WASM half of a split bump.
  const splitBefore = execFileSync('git', ['rev-parse', `${fixture.releaseCommit}^1`], {
    cwd: fixture.cwd,
    encoding: 'utf8',
  }).trim()
  const { request, urls } = registry()
  assert.deepEqual(
    await missingCrates({
      ...fixture,
      before: splitBefore,
      request,
      warn: (message) => warnings.push(message),
    }),
    noRelease,
  )
  assert.deepEqual(urls, [])
  assert.equal(warnings.length, 0, 'a WASM-only change without a fresh publish is ordinary')

  const fresh = [{ name: '@vaultkeeper/wasm', version: '0.5.0' }]
  assert.deepEqual(
    await missingCrates({
      ...fixture,
      before: splitBefore,
      request,
      publishedPackages: fresh,
      warn: (message) => warnings.push(message),
    }),
    noRelease,
  )
  assert.equal(warnings.length, 1)
  assert.match(warnings[0], /did not change together/)
})

test('an ordinary push without a version change or fresh publish stays silent', async (t) => {
  const fixture = releaseFixture(t, { cargo: '0.4.0', laterTip: true })
  const warnings = []
  const { request, urls } = registry()
  assert.deepEqual(
    await missingCrates({
      ...fixture,
      before: fixture.releaseCommit,
      request,
      warn: (message) => warnings.push(message),
    }),
    noRelease,
  )
  assert.deepEqual(urls, [])
  assert.deepEqual(warnings, [])
})

test('the entry point writes warnings to stderr so step outputs stay parseable', (t) => {
  const fixture = releaseFixture(t)
  const script = fileURLToPath(new URL('./release-reconciliation.mjs', import.meta.url))
  const registryMock = join(fixture.cwd, 'registry.mjs')
  writeFileSync(registryMock, `globalThis.fetch = async () => new Response(null, { status: 404 })`)
  const result = spawnSync(process.execPath, ['--import', registryMock, script], {
    cwd: fixture.cwd,
    encoding: 'utf8',
    env: {
      ...process.env,
      GITHUB_EVENT_NAME: 'push',
      GITHUB_REF: 'refs/heads/main',
      GITHUB_SHA: fixture.commit,
      PUSH_BEFORE: fixture.before,
      RELEASE_COMMIT: '',
      PUBLISHED_PACKAGES: '[]',
      GITHUB_RUN_ATTEMPT: '1',
    },
  })
  assert.equal(result.status, 0, result.stderr)
  assert.equal(
    result.stdout,
    'source=\nstore-format-missing=false\ncustody-missing=false\nkeeper-missing=false\ncore-missing=false\ncli-missing=false\n',
  )
  assert.match(
    result.stderr,
    /^::warning::Not publishing vaultkeeper crates for [a-f0-9]{40}: @vaultkeeper\/wasm@0\.5\.0 is not on npm\n$/,
  )
})

test('a manual recovery evaluates the release commit against its first parent', (t) => {
  const fixture = releaseFixture(t, { laterTip: true })
  const bounds = releaseBounds({
    eventName: 'workflow_dispatch',
    githubSha: fixture.laterCommit,
    ref: 'refs/heads/main',
    releaseCommit: fixture.releaseCommit,
    pushBefore: '',
    cwd: fixture.cwd,
  })
  assert.deepEqual(bounds, {
    before: fixture.before,
    commit: fixture.releaseCommit,
    rerun: true,
    dispatch: true,
  })
  assert.deepEqual(
    releaseBounds({
      eventName: 'push',
      pushBefore: fixture.before,
      githubSha: fixture.commit,
      attempt: '2',
      cwd: fixture.cwd,
    }),
    { before: fixture.before, commit: fixture.commit, rerun: true, dispatch: false },
  )
})

test('a manual recovery rejects malformed, off-main, or unknown release commits', (t) => {
  const fixture = releaseFixture(t)
  const git = (...args) => execFileSync('git', args, { cwd: fixture.cwd, encoding: 'utf8' }).trim()
  // A commit reachable only through a merged side branch is not on main's first-parent history.
  git('checkout', '-q', '-b', 'side', fixture.before)
  writeFileSync(join(fixture.cwd, 'side.txt'), 'side\n')
  git('add', '.')
  git('commit', '-q', '-m', 'Side')
  const side = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-')
  git('merge', '-q', '--no-ff', '-m', 'Merge side', 'side')
  const tip = git('rev-parse', 'HEAD')
  const dispatch = (overrides) =>
    releaseBounds({
      eventName: 'workflow_dispatch',
      githubSha: tip,
      ref: 'refs/heads/main',
      releaseCommit: fixture.releaseCommit,
      cwd: fixture.cwd,
      ...overrides,
    })
  assert.equal(dispatch({}).commit, fixture.releaseCommit)
  assert.throws(
    () => dispatch({ releaseCommit: fixture.releaseCommit.slice(0, 7) }),
    /40-character/,
  )
  assert.throws(() => dispatch({ releaseCommit: '' }), /40-character/)
  assert.throws(() => dispatch({ releaseCommit: undefined }), /40-character/)
  assert.throws(() => dispatch({ releaseCommit: 'main' }), /40-character/)
  assert.throws(() => dispatch({ ref: 'refs/heads/other' }), /must run from refs\/heads\/main/)
  assert.throws(() => dispatch({ releaseCommit: side }), /first-parent history/)
  assert.throws(() => dispatch({ releaseCommit: 'f'.repeat(40) }), /first-parent history/)
  assert.throws(() => releaseBounds({ eventName: 'pull_request' }), /Unsupported/)
  assert.throws(() => releaseBounds({ eventName: undefined }), /Unsupported/)
})

test('the entry point recovers a stuck release by dispatch, publishing only from npm evidence', (t) => {
  const fixture = releaseFixture(t, { laterTip: true })
  const { releaseCommit, laterCommit } = fixture
  // main has moved on past the release; the stale fresh-publish claim must be ignored.
  const dispatch = {
    ...fixture,
    commit: laterCommit,
    before: '',
    eventName: 'workflow_dispatch',
    releaseCommit,
    attempt: '1',
    published: JSON.stringify([{ name: '@vaultkeeper/wasm', version: '0.5.0' }]),
  }
  assert.equal(
    reconciliationOutput({ ...dispatch, source: releaseCommit }),
    `source=${releaseCommit}\nstore-format-missing=false\ncustody-missing=false\nkeeper-missing=false\ncore-missing=false\ncli-missing=true\n`,
  )
  assert.equal(
    reconciliationOutput({ ...dispatch, source: releaseCommit, npmStatus: 404 }),
    'source=\nstore-format-missing=false\ncustody-missing=false\nkeeper-missing=false\ncore-missing=false\ncli-missing=false\n',
  )
  // npm evidence for a different commit than the dispatched release is rejected outright.
  assert.throws(() => reconciliationOutput({ ...dispatch, source: laterCommit }))
})

test('the validate entry point prints only a verified release commit', (t) => {
  const fixture = releaseFixture(t, { laterTip: true })
  const script = fileURLToPath(new URL('./release-reconciliation.mjs', import.meta.url))
  // Any registry access would mean validation reached past releaseBounds.
  const registryMock = join(fixture.cwd, 'registry.mjs')
  writeFileSync(registryMock, `globalThis.fetch = async () => { throw new TypeError('network') }`)
  const run = (env) =>
    spawnSync(process.execPath, ['--import', registryMock, script, '--commit'], {
      cwd: fixture.cwd,
      encoding: 'utf8',
      env: {
        ...process.env,
        GITHUB_REF: 'refs/heads/main',
        GITHUB_SHA: fixture.laterCommit,
        PUSH_BEFORE: '',
        RELEASE_COMMIT: '',
        PUBLISHED_PACKAGES: '[]',
        GITHUB_RUN_ATTEMPT: '1',
        ...env,
      },
    })
  const push = run({ GITHUB_EVENT_NAME: 'push', PUSH_BEFORE: fixture.before })
  assert.equal(push.status, 0, push.stderr)
  assert.equal(push.stdout, `commit=${fixture.laterCommit}\n`)
  const dispatch = run({
    GITHUB_EVENT_NAME: 'workflow_dispatch',
    RELEASE_COMMIT: fixture.releaseCommit,
  })
  assert.equal(dispatch.status, 0, dispatch.stderr)
  assert.equal(dispatch.stdout, `commit=${fixture.releaseCommit}\n`)
  for (const releaseCommit of ['f'.repeat(40), fixture.releaseCommit.slice(0, 7), '']) {
    const rejected = run({ GITHUB_EVENT_NAME: 'workflow_dispatch', RELEASE_COMMIT: releaseCommit })
    assert.notEqual(rejected.status, 0)
    assert.equal(rejected.stdout, '')
  }
  const offMain = run({
    GITHUB_EVENT_NAME: 'workflow_dispatch',
    GITHUB_REF: 'refs/heads/other',
    RELEASE_COMMIT: fixture.releaseCommit,
  })
  assert.notEqual(offMain.status, 0)
  assert.equal(offMain.stdout, '')
})
