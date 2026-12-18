// A release pairs a synchronized Cargo and WASM version bump with the npm publication's source.
// A later main push can publish WASM if it takes the pending bump run's place. In that case,
// only the publishing push tip can authorize crates publication, including on a full rerun.
// A crates.io index 404 or an exact version missing from a valid index entry permits publishing.
// A manual workflow_dispatch names a stuck release commit and replays the same checks for it alone.
import { execFileSync } from 'node:child_process'
import { pathToFileURL } from 'node:url'

// The WASM npm package carries the version shared by the published Rust crates.
const wasmName = '@vaultkeeper/wasm'
const wasmManifest = 'packages/vaultkeeper-wasm/package.json'
const cargoManifest = 'Cargo.toml'
const crateNames = [
  'vaultkeeper-store-format',
  'vaultkeeper-custody',
  'vaultkeeper-keeper',
  'vaultkeeper-core',
  'vaultkeeper-cli',
]
const npmRegistry = 'https://registry.npmjs.org'
const releaseRepository = 'https://github.com/mike-north/vaultkeeper'
const releaseRef = 'refs/heads/main'
const provenanceType = 'https://slsa.dev/provenance/v1'
const commitSha = /^[a-f0-9]{40}$/

// Changesets may switch branches to update its version PR, so read manifests from Git objects.
function readManifest(commit, manifest, cwd) {
  return execFileSync('git', ['show', `${commit}:${manifest}`], { cwd, encoding: 'utf8' })
}

// The publishable crates inherit their version from Cargo's workspace package section.
function workspaceVersion(manifest) {
  const section = manifest.split(/^\[/m).find((part) => part.startsWith('workspace.package]'))
  const version = /^version\s*=\s*"([^"]+)"\s*$/m.exec(section ?? '')?.[1]
  if (!version) {
    throw new TypeError('Missing version in Cargo.toml [workspace.package]')
  }
  return version
}

// Read the two versions that must agree before any crate can be published.
function versionsAt(commit, cwd) {
  return {
    cargo: workspaceVersion(readManifest(commit, cargoManifest, cwd)),
    wasm: JSON.parse(readManifest(commit, wasmManifest, cwd)).version,
  }
}

// The version script updates both manifests in the same release commit. For a same-version
// push, look past manifest edits that kept the version and find the preceding version pair.
function hasEarlierSynchronizedBump(before, version, cwd) {
  const manifests = [cargoManifest, wasmManifest]
  const history = execFileSync(
    'git',
    ['log', '--first-parent', '--full-history', '--format=%H', before, '--', ...manifests],
    { cwd, encoding: 'utf8' },
  ).trim()
  for (const revision of history.split('\n')) {
    const paths = execFileSync('git', ['ls-tree', '--name-only', revision, '--', ...manifests], {
      cwd,
      encoding: 'utf8',
    }).trim()
    // A version introduced with one of the manifests has no preceding pair to compare.
    if (paths.split('\n').length !== manifests.length) return false
    const previous = versionsAt(revision, cwd)
    if (previous.cargo !== version || previous.wasm !== version) {
      return previous.cargo !== version && previous.wasm !== version
    }
  }
  return false
}

// A version-changing push may hold several commits. Comparing only its endpoints would accept a
// Cargo-only bump followed by a WASM-only bump, so require one first-parent commit in the push
// that moves both versions to the release version together, as the version script does.
function hasSynchronizedBumpInPush(before, commit, version, cwd) {
  const pushed = execFileSync('git', ['rev-list', '--first-parent', `${before}..${commit}`], {
    cwd,
    encoding: 'utf8',
  })
    .trim()
    .split('\n')
    .filter(Boolean)
  // A revision missing either manifest cannot be one side of a synchronized transition.
  const versionsOrNull = (revision) => {
    try {
      return versionsAt(revision, cwd)
    } catch {
      return null
    }
  }
  return pushed.some((revision) => {
    const next = versionsOrNull(revision)
    if (next?.cargo !== version || next.wasm !== version) return false
    const parent = versionsOrNull(`${revision}^1`)
    return parent !== null && parent.cargo !== version && parent.wasm !== version
  })
}

// Missing versions are a normal release state. Other registry failures must stop publication.
async function registryResponse(url, request) {
  const response = await request(url, {
    headers: { 'cache-control': 'no-cache' },
    signal: AbortSignal.timeout(30_000),
  })
  if (response.status !== 200 && response.status !== 404) {
    throw new TypeError(`Registry lookup failed for ${url}: HTTP ${response.status}`)
  }
  return response
}

// Trusted publishing can omit gitHead. npm verifies provenance at publish time and serves it
// from a version-specific endpoint. Match its tarball and release workflow before using its SHA.
async function provenanceSource(metadata, version, request) {
  const dist = metadata.dist
  if (dist?.attestations?.provenance?.predicateType !== provenanceType) return undefined

  const integrity = /^sha512-([A-Za-z0-9+/]{86}==)$/.exec(dist.integrity)?.[1]
  if (!integrity) return undefined
  const digest = Buffer.from(integrity, 'base64').toString('hex')

  const url = `${npmRegistry}/-/npm/v1/attestations/${encodeURIComponent(wasmName)}@${encodeURIComponent(version)}`
  const response = await registryResponse(url, request)
  if (response.status === 404) return undefined
  const { attestations } = await response.json()
  const payload = attestations?.find((entry) => entry.predicateType === provenanceType)?.bundle
    ?.dsseEnvelope?.payload
  if (typeof payload !== 'string') return undefined

  const statement = JSON.parse(Buffer.from(payload, 'base64').toString('utf8'))
  const subject = `pkg:npm/%40vaultkeeper/wasm@${version}`
  if (
    statement?._type !== 'https://in-toto.io/Statement/v1' ||
    statement.predicateType !== provenanceType ||
    !statement.subject?.some((entry) => entry.name === subject && entry.digest?.sha512 === digest)
  ) {
    return undefined
  }

  const build = statement.predicate?.buildDefinition
  const workflow = build?.externalParameters?.workflow
  if (
    build?.buildType !== 'https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1' ||
    workflow?.repository !== releaseRepository ||
    workflow.ref !== releaseRef ||
    workflow.path !== '.github/workflows/release.yml'
  ) {
    return undefined
  }
  return build.resolvedDependencies?.find(
    (entry) => entry.uri === `git+${releaseRepository}@${releaseRef}`,
  )?.digest?.gitCommit
}

// Main's first-parent history admits the release bump and any follow-ups in this push.
// A same-version commit from before the push, a later push, or a side branch cannot authorize recovery.
function validateSource(source, { before, commit, version, cwd }) {
  if (typeof source !== 'string' || !commitSha.test(source)) {
    throw new TypeError(`Missing or invalid npm source commit for ${wasmName}@${version}`)
  }
  if (source === commit) return

  const pushedCommits = execFileSync(
    'git',
    ['rev-list', '--first-parent', `${before}..${commit}`],
    {
      cwd,
      encoding: 'utf8',
    },
  )
    .trim()
    .split('\n')
  if (!pushedCommits.includes(source)) {
    throw new TypeError(`npm source commit for ${wasmName}@${version} is outside the release push`)
  }
  const sourceVersions = versionsAt(source, cwd)
  if (sourceVersions.cargo !== version || sourceVersions.wasm !== version) {
    throw new TypeError(
      `npm source commit for ${wasmName}@${version} has different release versions`,
    )
  }
}

// Surface a skipped publication as an annotation. stdout carries the step outputs, so write the
// workflow command to stderr, which the Actions runner also scans for commands.
function annotate(message) {
  process.stderr.write(`::warning::${message}\n`)
}

// Return the crate names that still need publishing and the exact tree they must be built from.
export async function missingCrates({
  before,
  commit,
  publishedPackages,
  rerun = false,
  cwd,
  request = fetch,
  warn = annotate,
}) {
  if (
    typeof before !== 'string' ||
    !commitSha.test(before) ||
    typeof commit !== 'string' ||
    !commitSha.test(commit)
  ) {
    throw new TypeError('Expected the original GitHub push commit SHAs')
  }
  const noRelease = { missing: [], source: null }
  if (before === '0'.repeat(40)) return noRelease

  const { cargo: version, wasm } = versionsAt(commit, cwd)
  const previous = versionsAt(before, cwd)
  const cargoChanged = previous.cargo !== version
  const wasmChanged = previous.wasm !== wasm
  const fresh = publishedPackages.some(
    (pkg) => pkg.name === wasmName && (pkg.version === version || pkg.version === wasm),
  )
  // An ordinary push (no version change, no fresh WASM publish) stays silent. Any other skip is
  // a release that will not reach crates.io, so say why instead of leaving the job skipped.
  const skip = (reason) => {
    if (fresh || cargoChanged) {
      warn(`Not publishing vaultkeeper crates for ${commit}: ${reason}`)
    }
    return noRelease
  }
  if (wasm !== version) {
    return skip(`Cargo workspace version ${version} differs from ${wasmName} version ${wasm}`)
  }
  if (cargoChanged !== wasmChanged) {
    return skip(
      `the Cargo (${previous.cargo} -> ${version}) and ${wasmName} (${previous.wasm} -> ${wasm}) versions did not change together`,
    )
  }

  // An ordinary first attempt with no version change or fresh WASM publish needs no lookup.
  // On a rerun the fresh Changesets output can be gone, so check for the exact npm source.
  if (!cargoChanged) {
    if (!fresh && !rerun) return noRelease
    if (!hasEarlierSynchronizedBump(before, version, cwd)) {
      return skip(`no synchronized Cargo and ${wasmName} bump to ${version} precedes this push`)
    }
  } else if (!hasSynchronizedBumpInPush(before, commit, version, cwd)) {
    return skip(`no commit in this push bumps Cargo and ${wasmName} to ${version} together`)
  }

  // A fresh Changesets publish used the checked-out push tip and may precede npm replication.
  let source = commit
  if (!fresh) {
    const url = `${npmRegistry}/${encodeURIComponent(wasmName)}/${encodeURIComponent(version)}`
    const response = await registryResponse(url, request)
    if (response.status === 404) {
      return skip(`${wasmName}@${version} is not on npm`)
    }
    const metadata = await response.json()
    if (metadata.name !== wasmName || metadata.version !== version) {
      throw new TypeError(`Unexpected npm metadata for ${wasmName}@${version}`)
    }
    source = metadata.gitHead ?? (await provenanceSource(metadata, version, request))
    if (cargoChanged) {
      validateSource(source, { before, commit, version, cwd })
    } else if (source !== commit) {
      return skip(`${wasmName}@${version} was published from ${source}, not this commit`)
    }
  }

  // Historical releases can predate a crate or include the keeper before it was publishable.
  const sourceCrates = crateNames.filter((name) => {
    const manifest = `crates/${name}/Cargo.toml`
    const exists = execFileSync('git', ['ls-tree', '--name-only', source, '--', manifest], {
      cwd,
      encoding: 'utf8',
    }).trim()
    if (name === 'vaultkeeper-keeper' && exists) {
      const packageSection = readManifest(source, manifest, cwd)
        .split(/^\[/m)
        .find((part) => part.startsWith('package]'))
      return !/^publish\s*=\s*false\s*(?:#.*)?$/m.test(packageSection ?? '')
    }
    return exists || name === 'vaultkeeper-core' || name === 'vaultkeeper-cli'
  })
  const results = await Promise.all(
    sourceCrates.map(async (name) => {
      const response = await registryResponse(`https://index.crates.io/va/ul/${name}`, request)
      if (response.status === 404) {
        return name
      }
      // Yanked versions still occupy their version number and cannot be republished.
      const entries = (await response.text()).trim().split('\n').map(JSON.parse)
      if (entries.some((entry) => entry.name !== name || typeof entry.vers !== 'string')) {
        throw new TypeError(`Unexpected crates.io index metadata for ${name}`)
      }
      return entries.some((entry) => entry.vers === version) ? undefined : name
    }),
  )
  return { missing: results.filter((name) => name !== undefined), source }
}

// Resolve the push boundaries for the event that started the release workflow.
// A push run evaluates exactly the pushed range. A manual recovery run names one release commit
// on main's first-parent history and evaluates it as if it had been pushed on its own: `before`
// is its first parent. It always looks npm up (there is no fresh Changesets output), and every
// provenance and source check in missingCrates still applies to that range.
export function releaseBounds({
  eventName,
  pushBefore,
  githubSha,
  ref,
  releaseCommit,
  attempt,
  cwd,
}) {
  if (eventName === 'push') {
    return { before: pushBefore, commit: githubSha, rerun: Number(attempt) > 1, dispatch: false }
  }
  if (eventName !== 'workflow_dispatch') {
    throw new TypeError(`Unsupported release workflow event: ${eventName}`)
  }
  if (typeof releaseCommit !== 'string' || !commitSha.test(releaseCommit)) {
    throw new TypeError('Manual crates recovery needs the full 40-character release commit SHA')
  }
  if (ref !== releaseRef) {
    throw new TypeError(`Manual crates recovery must run from ${releaseRef}, not ${ref}`)
  }
  const mainHistory = execFileSync('git', ['rev-list', '--first-parent', githubSha], {
    cwd,
    encoding: 'utf8',
  })
    .trim()
    .split('\n')
  if (!mainHistory.includes(releaseCommit)) {
    throw new TypeError(
      `Release commit ${releaseCommit} is not on ${releaseRef}'s first-parent history`,
    )
  }
  const before = execFileSync('git', ['rev-parse', '--verify', `${releaseCommit}^1`], {
    cwd,
    encoding: 'utf8',
  }).trim()
  return { before, commit: releaseCommit, rerun: true, dispatch: true }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const {
    GITHUB_EVENT_NAME: eventName,
    PUSH_BEFORE: pushBefore,
    GITHUB_SHA: githubSha,
    GITHUB_REF: ref,
    RELEASE_COMMIT: releaseCommit,
    PUBLISHED_PACKAGES: published,
    GITHUB_RUN_ATTEMPT: attempt,
  } = process.env
  const { before, commit, rerun, dispatch } = releaseBounds({
    eventName,
    pushBefore,
    githubSha,
    ref,
    releaseCommit,
    attempt,
  })
  // `--commit` only validates the event and prints the commit for the validate job, so the
  // build and test jobs never check out an unverified dispatch input.
  if (process.argv.includes('--commit')) {
    process.stdout.write(`commit=${commit}\n`)
    process.exit(0)
  }
  const { missing, source } = await missingCrates({
    before,
    commit,
    // A manual recovery never publishes npm, so no Changesets output can vouch for the source.
    publishedPackages: dispatch ? [] : JSON.parse(published || '[]'),
    rerun,
  })
  process.stdout.write(
    `source=${source ?? ''}\nstore-format-missing=${missing.includes('vaultkeeper-store-format')}\ncustody-missing=${missing.includes('vaultkeeper-custody')}\nkeeper-missing=${missing.includes('vaultkeeper-keeper')}\ncore-missing=${missing.includes('vaultkeeper-core')}\ncli-missing=${missing.includes('vaultkeeper-cli')}\n`,
  )
}
