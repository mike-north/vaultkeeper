// Require an audit trail for each use, and no secret value in either audit log.
//
// The native CLI and the embedded SDK write separate logs. Each use is bounded
// by a copy of its log taken immediately before and after it. Because the logs
// are append-only, the final log must still begin with the later copy.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const secret = 'vk-mvp-synthetic-secret-83f6'
const uses = [
  { name: 'profile-run', log: 'keeper-audit.jsonl' },
  { name: 'embedded-fetch', log: 'keeper-audit-node.jsonl' },
]

/** Parse complete records; the audit format requires readers to skip partial lines. */
function records(text) {
  return text.split('\n').flatMap((line) => {
    try {
      const record = JSON.parse(line)
      return typeof record === 'object' && record !== null ? [record] : []
    } catch {
      return []
    }
  })
}

/** An attempt counts as a release only if it was allowed and its last outcome is `released`. */
function releasedAttempts(added) {
  const attempts = new Map()
  for (const record of added) {
    const id = record.attemptId ?? record.requestDigest
    if (typeof id !== 'string') continue
    attempts.set(id, [...(attempts.get(id) ?? []), record])
  }
  return [...attempts.values()].filter(
    (attempt) =>
      attempt.every((record) => record.decision === 'allow') &&
      attempt[0].outcome === 'decision' &&
      attempt.at(-1).outcome === 'released',
  )
}

function check({ name, log }) {
  const final = readFileSync(join(process.env.VAULTKEEPER_CONFIG_DIR, log), 'utf8')
  if (final.includes(secret)) return `${log} contains the secret value`
  const before = readFileSync(join(process.env.MVP_DIR, `${name}.audit-before`), 'utf8')
  const after = readFileSync(join(process.env.MVP_DIR, `${name}.audit-after`), 'utf8')
  if (!after.startsWith(before) || !final.startsWith(after)) return `${log} lost records`
  if (releasedAttempts(records(after.slice(before.length))).length === 0)
    return `${name} added no released attempt to ${log}`
  return undefined
}

for (const use of uses) {
  let problem
  try {
    problem = check(use)
  } catch {
    problem = `${use.log} or its copies could not be read`
  }
  if (problem !== undefined) {
    console.error(problem)
    process.exitCode = 1
  }
}
