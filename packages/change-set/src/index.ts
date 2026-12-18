import { createHash, createPublicKey, verify } from 'node:crypto'

/** @public */
export interface SignedStatement {
  payload: string
  jws: string
}

/** @public */
export interface Seal extends SignedStatement {
  subject: unknown
  proof: unknown
}

/** @public */
export interface Pin {
  kid: string
  suite: string
  publicKey: string
  role: 'approve' | 'revoke'
  scopes?: readonly string[]
  targets?: readonly string[]
}

/** @public */
export interface VerificationConfig {
  pins: readonly Pin[]
  now: number
  maxAge?: number
  caller?: string
  assurance?: unknown
  revocations?: readonly SignedStatement[]
  minimumSequences?: Readonly<Record<string, number>>
}

/** @public */
export type Refusal =
  | 'seal-malformed'
  | 'unsupported-version'
  | 'signer-unknown'
  | 'suite-mismatch'
  | 'signature-invalid'
  | 'scope-not-accepted'
  | 'expired'
  | 'subject-mismatch'
  | 'proof-invalid'
  | 'digest-mismatch'
  | 'revoked'
  | 'caller-mismatch'
  | 'assurance-insufficient'

type RecordValue = Record<string, unknown>
/** A tool identifier and its unpadded base64url SHA-384 digest. @public */
export interface Subject {
  id: string
  digest: string
}

/** RFC 9162 inclusion proof with a zero-based leaf index. @public */
export interface Proof {
  index: number
  size: number
  siblings: string[]
}

interface Parsed {
  body: RecordValue
  header: RecordValue
  input: Buffer
  signature: Buffer
}

function object(value: unknown): value is RecordValue {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function plainObject(value: unknown): value is RecordValue {
  if (!object(value)) return false
  const prototype: unknown = Object.getPrototypeOf(value)
  return prototype === Object.prototype || prototype === null
}

function array(value: unknown): value is unknown[] {
  return Array.isArray(value)
}

function fields(value: unknown, required: string[], optional: string[] = []): value is RecordValue {
  return (
    object(value) &&
    required.every((key) => Object.hasOwn(value, key)) &&
    Object.keys(value).every((key) => required.includes(key) || optional.includes(key))
  )
}

function mapDense<T>(
  values: readonly unknown[],
  map: (value: unknown) => T,
  error = 'Sparse array',
): T[] {
  const result: T[] = []
  const length = values.length
  for (let index = 0; index < length; index++) {
    if (!Object.hasOwn(values, index)) throw new TypeError(error)
    result.push(map(values[index]))
  }
  return result
}

function copyRecord(value: RecordValue): RecordValue {
  return Object.fromEntries(Object.getOwnPropertyNames(value).map((key) => [key, value[key]]))
}

const MAX_PAYLOAD_DEPTH = 127

function canonical(value: unknown, remainingDepth = Infinity): string {
  if ((array(value) || object(value)) && remainingDepth === 0)
    throw new TypeError('JSON nesting limit exceeded')
  if (array(value)) {
    return '[' + mapDense(value, (entry) => canonical(entry, remainingDepth - 1)).join(',') + ']'
  }
  if (object(value))
    return (
      '{' +
      Object.entries(value)
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([key, entry]) => canonical(key) + ':' + canonical(entry, remainingDepth - 1))
        .join(',') +
      '}'
    )
  if (typeof value === 'string' && /\p{Cs}/u.test(value)) throw new TypeError('Unpaired surrogate')
  if (typeof value === 'number' && !Number.isFinite(value)) throw new TypeError('Non-finite number')
  if (
    value !== null &&
    typeof value !== 'number' &&
    typeof value !== 'boolean' &&
    typeof value !== 'string'
  )
    throw new TypeError('Invalid JSON value')
  return JSON.stringify(value)
}

function decode(value: unknown, size?: number): Buffer | undefined {
  if (typeof value !== 'string') return undefined
  const bytes = Buffer.from(value, 'base64url')
  return bytes.toString('base64url') === value && (size === undefined || bytes.length === size)
    ? bytes
    : undefined
}

function integer(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value)
}

function setId(value: unknown): boolean {
  return (decode(value)?.length ?? 0) >= 16
}

function validId(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    Buffer.byteLength(value) <= 256 &&
    value.normalize('NFC') === value &&
    !/[\p{Cc}\p{Cf}\p{Cs}]/u.test(value)
  )
}

function subject(value: unknown): value is Subject {
  return (
    fields(value, ['id', 'digest']) &&
    typeof value.id === 'string' &&
    typeof value.digest === 'string' &&
    decode(value.digest, 48) !== undefined
  )
}

function hash(tag: number, ...parts: Uint8Array[]): Buffer {
  const digest = createHash('sha384').update(Buffer.from([tag]))
  for (const part of parts) digest.update(part)
  return digest.digest()
}

function leaf(value: Subject): Buffer {
  return hash(0, Buffer.from(canonical(value)))
}

function split(size: number): number {
  return 2 ** Math.floor(Math.log2(size - 1))
}

function tree(leaves: Buffer[], proofs: Proof[], start: number, size: number): Buffer {
  if (size === 1) {
    const value = leaves[start]
    if (!value) throw new TypeError('Missing leaf')
    return value
  }
  const leftSize = split(size)
  const middle = start + leftSize
  const left = tree(leaves, proofs, start, leftSize)
  const right = tree(leaves, proofs, middle, size - leftSize)
  const leftSibling = left.toString('base64url')
  const rightSibling = right.toString('base64url')
  for (let i = start; i < middle; i++) proofs[i]?.siblings.push(rightSibling)
  for (let i = middle; i < start + size; i++) proofs[i]?.siblings.push(leftSibling)
  return hash(1, left, right)
}

const approval = ['kid', 'setId', 'scope', 'issuedAt']
const optional = ['notAfter', 'caller', 'assurance']

function approvalFields(body: RecordValue): boolean {
  return (
    decode(body.kid, 48) !== undefined &&
    setId(body.setId) &&
    typeof body.scope === 'string' &&
    integer(body.issuedAt) &&
    (!Object.hasOwn(body, 'notAfter') || integer(body.notAfter)) &&
    (!Object.hasOwn(body, 'caller') || typeof body.caller === 'string') &&
    (!Object.hasOwn(body, 'assurance') || object(body.assurance))
  )
}

/** Build a canonical approval payload and proofs in committed subject order. @public */
export function buildStatement(
  metadata: unknown,
  subjects: readonly unknown[],
): {
  payload: string
  subjects: Subject[]
  proofs: Proof[]
} {
  if (
    !fields(metadata, approval, optional) ||
    !approvalFields(metadata) ||
    metadata.scope !== 'user'
  )
    throw new TypeError('Invalid approval fields')
  const snapshot = mapDense(subjects, (value) => value)
  if (snapshot.length < 1 || snapshot.length > 4096) throw new TypeError('Invalid approval fields')
  const sorted = snapshot
    .map((value) => {
      if (!subject(value) || !validId(value.id)) throw new TypeError('Invalid subject')
      return { id: value.id, digest: value.digest }
    })
    .sort((a, b) => Buffer.compare(Buffer.from(a.id), Buffer.from(b.id)))
  if (new Set(sorted.map((value) => value.id)).size !== sorted.length) {
    throw new TypeError('Duplicate subject identifier')
  }
  const proofs: Proof[] = sorted.map((_, index) => ({ index, size: sorted.length, siblings: [] }))
  const root = tree(sorted.map(leaf), proofs, 0, sorted.length).toString('base64url')
  return {
    payload: canonical(
      { ...metadata, v: 1, typ: 'vk.change-set', count: sorted.length, root },
      MAX_PAYLOAD_DEPTH,
    ),
    subjects: sorted,
    proofs,
  }
}

const revocation = ['kid', 'target', 'seq', 'issuedAt', 'revokes']

function revocationEntries(value: unknown): value is unknown[] {
  return array(value) && value.length >= 1 && value.length <= 1024
}

function revocationFields(body: RecordValue): boolean {
  const { revokes } = body
  if (
    decode(body.kid, 48) === undefined ||
    decode(body.target, 48) === undefined ||
    !integer(body.issuedAt) ||
    !integer(body.seq) ||
    body.seq < 1 ||
    !revocationEntries(revokes)
  )
    return false

  const length = revokes.length
  for (let index = 0; index < length; index++) {
    if (!Object.hasOwn(revokes, index)) return false
    const entry = revokes[index]
    if (
      !(
        (fields(entry, ['digest']) && decode(entry.digest, 48) !== undefined) ||
        (fields(entry, ['setId'], ['id']) &&
          setId(entry.setId) &&
          (!Object.hasOwn(entry, 'id') || validId(entry.id)))
      )
    )
      return false
  }
  return true
}

/** Build the canonical payload for a revocation signature. @public */
export function buildRevocation(metadata: unknown): string {
  if (!fields(metadata, revocation)) throw new TypeError('Invalid revocation')
  const body = copyRecord(metadata)
  if (!array(body.revokes)) throw new TypeError('Invalid revocation')
  body.revokes = mapDense(body.revokes, (entry) => (object(entry) ? copyRecord(entry) : entry))
  if (!revocationFields(body)) throw new TypeError('Invalid revocation')
  return canonical({ ...body, v: 1, typ: 'vk.revocation' }, MAX_PAYLOAD_DEPTH)
}

function parse(statement: RecordValue, revoke: boolean): Parsed | Refusal {
  const { payload, jws } = statement
  if (typeof payload !== 'string' || typeof jws !== 'string') return 'seal-malformed'
  try {
    const body: unknown = JSON.parse(payload)
    const parts = jws.split('.')
    const [encoded, empty, sig] = parts
    const headerBytes = decode(encoded)
    const signature = decode(sig)
    if (parts.length !== 3 || empty !== '' || !headerBytes || !signature?.length)
      return 'seal-malformed'
    const headerText = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(
      headerBytes,
    )
    const header: unknown = JSON.parse(headerText)
    // Canonical comparison preserves the payload's byte-exact contract. Headers
    // can use ordinary JSON whitespace and order, but duplicate keys are forbidden.
    const members = [...headerText.matchAll(/"(?:[^"\\]|\\.)*"([ \t\r\n]*:)?/gu)].filter(
      (match) => match[1] !== undefined,
    )
    if (
      !fields(header, ['alg', 'kid', 'typ', 'b64', 'crit']) ||
      typeof header.alg !== 'string' ||
      typeof header.kid !== 'string' ||
      typeof header.typ !== 'string' ||
      header.b64 !== false ||
      !array(header.crit) ||
      header.crit.length !== 1 ||
      header.crit[0] !== 'b64' ||
      members.length !== 5 ||
      !object(body) ||
      canonical(body, MAX_PAYLOAD_DEPTH) !== payload
    )
      return 'seal-malformed'
    if (
      revoke
        ? !fields(body, ['v', 'typ', ...revocation]) || !revocationFields(body)
        : !fields(body, ['v', 'typ', ...approval, 'root', 'count'], optional) ||
          !approvalFields(body)
    )
      return 'seal-malformed'
    if (body.v !== 1 || body.typ !== (revoke ? 'vk.revocation' : 'vk.change-set'))
      return 'unsupported-version'
    return { body, header, input: Buffer.from(`${encoded ?? ''}.${payload}`), signature }
  } catch {
    return 'seal-malformed'
  }
}

type PinSnapshot = Omit<Pin, 'role'> & { role: string }

function authenticate(
  parsed: Parsed,
  pins: readonly PinSnapshot[],
  role: Pin['role'],
): PinSnapshot | Refusal {
  const { body, header, input, signature } = parsed
  const matching = pins.filter((pin) => pin.kid === header.kid)
  const pin = matching[0]
  if (matching.length !== 1 || pin?.role !== role || body.kid !== header.kid)
    return 'signer-unknown'
  if (
    header.alg !== pin.suite ||
    header.typ !== (role === 'approve' ? 'vk.change-set+jws' : 'vk.revocation+jws')
  ) {
    return 'suite-mismatch'
  }
  if (pin.suite !== 'ML-DSA-87') return 'signature-invalid'
  try {
    if (
      !/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\s*$/u.test(
        pin.publicKey,
      )
    ) {
      return 'signature-invalid'
    }
    const key = createPublicKey(pin.publicKey)
    if (
      key.asymmetricKeyType === 'ml-dsa-87' &&
      createHash('sha384')
        .update(key.export({ type: 'spki', format: 'der' }))
        .digest('base64url') === pin.kid &&
      verify(null, input, key, signature)
    )
      return pin
  } catch {
    return 'signature-invalid'
  }
  return 'signature-invalid'
}

type ConfigSnapshot = Omit<VerificationConfig, 'pins' | 'revocations'> & {
  pins: PinSnapshot[]
  revocations: RecordValue[]
}

function snapshotConfig(input: unknown): ConfigSnapshot {
  const error = 'Invalid verification config'
  if (!plainObject(input)) throw new TypeError(error)
  const config = copyRecord(input)
  const { pins, now, maxAge, caller, assurance, revocations, minimumSequences } = config
  if (
    !fields(
      config,
      ['pins', 'now'],
      ['maxAge', 'caller', 'assurance', 'revocations', 'minimumSequences'],
    ) ||
    !array(pins) ||
    !integer(now) ||
    (maxAge !== undefined && !integer(maxAge)) ||
    (caller !== undefined && typeof caller !== 'string') ||
    assurance === null ||
    (object(assurance) && !plainObject(assurance)) ||
    (revocations !== undefined && !array(revocations)) ||
    (minimumSequences !== undefined && !plainObject(minimumSequences))
  ) {
    throw new TypeError(error)
  }

  if (
    revocations !== undefined &&
    Reflect.ownKeys(revocations).some(
      (key) =>
        key !== 'length' &&
        (typeof key !== 'string' || !/^(?:0|[1-9][0-9]*)$/u.test(key) || Number(key) >= 0xffffffff),
    )
  ) {
    throw new TypeError('Invalid revocation array')
  }

  const sequences: [string, number][] = []
  for (const [target, minimum] of Object.entries(minimumSequences ?? {})) {
    if (!integer(minimum) || minimum < 0) throw new TypeError(error)
    sequences.push([target, minimum])
  }

  const strings = (value: unknown): string[] => {
    if (value === undefined) return []
    if (!array(value)) throw new TypeError(error)
    return mapDense(
      value,
      (entry) => {
        if (typeof entry !== 'string') throw new TypeError(error)
        return entry
      },
      error,
    )
  }
  const pinSnapshots = mapDense(
    pins,
    (value) => {
      if (!plainObject(value)) throw new TypeError(error)
      const pin = copyRecord(value)
      const { kid, suite, publicKey, role, scopes, targets } = pin
      if (
        !fields(pin, ['kid', 'suite', 'publicKey', 'role'], ['scopes', 'targets']) ||
        typeof kid !== 'string' ||
        typeof suite !== 'string' ||
        typeof publicKey !== 'string' ||
        typeof role !== 'string'
      )
        throw new TypeError(error)
      return { kid, suite, publicKey, role, scopes: strings(scopes), targets: strings(targets) }
    },
    error,
  )
  return {
    pins: pinSnapshots,
    now,
    ...(maxAge === undefined ? {} : { maxAge }),
    ...(caller === undefined ? {} : { caller }),
    // Verification only uses whether the caller supplied an assurance requirement.
    assurance: assurance === undefined ? undefined : true,
    minimumSequences: Object.fromEntries(sequences),
    revocations: mapDense(
      revocations ?? [],
      (value) => {
        if (!plainObject(value)) throw new TypeError(error)
        const { payload, jws } = value
        return { payload, jws }
      },
      error,
    ),
  }
}

function hasTestArtifact(claim: unknown): boolean {
  return object(claim) && Object.hasOwn(claim, 'testArtifact') && claim.testArtifact !== false
}

function loadRevocations(config: ConfigSnapshot): RecordValue[] {
  const byTarget = new Map<string, Map<number, { signed: RecordValue; body: RecordValue }>>()
  for (const signed of config.revocations) {
    const parsed = parse(signed, true)
    if (typeof parsed === 'string') throw new TypeError('Invalid revocation: ' + parsed)
    const pin = authenticate(parsed, config.pins, 'revoke')
    const { target, seq } = parsed.body
    if (
      typeof pin === 'string' ||
      typeof target !== 'string' ||
      !pin.targets?.includes(target) ||
      !integer(seq)
    ) {
      throw new TypeError('Invalid revocation signer or target')
    }
    const entries =
      byTarget.get(target) ?? new Map<number, { signed: RecordValue; body: RecordValue }>()
    const previous = entries.get(seq)
    if (
      previous &&
      (previous.signed.payload !== signed.payload || previous.signed.jws !== signed.jws)
    ) {
      throw new TypeError('Conflicting revocations')
    }
    entries.set(seq, { signed, body: parsed.body })
    byTarget.set(target, entries)
  }
  const bodies: RecordValue[] = []
  for (const entries of byTarget.values()) {
    for (let seq = 1; seq <= entries.size; seq++) {
      const entry = entries.get(seq)
      if (!entry) throw new TypeError('Revocation sequence gap')
      bodies.push(entry.body)
    }
  }
  for (const [target, minimum] of Object.entries(config.minimumSequences ?? {})) {
    if ((byTarget.get(target)?.size ?? 0) < minimum) {
      throw new TypeError('Revocation sequence below minimum')
    }
  }
  return bodies
}

function proofRoot(
  index: number,
  count: number,
  value: Buffer,
  siblings: Buffer[],
): Buffer | undefined {
  if (count === 1) return value
  const leftSize = split(count)
  const left = index < leftSize
  const child = left
    ? proofRoot(index, leftSize, value, siblings)
    : proofRoot(index - leftSize, count - leftSize, value, siblings)
  const sibling = siblings.shift()
  return child && sibling ? (left ? hash(1, child, sibling) : hash(1, sibling, child)) : undefined
}

/** Verify a seal offline. Invalid configuration throws a TypeError. @public */
export function verifySeal(
  seal: Seal,
  id: string,
  digest: Uint8Array,
  config: VerificationConfig,
): Refusal | null {
  const settings = snapshotConfig(config)
  const revocations = loadRevocations(settings)
  const { subject: rawSubject, proof, payload, jws } = seal
  const verifiedSubject = object(rawSubject) ? copyRecord(rawSubject) : rawSubject
  if (!subject(verifiedSubject) || !fields(proof, ['index', 'size', 'siblings']))
    return 'seal-malformed'
  const parsed = parse({ payload, jws }, false)
  if (typeof parsed === 'string') return parsed
  const pin = authenticate(parsed, settings.pins, 'approve')
  if (typeof pin === 'string') return pin
  const { body } = parsed
  if (typeof body.scope !== 'string' || !pin.scopes?.includes(body.scope))
    return 'scope-not-accepted'
  if (
    !integer(body.issuedAt) ||
    body.issuedAt - settings.now > 300 ||
    (integer(body.notAfter) && settings.now >= body.notAfter) ||
    (settings.maxAge !== undefined &&
      (settings.maxAge < 0 || settings.now - body.issuedAt > settings.maxAge))
  )
    return 'expired'
  if (!validId(verifiedSubject.id) || verifiedSubject.id !== id) return 'subject-mismatch'
  const { index, size, siblings } = proof
  if (
    !integer(body.count) ||
    body.count < 1 ||
    body.count > 4096 ||
    size !== body.count ||
    !integer(index) ||
    index < 0 ||
    index >= body.count ||
    !array(siblings)
  ) {
    return 'proof-invalid'
  }
  const siblingCount = siblings.length
  if (siblingCount > 12) return 'proof-invalid'
  const hashes = []
  for (let position = 0; position < siblingCount; position++) {
    if (!Object.hasOwn(siblings, position)) return 'proof-invalid'
    const bytes = decode(siblings[position], 48)
    if (!bytes) return 'proof-invalid'
    hashes.push(bytes)
  }
  const root = proofRoot(index, body.count, leaf(verifiedSubject), hashes)
  if (!root || root.toString('base64url') !== body.root || hashes.length !== 0)
    return 'proof-invalid'
  if (Buffer.from(digest).toString('base64url') !== verifiedSubject.digest) return 'digest-mismatch'
  for (const rev of revocations) {
    if (rev.target !== body.kid || !array(rev.revokes)) continue
    if (
      rev.revokes.some(
        (entry) =>
          object(entry) &&
          (entry.digest === verifiedSubject.digest ||
            (entry.setId === body.setId && (entry.id === undefined || entry.id === id))),
      )
    )
      return 'revoked'
  }
  if (settings.caller !== undefined) return 'caller-mismatch'
  if (
    settings.assurance !== undefined ||
    hasTestArtifact(body.assurance) ||
    (object(body.assurance) && hasTestArtifact(body.assurance.evidence))
  )
    return 'assurance-insufficient'
  return null
}
