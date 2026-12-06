import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest'
import { KeyManager } from '../../../src/keys/manager.js'
import { ConfigValidationError, RotationInProgressError, SetupError } from '../../../src/errors.js'

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function makeManager(): KeyManager {
  return new KeyManager()
}

async function makeInitializedManager(): Promise<KeyManager> {
  const mgr = makeManager()
  await mgr.init()
  return mgr
}

// ---------------------------------------------------------------------------
// generateKey
// ---------------------------------------------------------------------------

describe('KeyManager.generateKey', () => {
  it('produces a 32-byte key', async () => {
    const mgr = await makeInitializedManager()
    const key = mgr.generateKey()
    expect(key.key).toBeInstanceOf(Uint8Array)
    expect(key.key.byteLength).toBe(32)
  })

  it('generates a unique id with k- prefix', async () => {
    const mgr = await makeInitializedManager()
    const key = mgr.generateKey()
    expect(key.id).toMatch(/^k-\d+-[0-9a-f]+$/)
  })

  it('sets createdAt to approximately now', async () => {
    const before = Date.now()
    const mgr = await makeInitializedManager()
    const key = mgr.generateKey()
    const after = Date.now()
    expect(key.createdAt.getTime()).toBeGreaterThanOrEqual(before)
    expect(key.createdAt.getTime()).toBeLessThanOrEqual(after)
  })

  it('generates distinct keys on successive calls', async () => {
    const mgr = await makeInitializedManager()
    const a = mgr.generateKey()
    const b = mgr.generateKey()
    // Keys should not share the same raw bytes (astronomically unlikely).
    expect(Buffer.from(a.key).toString('hex')).not.toBe(Buffer.from(b.key).toString('hex'))
  })
})

// ---------------------------------------------------------------------------
// init
// ---------------------------------------------------------------------------

describe('KeyManager.init', () => {
  it('makes getCurrentKey available', async () => {
    const mgr = await makeInitializedManager()
    expect(mgr.getCurrentKey()).toBeDefined()
  })

  it('sets no previous key on first init', async () => {
    const mgr = await makeInitializedManager()
    expect(mgr.getPreviousKey()).toBeUndefined()
  })

  it('is idempotent — calling init() twice keeps the same current key', async () => {
    const mgr = await makeInitializedManager()
    const first = mgr.getCurrentKey()
    await mgr.init()
    expect(mgr.getCurrentKey().id).toBe(first.id)
  })
})

// ---------------------------------------------------------------------------
// getCurrentKey / getPreviousKey before init
// ---------------------------------------------------------------------------

describe('KeyManager before init', () => {
  it('getCurrentKey throws SetupError if not initialized', () => {
    const mgr = makeManager()
    expect(() => mgr.getCurrentKey()).toThrow(SetupError)
    expect(() => mgr.getCurrentKey()).toThrow('KeyManager has not been initialized')
  })

  it('getPreviousKey throws SetupError if not initialized', () => {
    const mgr = makeManager()
    expect(() => mgr.getPreviousKey()).toThrow(SetupError)
    expect(() => mgr.getPreviousKey()).toThrow('KeyManager has not been initialized')
  })

  it('findKeyById throws SetupError if not initialized', () => {
    const mgr = makeManager()
    expect(() => mgr.findKeyById('k-123')).toThrow(SetupError)
    expect(() => mgr.findKeyById('k-123')).toThrow('KeyManager has not been initialized')
  })

  it('rotateKey throws SetupError if not initialized', () => {
    const mgr = makeManager()
    expect(() => {
      mgr.rotateKey(1000)
    }).toThrow(SetupError)
    expect(() => {
      mgr.rotateKey(1000)
    }).toThrow('KeyManager has not been initialized')
  })
})

// ---------------------------------------------------------------------------
// rotateKey — basic lifecycle
// ---------------------------------------------------------------------------

describe('KeyManager.rotateKey — lifecycle', () => {
  it('replaces the current key with a new one', async () => {
    const mgr = await makeInitializedManager()
    const before = mgr.getCurrentKey()
    mgr.rotateKey(60_000)
    const after = mgr.getCurrentKey()
    expect(after.id).not.toBe(before.id)
  })

  it('promotes old current to previous during grace period', async () => {
    const mgr = await makeInitializedManager()
    const original = mgr.getCurrentKey()
    mgr.rotateKey(60_000)
    const previous = mgr.getPreviousKey()
    expect(previous).toBeDefined()
    expect(previous?.id).toBe(original.id)
  })

  it('isInGracePeriod returns true immediately after rotation', async () => {
    const mgr = await makeInitializedManager()
    mgr.rotateKey(60_000)
    expect(mgr.isInGracePeriod()).toBe(true)
  })

  it('isInGracePeriod returns false before any rotation', async () => {
    const mgr = await makeInitializedManager()
    expect(mgr.isInGracePeriod()).toBe(false)
  })
})

// ---------------------------------------------------------------------------
// rotateKey — grace period expiry (using fake timers)
// ---------------------------------------------------------------------------

describe('KeyManager.rotateKey — grace period timing', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('clears previous key when grace period elapses', async () => {
    const mgr = await makeInitializedManager()
    mgr.rotateKey(5_000)
    expect(mgr.getPreviousKey()).toBeDefined()

    vi.advanceTimersByTime(5_001)

    expect(mgr.getPreviousKey()).toBeUndefined()
  })

  it('isInGracePeriod returns false after grace period elapses', async () => {
    const mgr = await makeInitializedManager()
    mgr.rotateKey(3_000)
    expect(mgr.isInGracePeriod()).toBe(true)

    vi.advanceTimersByTime(3_001)

    expect(mgr.isInGracePeriod()).toBe(false)
  })

  it('isInGracePeriod returns true while time has not elapsed', async () => {
    const mgr = await makeInitializedManager()
    mgr.rotateKey(10_000)

    vi.advanceTimersByTime(9_999)

    expect(mgr.isInGracePeriod()).toBe(true)
  })
})

// ---------------------------------------------------------------------------
// rotateKey — concurrent rotation guard
// ---------------------------------------------------------------------------

describe('KeyManager.rotateKey — persisted grace expiry', () => {
  // The Rust core reads gracePeriodExpiresAt as a u64 (issue #383).
  it('stores an integral expiry, rounded up from a fractional grace period', async () => {
    const mgr = await makeInitializedManager()
    const before = Date.now()
    mgr.rotateKey(1000.4)
    const expiresAt = mgr.snapshot().gracePeriodExpiresAt
    expect(Number.isInteger(expiresAt)).toBe(true)
    expect(expiresAt).toBeGreaterThanOrEqual(before + 1001)
  })

  it.each([Number.NaN, Number.POSITIVE_INFINITY, 0, -1, Number.MAX_SAFE_INTEGER, Number.MAX_VALUE])(
    'rejects a grace period of %s ms and leaves the keys unchanged',
    async (gracePeriodMs) => {
      const mgr = await makeInitializedManager()
      const current = mgr.getCurrentKey()
      expect(() => {
        mgr.rotateKey(gracePeriodMs)
      }).toThrow(ConfigValidationError)
      expect(mgr.getCurrentKey()).toBe(current)
      expect(mgr.isInGracePeriod()).toBe(false)
    },
  )
})

describe('KeyManager.rotateKey — grace periods past the timer limit', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  // Node fires a timer longer than 2^31 - 1 ms after 1 ms; a 30-day grace
  // period must still last 30 days in memory.
  it('keeps the previous key for a 30-day grace period', async () => {
    const mgr = await makeInitializedManager()
    const thirtyDays = 30 * 24 * 60 * 60 * 1000
    mgr.rotateKey(thirtyDays)

    vi.advanceTimersByTime(2 ** 31)
    expect(mgr.getPreviousKey()).toBeDefined()

    vi.advanceTimersByTime(thirtyDays - 2 ** 31 + 1)
    expect(mgr.getPreviousKey()).toBeUndefined()
  })
})

describe('KeyManager.rotateKey — concurrent rotation guard', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('throws RotationInProgressError when a rotation is already active', async () => {
    const mgr = await makeInitializedManager()
    mgr.rotateKey(5_000)

    expect(() => {
      mgr.rotateKey(5_000)
    }).toThrowError(RotationInProgressError)
  })

  // Regression: RotationInProgressError previously surfaced only the bare
  // "A key rotation is already in progress" message with no next step,
  // unlike the CLI's other domain errors, which name actionable remediation.
  it('includes actionable next-step guidance (revoke-key / grace period) in the message', async () => {
    const mgr = await makeInitializedManager()
    mgr.rotateKey(5_000)

    try {
      mgr.rotateKey(5_000)
      expect.unreachable('rotateKey should have thrown RotationInProgressError')
    } catch (err) {
      expect(err).toBeInstanceOf(RotationInProgressError)
      const message = err instanceof Error ? err.message : String(err)
      expect(message).toContain('revoke-key')
      expect(message).toContain('grace period')
    }
  })

  it('appends a separating period to a message with no trailing punctuation', () => {
    const err = new RotationInProgressError('A key rotation is already in progress')
    expect(err.message).toBe(
      'A key rotation is already in progress. Either wait for the current grace period to ' +
        "elapse before rotating again, or run 'vaultkeeper revoke-key' (or call revokeKey()) " +
        'to invalidate the previous key immediately and clear the grace period.',
    )
  })

  // Regression: appending ". Either ..." unconditionally to a message that
  // already ends in sentence punctuation (e.g. from the WASM error mapper)
  // produced double punctuation ("already in progress.. Either ...").
  it('does not double up punctuation when the message already ends in a period', () => {
    const err = new RotationInProgressError('A key rotation is already in progress.')
    expect(err.message).not.toContain('..')
    expect(err.message).toBe(
      'A key rotation is already in progress. Either wait for the current grace period to ' +
        "elapse before rotating again, or run 'vaultkeeper revoke-key' (or call revokeKey()) " +
        'to invalidate the previous key immediately and clear the grace period.',
    )
  })

  // Regression: an empty or whitespace-only message (possible from the WASM
  // error mapper) previously left a bare leading period — ". Either wait ..."
  // — before the next-step guidance. It should be omitted entirely instead.
  it('omits the leading period for an empty or whitespace-only message', () => {
    const emptyMessage = new RotationInProgressError('')
    const whitespaceMessage = new RotationInProgressError('   ')

    for (const err of [emptyMessage, whitespaceMessage]) {
      expect(err.message.startsWith('. ')).toBe(false)
      expect(err.message).toBe(
        'Either wait for the current grace period to elapse before rotating again, ' +
          "or run 'vaultkeeper revoke-key' (or call revokeKey()) to invalidate the previous key " +
          'immediately and clear the grace period.',
      )
    }
  })

  it('allows a new rotation after the grace period expires', async () => {
    const mgr = await makeInitializedManager()
    mgr.rotateKey(1_000)

    vi.advanceTimersByTime(1_001)

    expect(() => {
      mgr.rotateKey(1_000)
    }).not.toThrow()
  })
})

// ---------------------------------------------------------------------------
// revokeKey
// ---------------------------------------------------------------------------

describe('KeyManager.revokeKey', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('replaces the current key', async () => {
    const mgr = await makeInitializedManager()
    const before = mgr.getCurrentKey()
    mgr.revokeKey()
    expect(mgr.getCurrentKey().id).not.toBe(before.id)
  })

  it('immediately clears the previous key', async () => {
    const mgr = await makeInitializedManager()
    mgr.rotateKey(60_000)
    expect(mgr.getPreviousKey()).toBeDefined()

    mgr.revokeKey()

    expect(mgr.getPreviousKey()).toBeUndefined()
  })

  it('ends any in-progress grace period', async () => {
    const mgr = await makeInitializedManager()
    mgr.rotateKey(60_000)
    expect(mgr.isInGracePeriod()).toBe(true)

    mgr.revokeKey()

    expect(mgr.isInGracePeriod()).toBe(false)
  })

  it('allows a subsequent rotation after revocation', async () => {
    const mgr = await makeInitializedManager()
    mgr.rotateKey(1_000)
    mgr.revokeKey()

    expect(() => {
      mgr.rotateKey(1_000)
    }).not.toThrow()
  })

  it('can be called without a prior rotation', async () => {
    const mgr = await makeInitializedManager()
    expect(() => {
      mgr.revokeKey()
    }).not.toThrow()
    expect(mgr.getPreviousKey()).toBeUndefined()
  })
})

// ---------------------------------------------------------------------------
// findKeyById
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// hydrate / snapshot — cross-process state (issue #59)
// ---------------------------------------------------------------------------

describe('KeyManager.snapshot / hydrate', () => {
  it('round-trips the current key into a fresh manager', async () => {
    const mgr = await makeInitializedManager()
    const current = mgr.getCurrentKey()

    const restored = makeManager()
    restored.hydrate(mgr.snapshot())

    expect(restored.getCurrentKey().id).toBe(current.id)
    expect(Buffer.from(restored.getCurrentKey().key).toString('hex')).toBe(
      Buffer.from(current.key).toString('hex'),
    )
  })

  it('a snapshot taken mid-grace-period restores the previous key and the rotation guard', async () => {
    const mgr = await makeInitializedManager()
    const original = mgr.getCurrentKey()
    mgr.rotateKey(60_000)

    const restored = makeManager()
    restored.hydrate(mgr.snapshot())

    // Previous key and grace state survive into the new manager…
    expect(restored.findKeyById(original.id)?.id).toBe(original.id)
    expect(restored.isInGracePeriod()).toBe(true)
    // …so a second rotation is rejected across the "process" boundary.
    expect(() => {
      restored.rotateKey(60_000)
    }).toThrow(RotationInProgressError)
  })

  it('does not restore an already-expired grace period (previous key dropped)', async () => {
    vi.useFakeTimers()
    try {
      const mgr = await makeInitializedManager()
      const original = mgr.getCurrentKey()
      mgr.rotateKey(5_000)
      const snap = mgr.snapshot()

      // Time passes beyond the grace period before the next manager loads it.
      vi.advanceTimersByTime(5_001)

      const restored = makeManager()
      restored.hydrate(snap)
      expect(restored.isInGracePeriod()).toBe(false)
      expect(restored.findKeyById(original.id)).toBeUndefined()
      // A fresh rotation is permitted again.
      expect(() => {
        restored.rotateKey(5_000)
      }).not.toThrow()
    } finally {
      vi.useRealTimers()
    }
  })

  it('snapshot omits the previous key once the grace period has expired', async () => {
    vi.useFakeTimers()
    try {
      const mgr = await makeInitializedManager()
      mgr.rotateKey(5_000)
      vi.advanceTimersByTime(5_001)
      const snap = mgr.snapshot()
      expect(snap.previous).toBeUndefined()
      expect(snap.gracePeriodExpiresAt).toBeUndefined()
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('KeyManager.findKeyById', () => {
  it('finds the current key by id', async () => {
    const mgr = await makeInitializedManager()
    const current = mgr.getCurrentKey()
    expect(mgr.findKeyById(current.id)).toBeDefined()
    expect(mgr.findKeyById(current.id)?.id).toBe(current.id)
  })

  it('finds the previous key by id during grace period', async () => {
    const mgr = await makeInitializedManager()
    const original = mgr.getCurrentKey()
    mgr.rotateKey(60_000)
    expect(mgr.findKeyById(original.id)?.id).toBe(original.id)
  })

  it('returns undefined for an unknown id', async () => {
    const mgr = await makeInitializedManager()
    expect(mgr.findKeyById('k-does-not-exist')).toBeUndefined()
  })

  it('returns undefined for empty string id', async () => {
    const mgr = await makeInitializedManager()
    expect(mgr.findKeyById('')).toBeUndefined()
  })
})

describe('KeyManager.findKeyById — grace period expiry', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('returns undefined for the previous key after grace period elapses', async () => {
    const mgr = await makeInitializedManager()
    const original = mgr.getCurrentKey()
    mgr.rotateKey(2_000)

    vi.advanceTimersByTime(2_001)

    expect(mgr.findKeyById(original.id)).toBeUndefined()
  })
})
