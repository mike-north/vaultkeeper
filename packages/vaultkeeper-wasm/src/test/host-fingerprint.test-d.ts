/** Persisted-token hosts must supply full-precision metadata at the typed boundary. */
import type { WasmHostPlatform } from '../index.js'

declare const hostWithoutFingerprint: Omit<WasmHostPlatform, 'fileFingerprint'>

// @ts-expect-error A host cannot authorize or mint without fileFingerprint.
const incomplete: WasmHostPlatform = hostWithoutFingerprint
void incomplete

const fingerprint: WasmHostPlatform['fileFingerprint'] = () =>
  Promise.resolve({ dev: 1n, ino: 2n, size: 3n, mtimeNs: -1n })
void fingerprint

const numericFingerprint = () => Promise.resolve({ dev: 1, ino: 2, size: 3, mtimeNs: 4 })
// @ts-expect-error Metadata integers cross the host boundary as bigints.
const lossy: WasmHostPlatform['fileFingerprint'] = numericFingerprint
void lossy
