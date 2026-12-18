import type { WasmHostPlatform } from '../index.js'

/** A host cannot satisfy the published contract without a synchronous sink. */
declare const hostWithoutAudit: Omit<WasmHostPlatform, 'recordAudit'>
// @ts-expect-error recordAudit is required for embedded vaults.
const incompleteHost: WasmHostPlatform = hostWithoutAudit
void incompleteHost

// @ts-expect-error returning a promise cannot acknowledge a synchronous handoff.
const asynchronousSink: WasmHostPlatform['recordAudit'] = () => Promise.resolve(true)
void asynchronousSink
