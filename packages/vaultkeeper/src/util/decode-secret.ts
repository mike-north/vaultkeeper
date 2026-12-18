/** Decode stored credential bytes without silently replacing invalid sequences. */
import { isUtf8 } from 'node:buffer'
import { DecryptionError } from '../errors.js'

/** Preserve valid UTF-8, including a leading BOM, without disclosing bytes on failure. @internal */
export function decodeSecret(bytes: Buffer, path = ''): string {
  if (!isUtf8(bytes)) {
    throw new DecryptionError(
      'The stored value cannot be read as text because it is not valid UTF-8. Use a binary-capable client to access or replace it.',
      path,
    )
  }
  return bytes.toString('utf8')
}
