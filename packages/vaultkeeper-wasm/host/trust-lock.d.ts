/** Acquire the lock and return the directory protected until synchronous release. */
export function lockTrustManifest(
  lockPath: string,
): Promise<{ directory: string; release: () => void }>
