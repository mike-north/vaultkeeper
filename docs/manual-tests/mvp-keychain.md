# MVP: native credential stores

The automated MVP script uses only a disposable, passphrase-unlocked file store.
The native CLI currently supports file-store secret operations; the end-to-end
Keychain and 1Password paths below are pending their native CLI integration.
Do not treat a TypeScript CLI result as proof that the native daemon path works.

Use a dedicated test account or test vault and a synthetic value. Do not use a
production credential. Record OS and CLI versions, backend, prompts, and each
result. Avoid recording the synthetic value itself in logs or screenshots.

1. On macOS, use an unlocked test Keychain; for 1Password, use a signed-in test
   vault with the desktop integration available. On Linux, a logged-in Secret
   Service session can be tested in the same way with `secret-tool`.
2. In an isolated config directory, explicitly select `keychain`, `1password`,
   or `secret-tool`. Confirm the selected backend with `backend capabilities`.
   If the installed native CLI does not support the backend, record **pending**
   rather than silently falling back to `file`.
3. Store the synthetic value through stdin, declare a profile for it, and run a
   child that checks its environment and prints only success or failure. Confirm
   the backend contains the test item and the CLI starts the keeper itself.
4. Perform a delegated fetch to a local test server. Verify the server receives
   the value, but the returned metadata, CLI output and audit records do not
   contain it. Response bodies are server-controlled and are not redacted.
5. From a second process without a token, try a daemon use request and verify a
   policy refusal with no value. The default tier is a soft wall: an unsandboxed
   process with access to the backend or a launched child's environment can
   bypass this boundary; this exercise does not establish otherwise.
6. Delete only the synthetic item and isolated config. Confirm no test item is
   left in the chosen backend. Do not delete or modify other credentials.

For presence-specific prompts and cancellation, use
[presence-per-use.md](presence-per-use.md). See #569, #571, #574 and #575 for
the daemon-backed pieces and #579 for the broader same-user assessment.
