# Daemon request authentication in protocol v1

This implementation note supplements spec 007 §3 for the first token-management slice.

## Bootstrap and delegation

A CLI that owns the daemon lifetime calls `Daemon::start_with_token` in its launcher process. The call returns a
running daemon and the launcher's grant in memory. To authorize a child, the launcher starts the child, waits for
its final executable to be ready, and sends `token.issue` with the launcher's grant and the child's PID. The keeper
checks the kernel's parent and process identity. The launcher sends the issued grant to the child through a private
pipe. The child opens its own connection when it presents the grant. Access to a running service from a new,
unrelated CLI process is a separate bootstrap problem.

The bootstrap grant lasts for the daemon instance. Each child grant expires at its requested positive
`ttlSeconds` or its issuer's expiry, whichever comes first. Each grant can list or revoke itself and grants it
issued directly. Revocation immediately ends the selected grant and every grant descended from it. Issuing a
replacement starts a new chain. Each issuer has five direct slots and may use only one of them for a given
child process instance. The bootstrap grant allows four delegation steps. The resulting tree holds at most
781 live grants, with independent slots at each issuer. Expiry and revocation free those slots. The listed
subject derives from the PID and start stamp. The daemon uses the full binding for token admission.

## Connecting and checking identity

`hello` and `status` remain public. Other supported operations require both a live handle and a verified kernel
binding. Kernel credential capture precedes the caps of 16 simultaneous connections and four per peer UID. Both
caps are checked before reading the request. UID limits transport capacity. It does not govern token authority.
Keep the connected socket private to the process using its grant.

The daemon queues refusal records with a reason code and available kernel credentials. The record has the same
shape for malformed token encodings and unknown operations. A separate diagnostic writer drains the bounded
queue. When the queue is full, the daemon drops the incoming record and increments `auditDropped`, reported
by `status`. The daemon can reply and shut down while the sink is stalled.

The daemon verifies the PID, start stamp, and executable observation. Detecting an executable change requires
the daemon to be able to read the executable path. A readable observation must match the one recorded at issue.
When neither observation contains a path, the binding uses the PID and start stamp. On Linux and Android, the
daemon checks that procfs uses its PID namespace. Linux kernels with `SO_PEERPIDFD` provide a descriptor for the
peer recorded at connection setup. The daemon uses it to correlate the live process with the grant. On macOS,
`LOCAL_PEERTOKEN` returns the PID and generation of the process resolved for the peer socket at query time.
The daemon checks that generation against process metadata. The UID comes from the separate peer-credential
API. The process query provides the start stamp and parent across users, and libproc provides the executable
path where readable. Without a socket generation API, the daemon compares the sampled start stamp and
available executable observation for the peer PID. The fallback distinguishes instances whose sampled
observations differ.

Use a dedicated, owner-controlled endpoint directory. The daemon grants traversal with mode `0711` and sets
the socket mode to `0666`. At shutdown, or if startup fails, it restores the directory's earlier mode unless the
owner or mode was changed in the meantime. The launcher's chosen ancestors must permit traversal for the intended peers and
remain under trusted ownership. Clients send handles only to a trusted endpoint. Service installation and path
selection for unrelated users remain deployment decisions.
The macOS endpoint check covers owner and mode until the macOS endpoint slice.

## Wire contract

The v1 framing and discovery schemas are unchanged. A handle is 32 random bytes encoded as 43 unpadded base64url
characters. `token.issue` accepts `pid` and `ttlSeconds`. Its successful reply returns the `id` and delivers
the new grant's `token` to the authenticated issuer exactly once. No other operation returns a handle.
`token.revoke` accepts
and returns an `id`. `token.list` returns live visible grants under `tokens`, with an optional `nextAfterId`
that a caller passes back as `afterId`. IDs are instance-local, nonzero integers. Listed bindings contain `pid`,
`startTime`, and an executable path if it can fit in the frame and be represented in JSON. Listed subjects and
bindings carry no handles. A page carries up to three records from the live registry at the time it is read.

`unauthenticated` covers missing, unknown, expired and revoked handles. `bindingMismatch` covers a live handle
whose process binding cannot be verified. `invalidTokenTarget` covers an invalid child or lifetime.
`tokenNotFound` covers a management id outside the caller's live scope. `tokenAlreadyIssued` covers a child
process that already has a live grant from this issuer. `tokenLimit` covers the direct slot and delegation
depth limits. `tokenUnavailable` covers a registry or random-source failure. The existing `peerDenied`
refusal remains available when the kernel cannot provide peer credentials.
