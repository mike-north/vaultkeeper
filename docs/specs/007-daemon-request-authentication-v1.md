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
issued directly. Revocation ends the selected grant. A process subject is derived from the PID and process start
stamp in the keeper's namespace and can be used as the subject of a future lease. Lease issuance, redemption and
custody operations are outside this slice.

## Connecting and checking identity

`hello` and `status` remain public. Other supported operations require both a live handle and a verified kernel
binding. Refusals at that boundary record the connector PID, UID and a reason code on the daemon's diagnostic
stream. Keep the connected socket private to the process that opened it. The credential API identifies the
connector at connection time. A copy of the token alone gives another process no authority. Code running inside
the bound process can act as that process.

The daemon verifies the PID and start stamp and compares the native executable path when the OS supplies it.
The executable observation must match the observation at issuance. On Linux and Android, the process namespace
visible through procfs must correspond to the listener's peer credentials. On macOS, the kernel's process query
provides the start stamp and parent across users, and libproc provides the executable path where readable.

Use a dedicated, owner-controlled endpoint directory. The daemon grants traversal with mode `0711` and sets
the socket mode to `0666`. The launcher's chosen ancestors must permit traversal for the intended peers and
remain under trusted ownership. Clients send handles only to a trusted endpoint. Service installation and path
selection for unrelated users remain deployment decisions.

## Wire contract

The v1 framing and discovery schemas are unchanged. A handle is 32 random bytes encoded as 43 unpadded base64url
characters. `token.issue` accepts `pid` and `ttlSeconds` and returns `id` and `token`. `token.revoke` accepts
and returns an `id`. `token.list` returns live visible grants under `tokens`, with an optional `nextAfterId`
that a caller passes back as `afterId`. IDs are instance-local, nonzero integers. Listed bindings contain `pid`,
`startTime`, and an executable path if it can fit in the frame and be represented in JSON. Listed subjects and
bindings carry no handles. A page carries up to three records from the live registry at the time it is read.

`unauthenticated` covers missing, unknown, expired and revoked handles. `bindingMismatch` covers a live handle
whose process binding cannot be verified. `invalidTokenTarget` covers an invalid child or lifetime.
`tokenNotFound` covers a management id outside the caller's live scope. `tokenUnavailable` covers registry
or random-source failure, including the limit of 1,024 live grants. The existing `peerDenied` refusal remains
available when the kernel cannot provide connector credentials.
