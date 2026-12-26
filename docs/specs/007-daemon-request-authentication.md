# Architecture Spec — Authenticating daemon requests

**Status: the default tier is DECIDED (2026-12-19). The stronger tier and the open items are PROPOSED.** This spec
gives the keeper daemon of spec 003 §6.3 a concrete request flow. It changes one admission behavior (§3) and otherwise
only adds to the daemon protocol; it changes none of the existing frames, existing codes or the protocol version. It builds on
[spec 003](003-layer-split.md) (§1.1 adoption, §2.4 trust anchor, §2.5 anchor tiers, §6 leases) and
[spec 005](005-actor-tokens.md) (§1 AT1 to AT7, §3 the owner key, §4 the token).

## §1 The property sought

**A caller can use the keeper if and only if it holds a token the keeper issued, and presents it from the process
that token was bound to. The aim for the default tier is that getting there costs the user nothing and needs no
person; §6 lists what is still open before that holds.**

Two things are checked on every authority-conferring request: possession of the opaque token, and that the
connecting process is the one the token is bound to. Neither depends on which operating-system user the caller runs
as, because agents may run as other users.

## §2 Principle: low friction by default

The aim is to get secrets out of plaintext and to make handing an agent a whole password vault less convenient than
using vaultkeeper. Where a choice trades setup or friction for extra security, the default is low friction, and the
stronger option is an opt-in tier (spec 003 §1.1). A control that makes the default path hard enough to be skipped
protects nothing.

## §3 The default tier (decided)

1. **Token.** The keeper issues an opaque token (a handle held in keeper memory; it is not the signed token of
   spec 005 §4, which belongs to the stronger tier). Each token is an unguessable random value the keeper maps to a record in its
   memory (subject, scope, lifetime, binding). Who may obtain a token, and how the first one is issued, is not
   decided here (§6). The token carries no claims a caller can read or alter. A restart ends
   it (spec 003 §6.1).
2. **Binding.** At issue the keeper records the identity of the process the token is for: its process id and start
   time, and its executable path where the platform reports it (peer credentials of the socket: `SO_PEERCRED` on
   Linux, `LOCAL_PEERPID` on macOS). On each request the keeper reads the same data for the connecting process and
   compares. A mismatch is a deny and an audit entry, so a copied token is refused when presented from a different process.
3. **Who may connect.** The socket accepts a connection from any user; admission is by token, not by user id. The
   user id is recorded in the audit log (spec 003 §3.1). `hello` and `status` need no token. Every other request
   needs one.
4. **Requests.** The new operations carry a `token` member alongside the operation name; `hello`, `status` and the
   existing request schemas stay unchanged and token-free. A lease reference is not a bearer credential: use
   needs the token of the lease's subject, presented from the bound process.

This changes one behavior of protocol v1 as merged: the daemon today refuses a connection from any user other than
its owner with `peerDenied`. The default tier admits other users and refuses by token instead. The frame, the
operation names and the existing error codes are unchanged; new codes are added, never repurposed: `unauthenticated`
(no token or an unknown one), `bindingMismatch` (a token presented from the wrong process).

## §4 The stronger tier (proposed, opt-in)

For callers that want a request to prove more than possession: the signed requests of spec 005 §4, where the holder
key signs over the keeper's public key, the token id, the operation, the target and a fresh single-use value, and
the chain goes to a pinned owner key. This needs a `challenge` request and the new codes `challengeStale` and
`chainInvalid`. It is never required: no default step and no tier makes a person's presence a condition of use
(AT6, spec 003 §1.1). Open points for this tier:

- The challenge must be bound to the connection that asked for it. How is decided with this tier.
- An inline token with a 4 KiB policy exceeds the 4,096-byte frame once encoded (5,462 base64url characters before
  the rest of the request). This tier must keep its data inside the frame or define an additive way to carry more
  before it is adopted.

## §5 Tentative decisions

1. The token is a random handle, not a self-describing token, in the default tier.
2. Binding uses process id and start time, with the executable path where available. A caller that must hand its
   token to a child process asks the keeper for a new token for the child; it does not copy its own.
3. `challenge` (stronger tier) is its own request on its own connection, so the one-request-per-connection frame of
   protocol v1 does not change.

## §6 Open questions

- First token for an ordinary call: one candidate is to issue the first token to the process that starts the
  daemon, and later ones from a holder to a process it started (§5 item 2). But a daemon
  started by a service manager at boot, or a second terminal, has no process holding a token. How a later
  `vaultkeeper run` obtains its first token in that case is not yet specified; the default must work with one
  command and no person.
- A user who is not the owner running a caller on the same machine: should the socket's directory mode and group
  be set by the CLI at install, or by a setting? The default must work with one command.
- Several requests on one connection later? It is a wire change and hard to reverse. Recommendation: not before the
  default flow works end to end.
- A CI daemon (spec 003 §10 item 11) gets its token from the job's environment; binding to a CI step process needs a
  rule for the first request.
- Rotation of a token and re-binding after a process restart.

When the default tier is implemented, the module documentation of the daemon, which describes owner-only admission,
is updated to match §3.
