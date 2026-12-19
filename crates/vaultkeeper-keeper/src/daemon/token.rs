//! Instance-local authentication grants for the daemon's process boundary.
//!
//! The registry owns the only server-side copy of each handle. One lock at
//! the transport boundary serializes authentication and token management.
//! The subject identifies the process for future lease authorization. Token
//! admission alone does not issue a lease or confer custody permissions.

use super::process::{Binding, ProcessPlatform};
use super::{ErrorCode, Request, Response};
use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::ops::Bound::{Excluded, Unbounded};
use std::time::{Duration, Instant};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

/// Bytes drawn from the OS for each opaque credential.
const HANDLE_BYTES: usize = 32;
/// Each grant owns its direct slots independently of the grants below it.
const MAX_DIRECT_GRANTS: usize = 5;
/// Limits the longest chain from the bootstrap grant. Together with the
/// direct limit, this bounds the full tree to 781 grants without a shared
/// pool that could consume another issuer's direct slots.
const MAX_DELEGATION_DEPTH: u8 = 4;
/// Keep one page within protocol v1's frame even with escaped executable names.
const PAGE_SIZE: usize = 3;
const MAX_WIRE_PATH: usize = 768;

/// Process-bound daemon credential. Serialize it only to a trusted keeper or
/// through a private channel to the process it was issued for.
#[derive(Clone)]
pub struct DaemonToken(Zeroizing<[u8; HANDLE_BYTES]>);

impl DaemonToken {
    /// Issue a fresh credential using the OS random source.
    fn mint() -> Result<Self, ErrorCode> {
        let mut bytes = Zeroizing::new([0; HANDLE_BYTES]);
        getrandom::fill(bytes.as_mut()).map_err(|_| ErrorCode::TokenUnavailable)?;
        Ok(Self(bytes))
    }
}

impl fmt::Debug for DaemonToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DaemonToken([redacted])")
    }
}

impl PartialEq for DaemonToken {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0[..]))
    }
}

impl Eq for DaemonToken {}

impl Serialize for DaemonToken {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buffer = Zeroizing::new([0; 43]);
        let encoded = Base64UrlUnpadded::encode(&self.0[..], buffer.as_mut())
            .expect("43 characters encode a 32-byte token");
        serializer.serialize_str(encoded)
    }
}

impl<'de> Deserialize<'de> for DaemonToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HandleVisitor;

        impl serde::de::Visitor<'_> for HandleVisitor {
            type Value = DaemonToken;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a daemon token encoded as 43 base64url characters")
            }

            fn visit_str<E: serde::de::Error>(self, encoded: &str) -> Result<DaemonToken, E> {
                let mut bytes = Zeroizing::new([0; HANDLE_BYTES]);
                if encoded.len() != 43
                    || Base64UrlUnpadded::decode(encoded, bytes.as_mut()).is_err()
                {
                    return Err(E::custom("invalid daemon token encoding"));
                }
                Ok(DaemonToken(bytes))
            }
        }

        deserializer.deserialize_str(HandleVisitor)
    }
}

/// Public portion of the kernel process binding. The start value is opaque to
/// clients and only comparable with another value from this daemon instance.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct TokenBinding {
    /// Kernel PID as seen by the keeper.
    pub pid: i32,
    /// Kernel process start stamp, distinct from the grant's expiry.
    pub start_time: u64,
    /// Executable path if readable and representable within a list page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
}

impl From<&Binding> for TokenBinding {
    fn from(binding: &Binding) -> Self {
        // Only wire metadata is size-limited. Authentication compares the full
        // native path, including paths that cannot be represented in JSON.
        let executable = binding
            .executable
            .as_deref()
            .and_then(std::path::Path::to_str)
            .filter(|path| serde_json::to_vec(path).is_ok_and(|wire| wire.len() <= MAX_WIRE_PATH))
            .map(str::to_owned);
        Self {
            pid: binding.pid,
            start_time: binding.start,
            executable,
        }
    }
}

/// Management metadata for a live grant. Its id does not authenticate anything.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct TokenInfo {
    /// Monotonically assigned id, meaningful only in this keeper instance.
    pub id: u32,
    /// Process subject in the same sense as `Lease::subject`.
    pub subject: String,
    /// Kernel facts that the keeper bound at issue.
    pub binding: TokenBinding,
}

/// Private grant state, indexed by a public management id. Absence of an
/// expiry is reserved for the bootstrap grant's daemon lifetime.
struct Grant {
    handle: DaemonToken,
    binding: Binding,
    issuer: Option<u32>,
    /// Number of delegation steps after the instance's bootstrap grant.
    depth: u8,
    expires: Option<Instant>,
}

impl Grant {
    fn is_live(&self, now: Instant) -> bool {
        self.expires.is_none_or(|expires| now < expires)
    }
}

/// One daemon's grant tree. Issuers have lower ids than their children. An
/// expired issuer's subtree expires with it, and revocation removes a subtree
/// before releasing the registry lock. Removed ids are never reassigned.
pub(super) struct TokenRegistry {
    grants: BTreeMap<u32, Grant>,
    next: u32,
}

impl TokenRegistry {
    pub(super) fn bootstrap(binding: Binding) -> Result<(Self, DaemonToken), ErrorCode> {
        let handle = DaemonToken::mint()?;
        let grant = Grant {
            handle: handle.clone(),
            binding,
            issuer: None,
            depth: 0,
            expires: None,
        };
        Ok((
            Self {
                grants: BTreeMap::from([(1, grant)]),
                next: 1,
            },
            handle,
        ))
    }

    /// Authenticate before inspecting authority-bearing operation arguments.
    /// Missing and ended credentials deliberately have the same response.
    pub(super) fn execute(
        &mut self,
        request: Request,
        peer: Option<&Binding>,
        processes: &dyn ProcessPlatform,
        now: Instant,
    ) -> Result<Response, ErrorCode> {
        let (token, version) = match &request {
            Request::TokenIssue { token, version, .. }
            | Request::TokenRevoke { token, version, .. }
            | Request::TokenList { token, version, .. } => (token, version),
            _ => unreachable!("discovery is dispatched outside the token registry"),
        };
        let token = token.as_ref().ok_or(ErrorCode::Unauthenticated)?;
        let id = self.find(token);
        let caller = self
            .grants
            .get(&id)
            .filter(|grant| grant.is_live(now))
            .ok_or(ErrorCode::Unauthenticated)?;
        if !peer.is_some_and(|peer| peer.matches(&caller.binding)) {
            return Err(ErrorCode::BindingMismatch);
        }
        if *version != super::VERSION {
            return Err(ErrorCode::UnsupportedVersion);
        }

        match request {
            Request::TokenIssue {
                pid, ttl_seconds, ..
            } => {
                if pid <= 0 || ttl_seconds == 0 {
                    return Err(ErrorCode::InvalidTokenTarget);
                }
                let child = processes
                    .process(pid)
                    .map_err(|_| ErrorCode::InvalidTokenTarget)?;
                // Keep the target's PPID observation tied to the issuer
                // already authenticated for this exchange.
                if !processes
                    .process(caller.binding.pid)
                    .is_ok_and(|issuer| caller.binding.matches(&issuer.binding))
                {
                    return Err(ErrorCode::BindingMismatch);
                }
                if child.parent != caller.binding.pid || pid == caller.binding.pid {
                    return Err(ErrorCode::InvalidTokenTarget);
                }
                let until = now
                    .checked_add(Duration::from_secs(u64::from(ttl_seconds)))
                    .ok_or(ErrorCode::InvalidTokenTarget)?;
                let expires = Some(caller.expires.map_or(until, |limit| limit.min(until)));
                if caller.depth == MAX_DELEGATION_DEPTH {
                    return Err(ErrorCode::TokenLimit);
                }
                let depth = caller.depth + 1;
                self.grants.retain(|_, grant| grant.is_live(now));
                let siblings = self
                    .grants
                    .values()
                    .filter(|grant| grant.issuer == Some(id));
                // PID and birth time identify the child for slot accounting
                // across exec. A new executable may need a replacement grant.
                if siblings
                    .clone()
                    .any(|grant| grant.binding.same_process(&child.binding))
                {
                    return Err(ErrorCode::TokenAlreadyIssued);
                }
                if siblings.count() >= MAX_DIRECT_GRANTS {
                    return Err(ErrorCode::TokenLimit);
                }
                let handle = DaemonToken::mint()?;
                if self.find(&handle) != 0 {
                    return Err(ErrorCode::TokenUnavailable);
                }
                self.next = self
                    .next
                    .checked_add(1)
                    .ok_or(ErrorCode::TokenUnavailable)?;
                self.grants.insert(
                    self.next,
                    Grant {
                        handle: handle.clone(),
                        binding: child.binding,
                        issuer: Some(id),
                        depth,
                        expires,
                    },
                );
                Ok(Response::TokenIssue {
                    id: self.next,
                    token: handle,
                })
            }
            Request::TokenRevoke { id: target, .. } => {
                let visible = self.grants.get(&target).is_some_and(|grant| {
                    grant.is_live(now) && (target == id || grant.issuer == Some(id))
                });
                if !visible {
                    return Err(ErrorCode::TokenNotFound);
                }
                self.revoke_subtree(target);
                Ok(Response::TokenRevoke { id: target })
            }
            Request::TokenList { after_id, .. } => {
                let mut visible = self
                    .grants
                    .range((Excluded(after_id.unwrap_or(0)), Unbounded))
                    .filter(|&(target, grant)| {
                        grant.is_live(now) && (*target == id || grant.issuer == Some(id))
                    });
                let tokens: Vec<_> = visible
                    .by_ref()
                    .take(PAGE_SIZE)
                    .map(|(&id, grant)| {
                        let binding = &grant.binding;
                        TokenInfo {
                            id,
                            subject: format!("process:{}:{}", binding.pid, binding.start),
                            binding: binding.into(),
                        }
                    })
                    .collect();
                let next_after_id = visible
                    .next()
                    .and_then(|_| tokens.last())
                    .map(|token| token.id);
                Ok(Response::TokenList {
                    tokens,
                    next_after_id,
                })
            }
            _ => unreachable!("discovery is dispatched outside the token registry"),
        }
    }

    /// Visit grants in ascending id order so each descendant observes the
    /// prior removal of its issuer. Unrelated grants retain their slots.
    fn revoke_subtree(&mut self, target: u32) {
        let mut ended = HashSet::new();
        self.grants.retain(|&id, grant| {
            if id == target || grant.issuer.is_some_and(|issuer| ended.contains(&issuer)) {
                ended.insert(id);
                return false;
            }
            true
        });
    }

    /// Scan every entry and select an id without branching on handle equality.
    /// Zero is reserved for a handle the keeper did not issue.
    fn find(&self, token: &DaemonToken) -> u32 {
        self.grants.iter().fold(0, |found, (id, grant)| {
            u32::conditional_select(&found, id, token.0.ct_eq(&grant.handle.0[..]))
        })
    }
}
