use crate::{Context, Scope};
use std::{collections::BTreeSet, net::IpAddr, time::{Duration, Instant}};

pub const MAX_RESOLVED_ADDRESSES: usize = 16;
pub const MAX_RESOLUTION_AGE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteError { Scope, PrivatePolicy, Empty, TooMany, Duplicate, ForbiddenAddress, Expired }

fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private(),
        IpAddr::V6(ip) => ip.segments()[0] & 0xfe00 == 0xfc00,
    }
}

fn cloud_metadata(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => false,
        IpAddr::V6(ip) => matches!(ip.segments(), [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254] | [0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254]),
    }
}

// Conservative generic HTTPS destinations, excluding special-purpose and
// transition networks even where an IANA entry is globally reachable. Such
// networks need a separately qualified adapter, never an automatic exception.
fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !private(IpAddr::V4(ip)) && a != 0 && a != 127 && a < 224
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 169 && b == 254)
                && !(a == 192 && ((b == 0 && (c == 0 || c == 2)) || (b == 31 && c == 196)
                    || (b == 52 && c == 193) || (b == 88 && c == 99) || (b == 175 && c == 48)))
                && !(a == 198 && ((b == 18 || b == 19) || (b == 51 && c == 100)))
                && !(a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            s[0] & 0xe000 == 0x2000
                && !(s[0] == 0x2001 && (s[1] & 0xfe00 == 0 || s[1] == 0xdb8))
                && s[0] != 0x2002
                && !(s[0] == 0x2620 && s[1] == 0x004f && s[2] == 0x8000)
                && !(s[0] == 0x3fff && s[1] & 0xf000 == 0)
        }
    }
}

/// Data-only eligibility check for adapters before accepting TLS/plaintext.
/// This creates no route, Context or connection authority. resolve() applies the
/// same predicate again to the actual concrete destination before dialing.
pub fn is_public_destination(ip:IpAddr)->bool{public(ip)}

/// Exact per-host exceptions from authenticated administration, not DNS answers.
/// Only RFC1918/ULA addresses can be explicitly allowed; loopback, link-local,
/// metadata, multicast, mapped and transition addresses remain unavailable.
pub struct RoutePolicy { host: String, context: Context, private: BTreeSet<IpAddr> }
impl RoutePolicy {
    pub fn new(scope: &Scope, host: String, context: Context, allowed_private: impl IntoIterator<Item = IpAddr>) -> Result<Self, RouteError> {
        if !scope.contains(&host) { return Err(RouteError::Scope); }
        let mut allowed = BTreeSet::new();
        for ip in allowed_private {
            if allowed.len() == MAX_RESOLVED_ADDRESSES || !private(ip) || cloud_metadata(ip) || !allowed.insert(ip) { return Err(RouteError::PrivatePolicy); }
        }
        Ok(Self { host, context, private: allowed })
    }

    /// Validate the entire answer set before dialing any candidate. The caller
    /// supplies a deadline capped by DNS TTL and its authority lease; this method
    /// additionally caps it at thirty seconds. Resolution itself must be bounded
    /// by the OS adapter, and must never be repeated by a later hostname dial.
    pub fn resolve(&self, answers: impl IntoIterator<Item = IpAddr>, deadline: Instant) -> Result<ResolvedRoute, RouteError> {
        let now = Instant::now();
        if now >= deadline { return Err(RouteError::Expired); }
        let deadline = deadline.min(now + MAX_RESOLUTION_AGE);
        let mut addresses = Vec::new();
        for ip in answers {
            if addresses.len() == MAX_RESOLVED_ADDRESSES { return Err(RouteError::TooMany); }
            if addresses.contains(&ip) { return Err(RouteError::Duplicate); }
            if !public(ip) && !self.private.contains(&ip) { return Err(RouteError::ForbiddenAddress); }
            addresses.push(ip);
        }
        if addresses.is_empty() { return Err(RouteError::Empty); }
        Ok(ResolvedRoute { host: self.host.clone(), context: self.context.clone(), addresses, deadline })
    }
}

/// Immutable concrete DNS result, not proof of a server's TLS identity.
/// It carries the publication context used to authorize any private endpoint.
pub struct ResolvedRoute { host: String, context: Context, addresses: Vec<IpAddr>, deadline: Instant }
impl ResolvedRoute {
    pub fn host(&self) -> &str { &self.host }
    pub fn context(&self) -> &Context { &self.context }
    pub fn addresses(&self) -> &[IpAddr] { &self.addresses }
    pub fn deadline(&self) -> Instant { self.deadline }
}
