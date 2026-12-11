// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use crate::error::Error;
use crate::rib::RibPrefix;
use anyhow::Result;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Display;
use std::fmt::{self, Formatter};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[cfg(test)]
use mg_api_types::bgp::peer::PeerId;
#[cfg(test)]
use mg_api_types::rdb::path::BgpPathProperties;
use mg_api_types::rdb::path::Path;
use mg_api_types_versions::v11;
use oxnet::{IpNet, Ipv4Net, Ipv6Net};

pub use mg_api_types::mrib::*;

// Marker types for compile-time address family discrimination.
//
// These zero-sized types enable type-level enforcement of IPv4/IPv6
// separation in generic data structures. Used in conjunction with
// PhantomData for compile-time type safety with no runtime overhead.
//
// Example:
// ```
// struct TypedContainer<Af> {
//     data: Vec<u8>,
//     _af: PhantomData<Af>,
// }
//
// // These are different types at compile time
// type Ipv4Container = TypedContainer<Ipv4Marker>;
// type Ipv6Container = TypedContainer<Ipv6Marker>;
// ```

/// IPv4 address family marker (zero-sized type)
#[derive(Clone, Copy, Debug)]
pub struct Ipv4Marker;

/// IPv6 address family marker (zero-sized type)
#[derive(Clone, Copy, Debug)]
pub struct Ipv6Marker;

impl From<StaticRouteKey> for Path {
    fn from(value: StaticRouteKey) -> Self {
        // Compile barrier: adding a StaticRouteKey field will fail to
        // bind here, forcing a decision about whether it should appear
        // on the published Path.
        let StaticRouteKey {
            // `prefix` is the map key on the rdb side; Path itself does
            // not carry the prefix.
            prefix: _,
            nexthop,
            vlan_id,
            rib_priority,
        } = value;
        Self {
            nexthop,
            nexthop_interface: None, // Static routes don't use interface binding
            vlan_id,
            rib_priority,
            shutdown: false,
            bgp: None,
        }
    }
}

/// A static route key whose prefix has its host bits cleared.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct StaticRouteKey {
    pub prefix: RibPrefix,
    pub nexthop: IpAddr,
    pub vlan_id: Option<u16>,
    pub rib_priority: u8,
}

/// A static route as requested or stored with its prefix not yet normalized.
pub struct StaticRoute {
    pub prefix: IpNet,
    pub nexthop: IpAddr,
    pub vlan_id: Option<u16>,
    pub rib_priority: u8,
}

impl From<v11::static_routes::StaticRoute4> for StaticRoute {
    fn from(route: v11::static_routes::StaticRoute4) -> Self {
        let v11::static_routes::StaticRoute4 {
            prefix,
            nexthop,
            vlan_id,
            rib_priority,
        } = route;
        Self {
            prefix: prefix.into(),
            nexthop,
            vlan_id,
            rib_priority,
        }
    }
}

impl From<v11::static_routes::StaticRoute6> for StaticRoute {
    fn from(route: v11::static_routes::StaticRoute6) -> Self {
        let v11::static_routes::StaticRoute6 {
            prefix,
            nexthop,
            vlan_id,
            rib_priority,
        } = route;
        Self {
            prefix: prefix.into(),
            nexthop: nexthop.into(),
            vlan_id,
            rib_priority,
        }
    }
}

impl StaticRouteKey {
    pub fn with_host_cleared(route: impl Into<StaticRoute>) -> Self {
        let StaticRoute {
            prefix,
            nexthop,
            vlan_id,
            rib_priority,
        } = route.into();
        Self {
            prefix: RibPrefix::with_host_cleared(prefix),
            nexthop,
            vlan_id,
            rib_priority,
        }
    }

    pub(crate) fn sled_key(&self) -> Result<String, Error> {
        let Self {
            prefix,
            nexthop,
            vlan_id,
            rib_priority,
        } = *self;

        Ok(match (prefix, nexthop) {
            (RibPrefix::V4(prefix), nexthop) => {
                serde_json::to_string(&v11::static_routes::StaticRoute4 {
                    prefix: prefix.net(),
                    nexthop,
                    vlan_id,
                    rib_priority,
                })?
            }
            (RibPrefix::V6(prefix), IpAddr::V6(nexthop)) => {
                serde_json::to_string(&v11::static_routes::StaticRoute6 {
                    prefix: prefix.net(),
                    nexthop,
                    vlan_id,
                    rib_priority,
                })?
            }
            (RibPrefix::V6(_), IpAddr::V4(_)) => {
                return Err(Error::DbKey(format!(
                    "static route {self} is not an IPv6 route with an IPv6 nexthop"
                )));
            }
        })
    }
}

impl Display for StaticRouteKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[prefix={}, nexthop={}, vlan_id={}, rib_priority={}]",
            self.prefix,
            self.nexthop,
            self.vlan_id.unwrap_or(0),
            self.rib_priority
        )
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Route4Key {
    pub prefix: Ipv4Net,
    pub nexthop: Ipv4Addr,
}

impl Display for Route4Key {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.nexthop, self.prefix)
    }
}

impl FromStr for Route4Key {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (nexthop, prefix) =
            s.split_once('/').ok_or("malformed route key".to_string())?;

        Ok(Self {
            prefix: prefix.parse().map_err(|e| format!("{e}"))?,
            nexthop: nexthop
                .parse()
                .map_err(|_| "malformed ip addr".to_string())?,
        })
    }
}

impl Route4Key {
    pub fn db_key(&self) -> Vec<u8> {
        self.to_string().as_bytes().into()
    }
}

pub struct Route4MetricKey {
    pub route: Route4Key,
    pub metric: String,
}

impl Display for Route4MetricKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.route, self.metric,)
    }
}

impl Route4MetricKey {
    pub fn db_key(&self) -> Vec<u8> {
        self.to_string().as_bytes().into()
    }
}

pub struct Policy4Key {
    pub peer: String,
    pub prefix: Ipv4Net,
    pub tag: String,
}

impl Display for Policy4Key {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}/{}", self.peer, self.prefix, self.tag,)
    }
}

impl Policy4Key {
    pub fn db_key(&self) -> Vec<u8> {
        self.to_string().as_bytes().into()
    }
}

/// Database key trait for prefix types
pub trait PrefixDbKey: Sized {
    fn db_key(&self) -> Vec<u8>;
    fn from_db_key(v: &[u8]) -> Result<Self, Error>;
}

impl PrefixDbKey for Ipv4Net {
    fn db_key(&self) -> Vec<u8> {
        let mut buf: Vec<u8> = self.addr().octets().into();
        buf.push(self.width());
        buf
    }

    fn from_db_key(v: &[u8]) -> Result<Self, Error> {
        if v.len() < 5 {
            Err(Error::DbKey(format!(
                "buffer to short for prefix 4 key {} < 5",
                v.len()
            )))
        } else {
            Ok(Ipv4Net::new_unchecked(
                Ipv4Addr::new(v[0], v[1], v[2], v[3]),
                v[4],
            ))
        }
    }
}

impl PrefixDbKey for Ipv6Net {
    fn db_key(&self) -> Vec<u8> {
        let mut buf: Vec<u8> = self.addr().octets().into();
        buf.push(self.width());
        buf
    }

    fn from_db_key(v: &[u8]) -> Result<Self, Error> {
        if v.len() < 17 {
            Err(Error::DbKey(format!(
                "buffer too short for prefix 6 key {} < 17",
                v.len()
            )))
        } else {
            let octets: [u8; 16] = v[0..16].try_into().map_err(|_| {
                Error::DbKey("failed to convert to IPv6 octets".to_string())
            })?;
            Ok(Ipv6Net::new_unchecked(Ipv6Addr::from(octets), v[16]))
        }
    }
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub enum Asn {
    TwoOctet(u16),
    FourOctet(u32),
}

impl std::fmt::Display for Asn {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> fmt::Result {
        match self {
            Asn::TwoOctet(asn) => write!(f, "{}", asn),
            Asn::FourOctet(asn) => write!(f, "{}", asn),
        }
    }
}

impl From<u32> for Asn {
    fn from(value: u32) -> Asn {
        Asn::FourOctet(value)
    }
}

impl From<u16> for Asn {
    fn from(value: u16) -> Asn {
        Asn::TwoOctet(value)
    }
}

impl Asn {
    pub fn as_u32(&self) -> u32 {
        match self {
            Self::TwoOctet(value) => u32::from(*value),
            Self::FourOctet(value) => *value,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Copy, Clone, JsonSchema)]
pub enum PolicyAction {
    Allow,
    Deny,
}

impl FromStr for PolicyAction {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "allow" | "Allow" => Ok(Self::Allow),
            "deny" | "Deny" => Ok(Self::Deny),
            _ => Err("Unknown policy action, must be allow or deny".into()),
        }
    }
}

#[derive(Serialize, Deserialize, Copy, Clone)]
pub struct Policy {
    pub action: PolicyAction,
    pub priority: u16,
}

#[derive(Clone, Default, Debug)]
pub struct PrefixChangeNotification {
    pub changed: BTreeSet<RibPrefix>,
}

impl Display for PrefixChangeNotification {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut pcn = String::new();
        for p in self.changed.iter() {
            pcn.push_str(&format!("{p} "));
        }
        write!(f, "PrefixChangeNotification [ {pcn}]")
    }
}

/// Notification for MRIB changes, sent to registered watchers.
///
/// Watchers use these keys to reread the current MRIB state.
#[derive(Clone, Default, Debug)]
pub struct MribChangeNotification {
    pub changed: BTreeSet<MulticastRouteKey>,
}

impl From<MulticastRouteKey> for MribChangeNotification {
    fn from(value: MulticastRouteKey) -> Self {
        Self {
            changed: BTreeSet::from([value]),
        }
    }
}

impl Display for MribChangeNotification {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "MribChangeNotification [ ")?;
        for key in &self.changed {
            write!(f, "{key} ")?;
        }
        write!(f, "]")
    }
}

#[cfg(test)]
pub mod test_helpers {
    use super::Path;
    use std::collections::BTreeSet;

    /// Full structural equality for Path.
    /// Compares ALL fields, unlike Ord which only compares identity.
    ///
    /// This exists because Path's Ord implementation treats paths from the
    /// same source (same peer for BGP, same nexthop+vlan for static) as equal,
    /// enabling BTreeSet::replace() semantics. But for tests, we often want
    /// to verify all fields match exactly.
    pub fn paths_equal(a: &Path, b: &Path) -> bool {
        a.nexthop == b.nexthop
            && a.nexthop_interface == b.nexthop_interface
            && a.shutdown == b.shutdown
            && a.rib_priority == b.rib_priority
            && a.vlan_id == b.vlan_id
            && a.bgp == b.bgp
    }

    /// Compare two BTreeSet<Path> using full structural equality.
    pub fn path_sets_equal(a: &BTreeSet<Path>, b: &BTreeSet<Path>) -> bool {
        a.len() == b.len()
            && a.iter().zip(b.iter()).all(|(x, y)| paths_equal(x, y))
    }

    /// Compare two Vec<Path> or slices using full structural equality.
    pub fn path_vecs_equal(a: &[Path], b: &[Path]) -> bool {
        a.len() == b.len()
            && a.iter().zip(b.iter()).all(|(x, y)| paths_equal(x, y))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use mg_api_types::rdb::DEFAULT_RIB_PRIORITY_BGP;
    use std::{
        cmp::Ordering, collections::BTreeSet, net::IpAddr, str::FromStr,
    };

    fn bgp_path(
        nexthop: IpAddr,
        peer: PeerId,
        id: u32,
        origin_as: u32,
    ) -> Path {
        let nexthop_interface = match &peer {
            PeerId::Interface(iface) => Some(iface.clone()),
            PeerId::Ip(_) => None,
        };
        Path {
            nexthop,
            nexthop_interface,
            shutdown: false,
            rib_priority: DEFAULT_RIB_PRIORITY_BGP,
            bgp: Some(BgpPathProperties {
                origin_as,
                id,
                peer,
                med: None,
                local_pref: Some(100),
                as_path: vec![origin_as],
                stale: None,
            }),
            vlan_id: None,
        }
    }

    fn static_path(nexthop: IpAddr) -> Path {
        Path {
            nexthop,
            nexthop_interface: None,
            shutdown: false,
            rib_priority: 10,
            bgp: None,
            vlan_id: None,
        }
    }

    /// BGP path identity is purely PeerId. Two paths with the
    /// same PeerId are Equal regardless of all other fields.
    /// Different PeerIds are never Equal, even when everything
    /// else matches.
    #[test]
    fn bgp_path_identity() {
        let ip1 = IpAddr::from_str("10.0.0.1").unwrap();
        let ip2 = IpAddr::from_str("10.0.0.2").unwrap();
        let ll = IpAddr::from_str("fe80::1").unwrap();

        // Same numbered peer: Equal despite every attribute
        // differing.
        let mut a = bgp_path(ip1, PeerId::Ip(ip1), 1, 100);
        let mut b = a.clone();
        b.bgp.as_mut().unwrap().med = Some(999);
        b.bgp.as_mut().unwrap().local_pref = Some(999);
        b.bgp.as_mut().unwrap().origin_as = 999;
        b.bgp.as_mut().unwrap().id = 999;
        b.bgp.as_mut().unwrap().as_path = vec![1, 2, 3, 4, 5];
        b.nexthop = IpAddr::from_str("99.99.99.99").unwrap();
        b.shutdown = true;
        b.rib_priority = 255;
        b.vlan_id = Some(42);
        assert_eq!(a.cmp(&b), Ordering::Equal);

        // Same unnumbered peer: Equal despite attribute
        // differences.
        a = bgp_path(ll, PeerId::Interface("eth0".into()), 1, 100);
        b = a.clone();
        b.bgp.as_mut().unwrap().med = Some(999);
        b.nexthop = IpAddr::from_str("fe80::99").unwrap();
        assert_eq!(a.cmp(&b), Ordering::Equal);

        // Different numbered peers: not Equal.
        a = bgp_path(ip1, PeerId::Ip(ip1), 1, 100);
        b = bgp_path(ip2, PeerId::Ip(ip2), 1, 100);
        assert_ne!(a.cmp(&b), Ordering::Equal);

        // Different unnumbered peers sharing a link-local: not
        // Equal. (Previously broken: silent path loss.)
        a = bgp_path(ll, PeerId::Interface("eth0".into()), 1, 100);
        b = bgp_path(ll, PeerId::Interface("eth1".into()), 1, 100);
        assert_ne!(a.cmp(&b), Ordering::Equal);

        // Multiple sessions to the same router (same id + AS):
        // not Equal because PeerIds differ.
        a = bgp_path(ip1, PeerId::Ip(ip1), 42, 100);
        b = bgp_path(ip2, PeerId::Ip(ip2), 42, 100);
        assert_ne!(a.cmp(&b), Ordering::Equal);

        // Same nexthop, same id, different peer: not Equal.
        a = bgp_path(ip1, PeerId::Ip(ip1), 1, 100);
        b = bgp_path(ip1, PeerId::Ip(ip2), 1, 100);
        assert_ne!(a.cmp(&b), Ordering::Equal);
    }

    /// Static path identity is (nexthop, nexthop_interface,
    /// vlan_id). Changing shutdown or rib_priority does not
    /// affect identity.
    #[test]
    fn static_path_identity() {
        let ip1 = IpAddr::from_str("10.0.0.1").unwrap();
        let ip2 = IpAddr::from_str("10.0.0.2").unwrap();

        // Same source: Equal despite attribute differences.
        let mut a = static_path(ip1);
        let mut b = a.clone();
        b.shutdown = true;
        b.rib_priority = 99;
        assert_eq!(a.cmp(&b), Ordering::Equal);

        // Different nexthop: not Equal.
        a = static_path(ip1);
        b = static_path(ip2);
        assert_ne!(a.cmp(&b), Ordering::Equal);

        // Different nexthop_interface: not Equal.
        a = static_path(ip1);
        a.nexthop_interface = Some("eth0".to_string());
        b = static_path(ip1);
        b.nexthop_interface = Some("eth1".to_string());
        assert_ne!(a.cmp(&b), Ordering::Equal);

        // Different vlan_id: not Equal.
        a = static_path(ip1);
        a.vlan_id = Some(100);
        b = static_path(ip1);
        b.vlan_id = Some(200);
        assert_ne!(a.cmp(&b), Ordering::Equal);
    }

    /// BGP and static paths are never Equal, and BGP sorts after
    /// static (Some > None).
    #[test]
    fn bgp_vs_static_ordering() {
        let ip = IpAddr::from_str("10.0.0.1").unwrap();
        let b = bgp_path(ip, PeerId::Ip(ip), 1, 100);
        let s = static_path(ip);
        assert_ne!(b.cmp(&s), Ordering::Equal);
        assert_eq!(b.cmp(&s), Ordering::Greater);
        assert_eq!(s.cmp(&b), Ordering::Less);
    }

    // ---- BTreeSet behavior ----

    /// Paths with distinct identities all coexist in a BTreeSet:
    /// two unnumbered peers (same link-local), one numbered peer,
    /// and one static route.
    #[test]
    fn btreeset_coexistence() {
        let ll = IpAddr::from_str("fe80::1").unwrap();
        let numbered_ip = IpAddr::from_str("10.0.0.1").unwrap();
        let static_nh = IpAddr::from_str("10.0.0.254").unwrap();

        let mut set = BTreeSet::new();
        set.insert(bgp_path(ll, PeerId::Interface("eth0".into()), 1, 100));
        set.insert(bgp_path(ll, PeerId::Interface("eth1".into()), 1, 100));
        set.insert(bgp_path(numbered_ip, PeerId::Ip(numbered_ip), 2, 200));
        set.insert(static_path(static_nh));
        assert_eq!(set.len(), 4);
    }

    /// replace() overwrites the existing entry when identity
    /// matches, for both BGP and static paths.
    #[test]
    fn btreeset_replace() {
        let ip = IpAddr::from_str("10.0.0.1").unwrap();

        // BGP: same peer, different med.
        let a = bgp_path(ip, PeerId::Ip(ip), 1, 100);
        let mut b = a.clone();
        b.bgp.as_mut().unwrap().med = Some(999);

        let mut set = BTreeSet::new();
        set.insert(a);
        set.replace(b);
        assert_eq!(set.len(), 1);
        assert_eq!(
            set.iter().next().unwrap().bgp.as_ref().unwrap().med,
            Some(999),
        );

        // Static: same source, different rib_priority.
        let a = static_path(ip);
        let mut b = a.clone();
        b.rib_priority = 99;

        let mut set = BTreeSet::new();
        set.insert(a);
        set.replace(b);
        assert_eq!(set.len(), 1);
        assert_eq!(set.iter().next().unwrap().rib_priority, 99);
    }

    /// insert() with the same identity is a no-op — the original
    /// value is kept, not overwritten.
    #[test]
    fn btreeset_insert_is_noop() {
        let ip = IpAddr::from_str("10.0.0.1").unwrap();
        let a = bgp_path(ip, PeerId::Ip(ip), 1, 100);
        let mut b = a.clone();
        b.bgp.as_mut().unwrap().med = Some(999);

        let mut set = BTreeSet::new();
        set.insert(a);
        let was_new = set.insert(b);
        assert!(!was_new);
        assert_eq!(set.len(), 1);
        assert_eq!(set.iter().next().unwrap().bgp.as_ref().unwrap().med, None,);
    }

    /// remove() targets the correct path by identity, not by
    /// attribute values.
    #[test]
    fn btreeset_remove() {
        let ip1 = IpAddr::from_str("10.0.0.1").unwrap();
        let ip2 = IpAddr::from_str("10.0.0.2").unwrap();
        let a = bgp_path(ip1, PeerId::Ip(ip1), 1, 100);
        let b = bgp_path(ip2, PeerId::Ip(ip2), 1, 100);

        let mut set = BTreeSet::new();
        set.insert(a.clone());
        set.insert(b);
        assert_eq!(set.len(), 2);

        // Probe with same peer as `a` but different attributes.
        let mut probe = a.clone();
        probe.bgp.as_mut().unwrap().med = Some(999);
        probe.shutdown = true;
        set.remove(&probe);
        assert_eq!(set.len(), 1);
        assert_eq!(
            set.iter().next().unwrap().bgp.as_ref().unwrap().peer,
            PeerId::Ip(ip2),
        );
    }

    // ---- Ord contract ----

    /// Antisymmetry and transitivity across BGP, static, and
    /// cross-type path comparisons.
    #[test]
    fn ord_contract() {
        let ip1 = IpAddr::from_str("10.0.0.1").unwrap();
        let ip2 = IpAddr::from_str("10.0.0.2").unwrap();
        let ip3 = IpAddr::from_str("10.0.0.3").unwrap();

        // BGP paths.
        let a = bgp_path(ip1, PeerId::Ip(ip1), 1, 100);
        let b = bgp_path(ip2, PeerId::Ip(ip2), 1, 100);
        let c = bgp_path(ip3, PeerId::Ip(ip3), 1, 100);
        assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
        assert_eq!(b.cmp(&c), c.cmp(&b).reverse());
        assert_eq!(a.cmp(&c), Ordering::Less); // transitivity

        // Static paths.
        let a = static_path(ip1);
        let b = static_path(ip2);
        let c = static_path(ip3);
        assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
        assert_eq!(b.cmp(&c), c.cmp(&b).reverse());
        assert_eq!(a.cmp(&c), Ordering::Less);

        // Cross-type.
        let bgp = bgp_path(ip1, PeerId::Ip(ip1), 1, 100);
        let st = static_path(ip1);
        assert_eq!(bgp.cmp(&st), st.cmp(&bgp).reverse());
    }

    #[test]
    fn prefix_no_cross_family_within() {
        let v4 =
            IpNet::V4(Ipv4Net::new_unchecked(Ipv4Addr::new(10, 0, 0, 0), 8));
        let v6 = IpNet::V6(Ipv6Net::new_unchecked(Ipv6Addr::LOCALHOST, 128));
        assert!(!v4.is_subnet_of(&v6));
        assert!(!v6.is_subnet_of(&v4));
    }
}
