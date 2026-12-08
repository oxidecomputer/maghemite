// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Prefix keys for the unicast RIB.
//!
//! Bits past the prefix length don't matter for a RIB key. [`RibPrefix`]
//! compares, orders, and hashes on the prefix address and width.
//! [`RibPrefix::new`] stores the net with its host bits cleared.
//!
//! Use [`RibPrefix::net`] to get the cleared net (e.g., for dpd or the API).
//!
//! The MRIB uses the covering-prefix lookups to check source reachability
//! for `(S,G)` routes.

use oxnet::{IpNet, IpNetParseError, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::fmt::{self, Display, Formatter};
use std::hash::Hash;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

// Seal `RibNet` to the oxnet types. `RibPrefix::new` relies on
// `clear_host` to mask the address, and `try_new` requires equality
// including host bits.
mod sealed {
    pub trait Sealed {}

    impl Sealed for oxnet::Ipv4Net {}

    impl Sealed for oxnet::Ipv6Net {}
}

/// An IPv4 or IPv6 network type that can key a unicast RIB.
pub trait RibNet: sealed::Sealed + Copy + Ord + Hash {
    type Addr: Copy + Ord + Hash;

    /// Clear the host bits of this network.
    fn clear_host(self) -> Self;

    /// Yield every network covering `addr`, from the host network down to
    /// the default route.
    fn covering(addr: Self::Addr) -> impl Iterator<Item = Self>;
}

impl RibNet for Ipv4Net {
    type Addr = Ipv4Addr;

    fn clear_host(self) -> Self {
        Ipv4Net::clear_host(&self)
    }

    fn covering(addr: Ipv4Addr) -> impl Iterator<Item = Self> {
        let host = Ipv4Net::host_net(addr);
        (0..=host.width())
            .rev()
            .filter_map(move |width| host.resize(width, 0).ok())
    }
}

impl RibNet for Ipv6Net {
    type Addr = Ipv6Addr;

    fn clear_host(self) -> Self {
        Ipv6Net::clear_host(&self)
    }

    fn covering(addr: Ipv6Addr) -> impl Iterator<Item = Self> {
        let host = Ipv6Net::host_net(addr);
        (0..=host.width())
            .rev()
            .filter_map(move |width| host.resize(width, 0).ok())
    }
}

// TODO: Revisit this wrapper once oxnet has `IpPrefix`
// (https://github.com/oxidecomputer/oxnet/issues/111).
/// A unicast RIB key with its host bits cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RibPrefix<N> {
    net: N,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("prefix has host bits set")]
pub struct HostBitsSet;

impl<N: RibNet> RibPrefix<N> {
    /// Create a key with host bits cleared. Comparisons and hashing use the
    /// stored net directly.
    pub fn new(net: N) -> Self {
        Self {
            net: net.clear_host(),
        }
    }

    /// Create a key from `net` if its host bits are already clear.
    ///
    /// # Errors
    ///
    /// Returns [`HostBitsSet`] when the input has host bits set.
    pub fn try_new(net: N) -> Result<Self, HostBitsSet> {
        let cleared = Self::new(net);
        if cleared.net == net {
            Ok(cleared)
        } else {
            Err(HostBitsSet)
        }
    }

    pub fn net(&self) -> N {
        self.net
    }

    /// Yield every prefix covering `addr` from the host prefix down to the
    /// default route.
    pub(crate) fn covering(addr: N::Addr) -> impl Iterator<Item = Self> {
        N::covering(addr).map(Self::new)
    }
}

impl<N: RibNet + Display> Display for RibPrefix<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.net.fmt(f)
    }
}

impl From<Ipv4Net> for RibPrefix<Ipv4Net> {
    fn from(net: Ipv4Net) -> Self {
        Self::new(net)
    }
}

impl From<Ipv6Net> for RibPrefix<Ipv6Net> {
    fn from(net: Ipv6Net) -> Self {
        Self::new(net)
    }
}

impl From<RibPrefix<Ipv4Net>> for Ipv4Net {
    fn from(prefix: RibPrefix<Ipv4Net>) -> Self {
        prefix.net
    }
}

impl From<RibPrefix<Ipv6Net>> for Ipv6Net {
    fn from(prefix: RibPrefix<Ipv6Net>) -> Self {
        prefix.net
    }
}

impl From<RibPrefix<Ipv4Net>> for IpNet {
    fn from(prefix: RibPrefix<Ipv4Net>) -> Self {
        IpNet::V4(prefix.net)
    }
}

impl From<RibPrefix<Ipv6Net>> for IpNet {
    fn from(prefix: RibPrefix<Ipv6Net>) -> Self {
        IpNet::V6(prefix.net)
    }
}

/// An IPv4 or IPv6 [`RibPrefix`] for operations that accept both families.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(from = "IpNet", into = "IpNet")]
pub enum RibPrefixFamily {
    V4(RibPrefix<Ipv4Net>),
    V6(RibPrefix<Ipv6Net>),
}

impl RibPrefixFamily {
    pub fn new(net: IpNet) -> Self {
        match net {
            IpNet::V4(net4) => Self::V4(RibPrefix::new(net4)),
            IpNet::V6(net6) => Self::V6(RibPrefix::new(net6)),
        }
    }

    pub fn net(&self) -> IpNet {
        match self {
            Self::V4(p4) => (*p4).into(),
            Self::V6(p6) => (*p6).into(),
        }
    }
}

impl Display for RibPrefixFamily {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(p4) => p4.fmt(f),
            Self::V6(p6) => p6.fmt(f),
        }
    }
}

impl FromStr for RibPrefixFamily {
    type Err = IpNetParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<IpNet>().map(Self::new)
    }
}

impl From<IpNet> for RibPrefixFamily {
    fn from(net: IpNet) -> Self {
        Self::new(net)
    }
}

impl From<Ipv4Net> for RibPrefixFamily {
    fn from(net: Ipv4Net) -> Self {
        Self::V4(RibPrefix::new(net))
    }
}

impl From<Ipv6Net> for RibPrefixFamily {
    fn from(net: Ipv6Net) -> Self {
        Self::V6(RibPrefix::new(net))
    }
}

impl From<RibPrefix<Ipv4Net>> for RibPrefixFamily {
    fn from(prefix: RibPrefix<Ipv4Net>) -> Self {
        Self::V4(prefix)
    }
}

impl From<RibPrefix<Ipv6Net>> for RibPrefixFamily {
    fn from(prefix: RibPrefix<Ipv6Net>) -> Self {
        Self::V6(prefix)
    }
}

impl From<RibPrefixFamily> for IpNet {
    fn from(prefix: RibPrefixFamily) -> Self {
        prefix.net()
    }
}
