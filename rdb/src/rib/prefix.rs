// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Normalized prefix keys for the unicast RIB.
//!
//! Inserts and covering-prefix lookups both use [`RibPrefix::normalize`] to
//! clear host bits. The MRIB uses these lookups to check source reachability
//! for `(S,G)` routes.

use oxnet::{IpNet, Ipv4Net, Ipv6Net};
use std::net::{Ipv4Addr, Ipv6Addr};

/// An IPv4 or IPv6 network type that can key a unicast RIB.
pub(crate) trait RibNet: Copy {
    type Addr;

    /// Clear the host bits of this network.
    fn normalize(self) -> Self;

    /// Yield every network covering `addr`, from the host network down to
    /// the default route.
    fn covering(addr: Self::Addr) -> impl Iterator<Item = Self>;
}

impl RibNet for Ipv4Net {
    type Addr = Ipv4Addr;

    fn normalize(self) -> Self {
        Ipv4Net::new_unchecked(self.prefix(), self.width())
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

    fn normalize(self) -> Self {
        Ipv6Net::new_unchecked(self.prefix(), self.width())
    }

    fn covering(addr: Ipv6Addr) -> impl Iterator<Item = Self> {
        let host = Ipv6Net::host_net(addr);
        (0..=host.width())
            .rev()
            .filter_map(move |width| host.resize(width, 0).ok())
    }
}

/// A unicast RIB key with its host bits cleared for covering-route lookups.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct RibPrefix<N>(N);

impl<N: RibNet> RibPrefix<N> {
    pub(crate) fn normalize(net: N) -> Self {
        Self(net.normalize())
    }

    /// Yield every normalized prefix covering `addr` from the host prefix
    /// down to the default route.
    pub(crate) fn covering(addr: N::Addr) -> impl Iterator<Item = Self> {
        N::covering(addr).map(Self::normalize)
    }
}

impl From<RibPrefix<Ipv4Net>> for IpNet {
    fn from(prefix: RibPrefix<Ipv4Net>) -> Self {
        IpNet::V4(prefix.0)
    }
}

impl From<RibPrefix<Ipv6Net>> for IpNet {
    fn from(prefix: RibPrefix<Ipv6Net>) -> Self {
        IpNet::V6(prefix.0)
    }
}

/// A normalized IPv4 or IPv6 prefix for operations that accept both families.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum RibPrefixFamily {
    V4(RibPrefix<Ipv4Net>),
    V6(RibPrefix<Ipv6Net>),
}

impl RibPrefixFamily {
    pub(crate) fn normalize(net: IpNet) -> Self {
        match net {
            IpNet::V4(net4) => Self::V4(RibPrefix::normalize(net4)),
            IpNet::V6(net6) => Self::V6(RibPrefix::normalize(net6)),
        }
    }
}

impl From<RibPrefixFamily> for IpNet {
    fn from(prefix: RibPrefixFamily) -> Self {
        match prefix {
            RibPrefixFamily::V4(p4) => p4.into(),
            RibPrefixFamily::V6(p6) => p6.into(),
        }
    }
}
