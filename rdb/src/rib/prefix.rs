// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Prefix keys for the unicast RIB.
//!
//! Bits past the prefix length don't matter for a RIB key. [`RibPrefix`]
//! compares, orders, and hashes on the prefix address and width.
//! [`RibPrefix::with_host_cleared`] stores the net with its host bits cleared.
//!
//! Use [`RibPrefix::net`] to get the cleared net (e.g., for dpd or the API).

use oxnet::{IpNet, Ipv4Net, Ipv6Net};
use std::fmt::{self, Display, Formatter};
use std::hash::Hash;

/// An IP-per-family unicast RIB key.
///
/// The unicast RIB tables are generic over this.
pub(crate) trait RibKey: Copy + Ord {}

// TODO: Revisit this wrapper once oxnet has `IpPrefix`
// (https://github.com/oxidecomputer/oxnet/issues/111).
/// An IPv4 unicast RIB key with its host bits cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RibPrefixV4(Ipv4Net);

impl RibPrefixV4 {
    /// Create a key with host bits cleared. Comparisons and hashing use the
    /// stored net directly.
    pub fn with_host_cleared(net: Ipv4Net) -> Self {
        Self(net.clear_host())
    }

    pub fn net(&self) -> Ipv4Net {
        self.0
    }
}

impl RibKey for RibPrefixV4 {}

impl Display for RibPrefixV4 {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl From<RibPrefixV4> for IpNet {
    fn from(prefix: RibPrefixV4) -> Self {
        IpNet::V4(prefix.0)
    }
}

/// An IPv6 unicast RIB key with its host bits cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RibPrefixV6(Ipv6Net);

impl RibPrefixV6 {
    /// Create a key with host bits cleared.
    pub fn with_host_cleared(net: Ipv6Net) -> Self {
        Self(net.clear_host())
    }

    pub fn net(&self) -> Ipv6Net {
        self.0
    }
}

impl RibKey for RibPrefixV6 {}

impl Display for RibPrefixV6 {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl From<RibPrefixV6> for IpNet {
    fn from(prefix: RibPrefixV6) -> Self {
        IpNet::V6(prefix.0)
    }
}

/// An IPv4 ([`RibPrefixV4`]) or IPv6 ([`RibPrefixV6`]) RIB key for operations
/// that accept both IP families.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RibPrefix {
    V4(RibPrefixV4),
    V6(RibPrefixV6),
}

impl RibPrefix {
    pub fn with_host_cleared(net: IpNet) -> Self {
        match net {
            IpNet::V4(net4) => Self::V4(RibPrefixV4::with_host_cleared(net4)),
            IpNet::V6(net6) => Self::V6(RibPrefixV6::with_host_cleared(net6)),
        }
    }

    pub fn net(&self) -> IpNet {
        match self {
            Self::V4(p4) => (*p4).into(),
            Self::V6(p6) => (*p6).into(),
        }
    }
}

impl Display for RibPrefix {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(p4) => p4.fmt(f),
            Self::V6(p6) => p6.fmt(f),
        }
    }
}

impl From<RibPrefixV4> for RibPrefix {
    fn from(prefix: RibPrefixV4) -> Self {
        Self::V4(prefix)
    }
}

impl From<RibPrefixV6> for RibPrefix {
    fn from(prefix: RibPrefixV6) -> Self {
        Self::V6(prefix)
    }
}
