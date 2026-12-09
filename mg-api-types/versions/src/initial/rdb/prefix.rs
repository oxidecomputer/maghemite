// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    fmt::{self, Formatter},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

#[derive(
    Debug, Copy, Clone, Serialize, Deserialize, Hash, Eq, PartialEq, JsonSchema,
)]
pub struct Prefix4 {
    pub value: Ipv4Addr,
    pub length: u8,
}

#[derive(
    Debug, Copy, Clone, Serialize, Deserialize, Hash, Eq, PartialEq, JsonSchema,
)]
pub struct Prefix6 {
    pub value: Ipv6Addr,
    pub length: u8,
}

#[derive(
    Debug,
    Copy,
    Clone,
    Serialize,
    Deserialize,
    Eq,
    Hash,
    PartialEq,
    JsonSchema,
    PartialOrd,
    Ord,
)]
pub enum Prefix {
    V4(Prefix4),
    V6(Prefix6),
}

impl PartialOrd for Prefix4 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Prefix4 {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.value != other.value {
            return self.value.cmp(&other.value);
        }
        self.length.cmp(&other.length)
    }
}

impl Prefix4 {
    pub const HOST_MASK: u8 = 32;

    /// Create a new `Prefix4` from an IP address and net mask.
    /// The newly created `Prefix4` will have its host bits zeroed upon creation
    /// e.g.
    /// ```ignore
    /// use mg_api_types::rdb::Prefix4;
    /// use std::net::Ipv4Addr;
    /// use std::str::FromStr;
    /// let p4 = Prefix4::new(Ipv4Addr::from_str("10.0.0.10").unwrap(), 24);
    /// assert_eq!(p4.value, Ipv4Addr::from_str("10.0.0.0").unwrap());
    /// ```
    pub fn new(ip: Ipv4Addr, length: u8) -> Self {
        let mut new = Self { value: ip, length };
        new.unset_host_bits();
        new
    }

    pub fn host_bits_are_unset(&self) -> bool {
        let mask = match self.length {
            0 => 0,
            _ => u32::MAX << (Self::HOST_MASK - self.length),
        };

        self.value.to_bits() & mask == self.value.to_bits()
    }

    pub fn unset_host_bits(&mut self) {
        let mask = match self.length {
            0 => 0,
            _ => u32::MAX << (Self::HOST_MASK - self.length),
        };

        self.value = Ipv4Addr::from_bits(self.value.to_bits() & mask)
    }

    /// Check if this prefix is contained within another prefix.
    /// Returns true if this prefix is equal to or more specific than the other.
    pub fn within(&self, other: &Prefix4) -> bool {
        // A less specific prefix cannot be within a more specific one
        if self.length < other.length {
            return false;
        }

        if other.length == 0 {
            // /0 contains everything
            return true;
        }

        // Create masks for comparison
        let shift_amount = Self::HOST_MASK - other.length;
        if shift_amount >= Self::HOST_MASK {
            return false; // Invalid case
        }
        let mask = u32::MAX << shift_amount;

        let self_masked = self.value.to_bits() & mask;
        let other_masked = other.value.to_bits() & mask;

        self_masked == other_masked
    }

    /// Check if a prefix contains a subnet that is valid for use in the RIB.
    /// Currently this only checks if the prefix overlaps with Loopback
    /// (127.0.0.0/8) or Multicast (224.0.0.0/4) address space. We deliberately
    /// do not flag Class E (240.0.0.0/4) or Link-Local (169.254.0.0/16)
    /// ranges as invalid, as some networks have deployed these as if they were
    /// standard routable unicast addresses, which we need to handle.
    pub fn valid_for_rib(&self) -> bool {
        !(self.value.is_loopback()
            || self.value.is_multicast()
            || self.value.is_unspecified() && self.length == Self::HOST_MASK)
    }
}

impl fmt::Display for Prefix4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.value, self.length)
    }
}

impl FromStr for Prefix4 {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (value, length) =
            s.split_once('/').ok_or("malformed route key".to_string())?;

        Ok(Self {
            value: value
                .parse()
                .map_err(|_| "malformed ip addr".to_string())?,
            length: length
                .parse()
                .map_err(|_| "malformed length".to_string())?,
        })
    }
}

impl PartialOrd for Prefix6 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Prefix6 {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.value != other.value {
            return self.value.cmp(&other.value);
        }
        self.length.cmp(&other.length)
    }
}

impl fmt::Display for Prefix6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.value, self.length)
    }
}

impl Prefix6 {
    pub const HOST_MASK: u8 = 128;

    /// Create a new `Prefix6` from an IP address and net mask.
    /// The newly created `Prefix6` will have its host bits zeroed upon creation
    /// e.g.
    /// ```ignore
    /// use mg_api_types::rdb::Prefix6;
    /// use std::net::Ipv6Addr;
    /// use std::str::FromStr;
    /// let p6 = Prefix6::new(Ipv6Addr::from_str("2001:db8::1").unwrap(), 64);
    /// assert_eq!(p6.value, Ipv6Addr::from_str("2001:db8::").unwrap());
    /// ```
    pub fn new(ip: Ipv6Addr, length: u8) -> Self {
        let mut new = Self { value: ip, length };
        new.unset_host_bits();
        new
    }

    pub fn host_bits_are_unset(&self) -> bool {
        let mask = match self.length {
            0 => 0,
            _ => u128::MAX << (Self::HOST_MASK - self.length),
        };

        self.value.to_bits() & mask == self.value.to_bits()
    }

    pub fn unset_host_bits(&mut self) {
        let mask = match self.length {
            0 => 0,
            _ => u128::MAX << (Self::HOST_MASK - self.length),
        };

        self.value = Ipv6Addr::from_bits(self.value.to_bits() & mask)
    }

    /// Check if this prefix is contained within another prefix.
    /// Returns true if this prefix is equal to or more specific than the other.
    pub fn within(&self, other: &Prefix6) -> bool {
        // A less  specific prefix cannot be within a more specific one
        if self.length < other.length {
            return false;
        }

        if other.length == 0 {
            // /0 contains everything
            return true;
        }

        // Create masks for comparison
        let shift_amount = Self::HOST_MASK - other.length;
        if shift_amount >= Self::HOST_MASK {
            return false; // Invalid case
        }
        let mask = u128::MAX << shift_amount;

        let self_masked = self.value.to_bits() & mask;
        let other_masked = other.value.to_bits() & mask;

        self_masked == other_masked
    }

    /// Check if a prefix contains a subnet that is valid for use in the RIB.
    /// Currently this only checks if the prefix carries the Unspecified or
    /// Loopback address (::/128 or ::1/128), Multicast (ff00::/8) or Link-Local
    /// Unicast (fe80::/10) address spaces.
    pub fn valid_for_rib(&self) -> bool {
        !(self.value.is_loopback()
            || self.value.is_multicast()
            || self.value.is_unicast_link_local()
            || self.value.is_unspecified() && self.length == Self::HOST_MASK)
    }
}

impl FromStr for Prefix6 {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (value, length) =
            s.split_once('/').ok_or("malformed route key".to_string())?;

        Ok(Self {
            value: value
                .parse()
                .map_err(|_| "malformed ip addr".to_string())?,
            length: length
                .parse()
                .map_err(|_| "malformed length".to_string())?,
        })
    }
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        match self {
            Prefix::V4(p) => p.fmt(f),
            Prefix::V6(p) => p.fmt(f),
        }
    }
}

impl From<oxnet::IpNet> for Prefix {
    fn from(value: oxnet::IpNet) -> Self {
        match value {
            oxnet::IpNet::V4(p) => Self::V4(p.into()),
            oxnet::IpNet::V6(p) => Self::V6(p.into()),
        }
    }
}

impl From<Prefix> for oxnet::IpNet {
    fn from(value: Prefix) -> Self {
        match value {
            Prefix::V4(prefix4) => oxnet::IpNet::V4(prefix4.into()),
            Prefix::V6(prefix6) => oxnet::IpNet::V6(prefix6.into()),
        }
    }
}

impl From<oxnet::Ipv4Net> for Prefix4 {
    fn from(value: oxnet::Ipv4Net) -> Self {
        Self {
            value: value.addr(),
            length: value.width(),
        }
    }
}

impl From<oxnet::Ipv6Net> for Prefix6 {
    fn from(value: oxnet::Ipv6Net) -> Self {
        Self {
            value: value.addr(),
            length: value.width(),
        }
    }
}

// TODO: `Prefix4` and `Prefix6` accept any `u8` length, which makes
// legacy requests (outdated versions) with a width past 32 (or 128)
// panic here before the handler can validate it.
//
// A `TryFrom` would let the handler return a 400 while keeping the
// published request types.
impl From<Prefix4> for oxnet::Ipv4Net {
    fn from(value: Prefix4) -> Self {
        Self::new(value.value, value.length).unwrap()
    }
}

impl From<Prefix6> for oxnet::Ipv6Net {
    fn from(value: Prefix6) -> Self {
        Self::new(value.value, value.length).unwrap()
    }
}

impl From<Prefix4> for Prefix {
    fn from(value: Prefix4) -> Self {
        Self::V4(value)
    }
}

impl From<Prefix6> for Prefix {
    fn from(value: Prefix6) -> Self {
        Self::V6(value)
    }
}

impl FromStr for Prefix {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(prefix4) = s.parse::<Prefix4>() {
            Ok(Self::V4(prefix4))
        } else if let Ok(prefix6) = s.parse::<Prefix6>() {
            Ok(Self::V6(prefix6))
        } else {
            Err("malformed prefix".to_string())
        }
    }
}

impl Prefix {
    pub fn new(ip: IpAddr, length: u8) -> Self {
        match ip {
            IpAddr::V4(ip4) => Self::V4(Prefix4::new(ip4, length)),
            IpAddr::V6(ip6) => Self::V6(Prefix6::new(ip6, length)),
        }
    }

    pub fn host_bits_are_unset(&self) -> bool {
        match self {
            Self::V4(p4) => p4.host_bits_are_unset(),
            Self::V6(p6) => p6.host_bits_are_unset(),
        }
    }

    pub fn unset_host_bits(&mut self) {
        match self {
            Self::V4(p4) => p4.unset_host_bits(),
            Self::V6(p6) => p6.unset_host_bits(),
        }
    }

    /// Check if this prefix is contained within another prefix.
    /// Returns true if this prefix is equal to or more specific than the other.
    /// Returns false for cross-family comparisons.
    pub fn within(&self, other: &Prefix) -> bool {
        match (self, other) {
            (Prefix::V4(a), Prefix::V4(b)) => a.within(b),
            (Prefix::V6(a), Prefix::V6(b)) => a.within(b),
            _ => false, // Cross-family always false
        }
    }

    /// Check if this prefix is IPv4.
    pub fn is_v4(&self) -> bool {
        matches!(self, Prefix::V4(_))
    }

    /// Check if a prefix contains a subnet that is valid for use in the RIB.
    pub fn valid_for_rib(&self) -> bool {
        match self {
            Prefix::V4(p4) => p4.valid_for_rib(),
            Prefix::V6(p6) => p6.valid_for_rib(),
        }
    }
}
