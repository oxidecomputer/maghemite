// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! MRIB (Multicast Routing Information Base) types for version
//! `MULTICAST_SUPPORT`.
//!
//! This module defines the route keys and routes stored in the MRIB and the
//! errors raised at validation failure points. The validated address types
//! (unicast sources, IPv4 and IPv6 groups, and the underlay group) come from
//! Dendrite and are re-exported here. Each address, key, and route type is
//! validated at the time of construction and at the deserialization
//! boundary. An API request or stored key that doesn't satisfy our
//! validation constraints is rejected before it reaches the MRIB.
//!
//! Validation of a multicast group address is limited to what the RFCs
//! require, with one Oxide-specific policy exception: `ff04::/64` is our
//! underlay subnet and belongs to the internal underlay mapping. Dendrite's
//! group types reject addresses on this subnet, even though the rest of
//! admin-local `ff04::/16` is permitted.
//!
//! Multicast group address rules are described on [`ExternalMulticastIpv4`]
//! and [`ExternalMulticastIpv6`].
//!
//! Source address rules are described on [`UnicastAddrV4`] and
//! [`UnicastAddrV6`].

mod route_key;

use std::fmt::{self, Formatter};
use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use dpd_types_versions::v8::mcast::{
    UnderlayMulticastError, UnderlayMulticastIpv6,
};
pub use dpd_types_versions::v15::mcast::{
    EmbeddedIpv4, ExternalMulticastIp, ExternalMulticastIpError,
    ExternalMulticastIpFamily, ExternalMulticastIpv4, ExternalMulticastIpv6,
    InvalidEmbeddedRp, InvalidMulticastSource, MulticastSourceError,
    UnicastAddrV4, UnicastAddrV6,
};
pub use route_key::{MulticastRouteKeyV4, MulticastRouteKeyV6};

/// Errors raised while validating multicast addresses and route keys.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MulticastRouteError {
    /// The group address failed multicast address validation, returning a
    /// [`ExternalMulticastIpError`].
    #[error(transparent)]
    InvalidGroup(#[from] ExternalMulticastIpError),

    /// A source address uses a different IP address family than the group
    /// address.
    ///
    /// Produced by [`MulticastRouteKey::new`]. An IP family-tagged serialized
    /// key rejects a mismatch during deserialization.
    #[error(
        "Source IP {source_ip} does not match multicast group address family \
         ({group})"
    )]
    SourceFamilyMismatch {
        /// The rejected source address.
        source_ip: IpAddr,
        /// The group address whose IP address family it must match.
        group: IpAddr,
    },

    /// The source address failed unicast source validation, returning a
    /// [`MulticastSourceError`].
    #[error(transparent)]
    InvalidSource(#[from] MulticastSourceError),

    /// An SSM group requires a source address ([RFC 4607] §2).
    ///
    /// [RFC 4607]: https://www.rfc-editor.org/rfc/rfc4607.html
    #[error(
        "Group IP {group} is a Source-Specific Multicast address and requires \
         a source to be defined"
    )]
    SsmRequiresSource {
        /// The SSM group address.
        group: IpAddr,
    },
}

/// Reject a `(*,G)` wildcard key on an SSM group.
///
/// An ASM group's destination address is outside the SSM ranges.
/// Callers can use the `(*,G)` wildcard or supply exact sources to
/// restrict which senders' traffic is forwarded for that group.
pub(crate) fn require_ssm_source(
    group: ExternalMulticastIp,
    has_source: bool,
) -> Result<(), MulticastRouteError> {
    if !has_source && group.is_ssm() {
        return Err(MulticastRouteError::SsmRequiresSource {
            group: group.ip(),
        });
    }
    Ok(())
}

/// Multicast route key: (Source, Group) when a source is set, or (*, Group)
/// without one (i.e., any-source multicast).
///
/// The source and group must share an IP address family.
#[derive(
    Debug,
    Copy,
    Clone,
    Eq,
    PartialEq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MulticastRouteKey {
    /// An IPv4 route key.
    V4(MulticastRouteKeyV4),
    /// An IPv6 route key.
    V6(MulticastRouteKeyV6),
}

impl From<MulticastRouteKeyV4> for MulticastRouteKey {
    fn from(key: MulticastRouteKeyV4) -> Self {
        Self::V4(key)
    }
}

impl From<MulticastRouteKeyV6> for MulticastRouteKey {
    fn from(key: MulticastRouteKeyV6) -> Self {
        Self::V6(key)
    }
}

impl fmt::Display for MulticastRouteKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let group = self.group();
        match self.source() {
            Some(src) => write!(f, "({src},{group})"),
            None => write!(f, "(*,{group})"),
        }
    }
}

impl MulticastRouteKey {
    /// Create a multicast route key, validating IP address family matching.
    ///
    /// Use this when the IP address family is not known at compile time
    /// (e.g., from API requests). For compile-time type safety, prefer
    /// [`Self::source_specific_v4`]/[`Self::source_specific_v6`].
    ///
    /// # Errors
    ///
    /// Returns [`MulticastRouteError::SsmRequiresSource`] if `group` is an
    /// SSM address and `source` is `None` ([RFC 4607] §2).
    ///
    /// Returns [`MulticastRouteError::SourceFamilyMismatch`] if `source` and
    /// `group` use different IP address families.
    ///
    /// Returns [`MulticastRouteError::InvalidSource`] if `source` fails
    /// validation as a [`UnicastAddrV4`] or [`UnicastAddrV6`].
    ///
    /// [RFC 4607]: https://www.rfc-editor.org/rfc/rfc4607.html
    pub fn new(
        source: Option<IpAddr>,
        group: ExternalMulticastIp,
    ) -> Result<Self, MulticastRouteError> {
        match group.family() {
            ExternalMulticastIpFamily::V4(g) => {
                let src = match source {
                    None => None,
                    Some(IpAddr::V4(s)) => Some(UnicastAddrV4::new(s)?),
                    Some(IpAddr::V6(s)) => {
                        return Err(
                            MulticastRouteError::SourceFamilyMismatch {
                                source_ip: IpAddr::V6(s),
                                group: IpAddr::V4(g.ip()),
                            },
                        );
                    }
                };
                Ok(Self::V4(MulticastRouteKeyV4::new(g, src)?))
            }
            ExternalMulticastIpFamily::V6(g) => {
                let src = match source {
                    None => None,
                    Some(IpAddr::V6(s)) => Some(UnicastAddrV6::new(s)?),
                    Some(IpAddr::V4(s)) => {
                        return Err(
                            MulticastRouteError::SourceFamilyMismatch {
                                source_ip: IpAddr::V4(s),
                                group: IpAddr::V6(g.ip()),
                            },
                        );
                    }
                };
                Ok(Self::V6(MulticastRouteKeyV6::new(g, src)?))
            }
        }
    }

    /// Create an any-source multicast route key `(*,G)`.
    ///
    /// # Errors
    ///
    /// Returns [`MulticastRouteError::SsmRequiresSource`] if `group` is an
    /// SSM address ([RFC 4607] §2).
    ///
    /// [RFC 4607]: https://www.rfc-editor.org/rfc/rfc4607.html
    pub fn any_source(
        group: ExternalMulticastIp,
    ) -> Result<Self, MulticastRouteError> {
        Self::new(None, group)
    }

    /// Create a source-specific IPv4 multicast route key `(S,G)`.
    pub const fn source_specific_v4(
        source: UnicastAddrV4,
        group: ExternalMulticastIpv4,
    ) -> Self {
        Self::V4(MulticastRouteKeyV4::source_specific(source, group))
    }

    /// Create a source-specific IPv6 multicast route key `(S,G)`.
    pub const fn source_specific_v6(
        source: UnicastAddrV6,
        group: ExternalMulticastIpv6,
    ) -> Self {
        Self::V6(MulticastRouteKeyV6::source_specific(source, group))
    }

    /// Return the source address as `IpAddr`.
    pub const fn source(&self) -> Option<IpAddr> {
        match self {
            Self::V4(k) => match k.source() {
                Some(source) => Some(IpAddr::V4(source.ip())),
                None => None,
            },
            Self::V6(k) => match k.source() {
                Some(source) => Some(IpAddr::V6(source.ip())),
                None => None,
            },
        }
    }

    /// Return the group address.
    pub const fn group(&self) -> ExternalMulticastIp {
        match self {
            Self::V4(k) => ExternalMulticastIp::v4(*k.group()),
            Self::V6(k) => ExternalMulticastIp::v6(*k.group()),
        }
    }
}

/// Multicast route entry, consisting of a key, underlay group, and metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MulticastRoute {
    /// The multicast route key `(S,G)` or `(*,G)`.
    pub key: MulticastRouteKey,
    /// Underlay multicast group address within the `ff04::/64` subnet allocated
    /// by Omicron for rack-internal multicast traffic.
    //
    // Overlay multicast addresses are mapped 1:1 to these admin-local scope
    // underlay addresses. OPTE's M2P (multicast-to-underlay) mapping
    // translates an overlay group to this address for guest-originated
    // traffic and uses it as the packet's outer IPv6 destination. The switch
    // performs the same mapping for external ingress and replicates via its
    // PRE (Packet Replication Engine) or similar.
    //
    // Omicron owns group creation, deletion, and NAT configuration, while ddmd
    // programs underlay members on the switch from imported DDM subscriptions.
    pub underlay_group: UnderlayMulticastIpv6,
    /// Protocol that originated the route.
    pub source_protocol: MulticastSourceProtocol,
}

impl MulticastRoute {
    /// Create a multicast route.
    pub const fn new(
        key: MulticastRouteKey,
        underlay_group: UnderlayMulticastIpv6,
        source_protocol: MulticastSourceProtocol,
    ) -> Self {
        Self {
            key,
            underlay_group,
            source_protocol,
        }
    }
}

/// Protocol that originated a multicast route entry.
#[derive(
    Debug, Copy, Clone, Serialize, Deserialize, JsonSchema, Eq, PartialEq,
)]
#[serde(rename_all = "snake_case")]
pub enum MulticastSourceProtocol {
    /// Static route configured via API.
    Static,
}

#[cfg(test)]
mod arbitrary_impls {
    use proptest::prelude::*;

    use super::{MulticastRouteKey, MulticastRouteKeyV4, MulticastRouteKeyV6};

    /// Generate valid route keys of each IP address family: ASM `(*,G)`, ASM
    /// `(S,G)` (with a source), and SSM `(S,G)`.
    impl Arbitrary for MulticastRouteKey {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with((): Self::Parameters) -> Self::Strategy {
            prop_oneof![
                any::<MulticastRouteKeyV4>().prop_map_into(),
                any::<MulticastRouteKeyV6>().prop_map_into(),
            ]
            .boxed()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(
        addr: &str,
    ) -> Result<ExternalMulticastIp, ExternalMulticastIpError> {
        ExternalMulticastIp::try_from(addr.parse::<IpAddr>().unwrap())
    }

    #[test]
    fn ssm_requires_sources() {
        for addr in ["232.1.2.3", "ff3e::4000:1", "ff35::4000:1", "ffbe::1"] {
            let group = group(addr).unwrap();

            for res in [
                MulticastRouteKey::new(None, group),
                MulticastRouteKey::any_source(group),
            ] {
                assert!(
                    matches!(
                        res,
                        Err(MulticastRouteError::SsmRequiresSource { group: g })
                            if g == group.ip()
                    ),
                    "(*,{addr}) should require a source"
                );
            }
        }
    }

    #[test]
    fn ssm_key_without_source_fails_decode() {
        for (json, group) in [
            (r#"{"v4":{"source":null,"group":"232.1.2.3"}}"#, "232.1.2.3"),
            (r#"{"v4":{"group":"232.1.2.3"}}"#, "232.1.2.3"),
            (
                r#"{"v6":{"source":null,"group":"ff3e::4000:1"}}"#,
                "ff3e::4000:1",
            ),
            (r#"{"v6":{"group":"ffbe::1"}}"#, "ffbe::1"),
        ] {
            let err = serde_json::from_str::<MulticastRouteKey>(json)
                .expect_err(json)
                .to_string();
            assert!(
                err.contains(&format!("Group IP {group} is a Source-Specific")),
                "{json}: {err}"
            );
        }

        for json in [
            r#"{"v4":{"source":null,"group":"239.1.2.3"}}"#,
            r#"{"v4":{"source":"192.0.2.1","group":"232.1.2.3"}}"#,
            r#"{"v6":{"group":"ff0e::1"}}"#,
            r#"{"v6":{"source":"2001:db8::1","group":"ff3e::4000:1"}}"#,
        ] {
            serde_json::from_str::<MulticastRouteKey>(json)
                .unwrap_or_else(|e| panic!("{json} should decode: {e}"));
        }
    }

    #[test]
    fn route_key_display() {
        let sg = MulticastRouteKey::new(
            Some("192.0.2.1".parse().unwrap()),
            group("232.1.2.3").unwrap(),
        )
        .unwrap();
        assert_eq!(sg.to_string(), "(192.0.2.1,232.1.2.3)");

        let any =
            MulticastRouteKey::any_source(group("ff0e::1").unwrap()).unwrap();
        assert_eq!(any.to_string(), "(*,ff0e::1)");
    }
}
