// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Protocol types for DDM.

use oxnet::{IpNet, Ipv4Net, Ipv6Net};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub mod v2;
pub mod v3;
pub mod v4;

/// A DDM router identifier, transmitted in discovery messages and multicast
/// path hops.
///
/// Defaults to the router's hostname and serializes as a string.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize, JsonSchema,
)]
#[serde(transparent)]
pub struct RouterId(String);

impl RouterId {
    /// Wrap `value` as a router identifier.
    pub const fn new(value: String) -> Self {
        Self(value)
    }

    /// Borrow the identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for RouterId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for RouterId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<RouterId> for String {
    fn from(value: RouterId) -> Self {
        value.0
    }
}

impl std::str::FromStr for RouterId {
    type Err = std::convert::Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(value.into())
    }
}

impl std::fmt::Display for RouterId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl From<v3::Update> for v4::Update {
    fn from(value: v3::Update) -> Self {
        Self {
            underlay: value.underlay,
            tunnel: value.tunnel,
            // V3 has no multicast field.
            multicast: None,
        }
    }
}

impl From<v4::Update> for v3::Update {
    fn from(value: v4::Update) -> Self {
        // The multicast field is not representable in the V3 form and is
        // dropped outright.
        Self {
            underlay: value.underlay,
            tunnel: value.tunnel,
        }
    }
}

impl From<v3::PullResponse> for v4::PullResponse {
    fn from(value: v3::PullResponse) -> Self {
        Self {
            underlay: value.underlay,
            tunnel: value.tunnel,
            multicast: None,
        }
    }
}

impl From<v4::PullResponse> for v3::PullResponse {
    fn from(value: v4::PullResponse) -> Self {
        Self {
            underlay: value.underlay,
            tunnel: value.tunnel,
        }
    }
}

impl From<v2::Update> for v3::Update {
    fn from(value: v2::Update) -> Self {
        Self {
            tunnel: value.tunnel.map(v3::TunnelUpdate::from),
            underlay: value.underlay.map(v3::UnderlayUpdate::from),
        }
    }
}

impl From<v3::Update> for v2::Update {
    fn from(value: v3::Update) -> Self {
        Self {
            tunnel: value.tunnel.map(v2::TunnelUpdate::from),
            underlay: value.underlay.map(v2::UnderlayUpdate::from),
        }
    }
}

impl From<v2::PullResponse> for v3::PullResponse {
    fn from(value: v2::PullResponse) -> Self {
        // compilation barrier. if fields ever change, this destructure fails.
        let v2::PullResponse { underlay, tunnel } = value;

        Self {
            underlay: underlay
                .map(|x| x.into_iter().map(v3::PathVector::from).collect()),
            tunnel: tunnel
                .map(|x| x.into_iter().map(v3::TunnelOrigin::from).collect()),
        }
    }
}

impl From<v3::PullResponse> for v2::PullResponse {
    fn from(value: v3::PullResponse) -> Self {
        // compilation barrier. if fields ever change, this destructure fails.
        let v3::PullResponse { underlay, tunnel } = value;

        Self {
            underlay: underlay
                .map(|x| x.into_iter().map(v2::PathVector::from).collect()),
            tunnel: tunnel
                .map(|x| x.into_iter().map(v2::TunnelOrigin::from).collect()),
        }
    }
}

impl From<v3::UnderlayUpdate> for v2::UnderlayUpdate {
    fn from(value: v3::UnderlayUpdate) -> Self {
        Self {
            announce: value
                .announce
                .into_iter()
                .map(v2::PathVector::from)
                .collect(),
            withdraw: value
                .withdraw
                .into_iter()
                .map(v2::PathVector::from)
                .collect(),
        }
    }
}

impl From<v2::UnderlayUpdate> for v3::UnderlayUpdate {
    fn from(value: v2::UnderlayUpdate) -> Self {
        Self {
            announce: value
                .announce
                .into_iter()
                .map(v3::PathVector::from)
                .collect(),
            withdraw: value
                .withdraw
                .into_iter()
                .map(v3::PathVector::from)
                .collect(),
        }
    }
}

impl From<v2::TunnelUpdate> for v3::TunnelUpdate {
    fn from(value: v2::TunnelUpdate) -> Self {
        v3::TunnelUpdate {
            announce: value
                .announce
                .into_iter()
                .map(v3::TunnelOrigin::from)
                .collect(),
            withdraw: value
                .withdraw
                .into_iter()
                .map(v3::TunnelOrigin::from)
                .collect(),
        }
    }
}

impl From<v3::TunnelUpdate> for v2::TunnelUpdate {
    fn from(value: v3::TunnelUpdate) -> Self {
        Self {
            announce: value
                .announce
                .into_iter()
                .map(v2::TunnelOrigin::from)
                .collect(),
            withdraw: value
                .withdraw
                .into_iter()
                .map(v2::TunnelOrigin::from)
                .collect(),
        }
    }
}

impl From<v2::PathVector> for v3::PathVector {
    fn from(value: v2::PathVector) -> Self {
        Self {
            destination: Ipv6Net::new_unchecked(
                value.destination.addr,
                value.destination.len,
            ),
            path: value.path,
        }
    }
}

impl From<v3::PathVector> for v2::PathVector {
    fn from(value: v3::PathVector) -> Self {
        Self {
            destination: v2::Ipv6Prefix {
                addr: value.destination.addr(),
                len: value.destination.width(),
            },
            path: value.path,
        }
    }
}

impl From<v2::TunnelOrigin> for v3::TunnelOrigin {
    fn from(value: v2::TunnelOrigin) -> Self {
        // TunnelOriginV2 is the DDMv2 wire shape, frozen by protocol
        // contract. If this destructure stops compiling, the V2
        // contract has been violated upstream — there is no
        // #[serde(skip)] escape valve for a wire-format type.
        let v2::TunnelOrigin {
            overlay_prefix,
            boundary_addr,
            vni,
            metric,
        } = value;
        Self {
            overlay_prefix: overlay_prefix.into(),
            boundary_addr,
            vni,
            metric,
        }
    }
}

impl From<v3::TunnelOrigin> for v2::TunnelOrigin {
    fn from(value: v3::TunnelOrigin) -> Self {
        // Compile barrier: adding a TunnelOrigin (latest API) field
        // fails to bind here, forcing a decision about whether the new
        // field is representable in the V2 wire form.
        let v3::TunnelOrigin {
            overlay_prefix,
            boundary_addr,
            vni,
            metric,
        } = value;
        Self {
            overlay_prefix: overlay_prefix.into(),
            boundary_addr,
            vni,
            metric,
        }
    }
}

impl From<Ipv4Net> for v2::Ipv4Prefix {
    fn from(value: Ipv4Net) -> Self {
        Self {
            addr: value.addr(),
            len: value.width(),
        }
    }
}

impl From<v2::Ipv4Prefix> for Ipv4Net {
    fn from(value: v2::Ipv4Prefix) -> Self {
        Ipv4Net::new_unchecked(value.addr, value.len)
    }
}

impl From<Ipv6Net> for v2::Ipv6Prefix {
    fn from(value: Ipv6Net) -> Self {
        Self {
            addr: value.addr(),
            len: value.width(),
        }
    }
}

impl From<v2::Ipv6Prefix> for Ipv6Net {
    fn from(value: v2::Ipv6Prefix) -> Self {
        Ipv6Net::new_unchecked(value.addr, value.len)
    }
}

impl From<IpNet> for v2::IpPrefix {
    fn from(value: IpNet) -> Self {
        match value {
            IpNet::V4(x) => v2::IpPrefix::V4(x.into()),
            IpNet::V6(x) => v2::IpPrefix::V6(x.into()),
        }
    }
}
impl From<v2::IpPrefix> for IpNet {
    fn from(value: v2::IpPrefix) -> Self {
        match value {
            v2::IpPrefix::V4(x) => IpNet::V4(x.into()),
            v2::IpPrefix::V6(x) => IpNet::V6(x.into()),
        }
    }
}
