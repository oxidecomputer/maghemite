// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Protocol types for DDM.

use oxnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::HashSet;

pub mod v2;
pub mod v3;
pub mod v4;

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
        Self {
            underlay: value
                .underlay
                .map(|x| x.into_iter().map(v3::PathVector::from).collect()),
            tunnel: value
                .tunnel
                .map(|x| x.into_iter().map(v3::TunnelOrigin::from).collect()),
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

impl From<v3::Update> for v4::Update {
    fn from(value: v3::Update) -> Self {
        Self {
            tunnel: value.tunnel.map(v4::TunnelUpdate::from),
            underlay: value.underlay.map(v4::UnderlayUpdate::from),
        }
    }
}

impl From<v4::Update> for v3::Update {
    fn from(value: v4::Update) -> Self {
        let tunnel = value
            .tunnel
            .map(v3::TunnelUpdate::from)
            .filter(|t| !t.announce.is_empty() || !t.withdraw.is_empty());
        Self {
            tunnel,
            underlay: value.underlay.map(v3::UnderlayUpdate::from),
        }
    }
}

impl From<v3::PullResponse> for v4::PullResponse {
    fn from(value: v3::PullResponse) -> Self {
        Self {
            underlay: value
                .underlay
                .map(|x| x.into_iter().map(v4::PathVector::from).collect()),
            tunnel: value
                .tunnel
                .map(|x| x.into_iter().map(v4::TunnelOrigin::from).collect()),
        }
    }
}

impl From<v4::PullResponse> for v3::PullResponse {
    fn from(value: v4::PullResponse) -> Self {
        Self {
            underlay: value
                .underlay
                .map(|x| x.into_iter().map(v3::PathVector::from).collect()),
            // A v3 peer only sees the default router's origins.
            tunnel: value
                .tunnel
                .map(|x| {
                    x.into_iter()
                        .filter(|o| o.router_id.is_none())
                        .map(v3::TunnelOrigin::from)
                        .collect::<HashSet<_>>()
                })
                .filter(|origins| !origins.is_empty()),
        }
    }
}

impl From<v3::PullResponse> for v2::PullResponse {
    fn from(value: v3::PullResponse) -> Self {
        Self {
            underlay: value
                .underlay
                .map(|x| x.into_iter().map(v2::PathVector::from).collect()),
            tunnel: value
                .tunnel
                .map(|x| x.into_iter().map(v2::TunnelOrigin::from).collect()),
        }
    }
}

impl From<v3::UnderlayUpdate> for v4::UnderlayUpdate {
    fn from(value: v3::UnderlayUpdate) -> Self {
        Self {
            announce: value
                .announce
                .into_iter()
                .map(v4::PathVector::from)
                .collect(),
            withdraw: value
                .withdraw
                .into_iter()
                .map(v4::PathVector::from)
                .collect(),
        }
    }
}

impl From<v4::UnderlayUpdate> for v3::UnderlayUpdate {
    fn from(value: v4::UnderlayUpdate) -> Self {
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

impl From<v3::TunnelUpdate> for v4::TunnelUpdate {
    fn from(value: v3::TunnelUpdate) -> Self {
        Self {
            announce: value
                .announce
                .into_iter()
                .map(v4::TunnelOrigin::from)
                .collect(),
            withdraw: value
                .withdraw
                .into_iter()
                .map(v4::TunnelOrigin::from)
                .collect(),
        }
    }
}

impl From<v4::TunnelUpdate> for v3::TunnelUpdate {
    fn from(value: v4::TunnelUpdate) -> Self {
        // A v3 peer only sees the default router's origins. Another router's
        // origin without its id could replace or withdraw the default
        // router's origin for the same prefix.
        Self {
            announce: value
                .announce
                .into_iter()
                .filter(|o| o.router_id.is_none())
                .map(v3::TunnelOrigin::from)
                .collect(),
            withdraw: value
                .withdraw
                .into_iter()
                .filter(|o| o.router_id.is_none())
                .map(v3::TunnelOrigin::from)
                .collect(),
        }
    }
}

impl From<v3::PathVector> for v4::PathVector {
    fn from(value: v3::PathVector) -> Self {
        Self {
            destination: value.destination,
            path: value.path,
        }
    }
}

impl From<v4::PathVector> for v3::PathVector {
    fn from(value: v4::PathVector) -> Self {
        Self {
            destination: value.destination,
            path: value.path,
        }
    }
}

impl From<v3::TunnelOrigin> for v4::TunnelOrigin {
    fn from(value: v3::TunnelOrigin) -> Self {
        // TunnelOrigin V3 is the DDMv3 wire shape, frozen by protocol
        // contract. If this destructure stops compiling, the V3 contract
        // has been violated upstream.
        let v3::TunnelOrigin {
            overlay_prefix,
            boundary_addr,
            vni,
            metric,
        } = value;
        Self {
            overlay_prefix,
            boundary_addr,
            vni,
            metric,
            // A v3 origin belongs to the default router.
            router_id: None,
        }
    }
}

impl From<v4::TunnelOrigin> for v3::TunnelOrigin {
    /// Assumes the origin belongs to the default router.
    fn from(value: v4::TunnelOrigin) -> Self {
        // Compile barrier: adding a TunnelOrigin (latest API) field fails
        // to bind here, forcing a decision about whether the new field is
        // representable in the V3 wire form, which has no router_id.
        let v4::TunnelOrigin {
            overlay_prefix,
            boundary_addr,
            vni,
            metric,
            router_id: _,
        } = value;
        Self {
            overlay_prefix,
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

#[cfg(test)]
mod test {
    use super::*;

    // A peer older than v4 receives the default router's tunnel origins, as
    // it did before, and no origin of another router.
    #[test]
    fn pre_v4_peers_receive_only_default_router_origins() {
        let default = v4::TunnelOrigin {
            overlay_prefix: "203.0.113.0/24".parse().unwrap(),
            boundary_addr: "fd00::1".parse().unwrap(),
            vni: 99,
            metric: 0,
            router_id: None,
        };
        // This origin differs from `default` only by its UUID.
        let named = v4::TunnelOrigin {
            router_id: Some(
                "11111111-2222-3333-4444-555555555555".parse().unwrap(),
            ),
            ..default
        };
        let default_v3 = v3::TunnelOrigin::from(default);
        let default_v2 = v2::TunnelOrigin::from(default_v3);

        let update = |origins: &[v4::TunnelOrigin]| v4::Update {
            underlay: None,
            tunnel: Some(v4::TunnelUpdate {
                announce: origins.iter().copied().collect(),
                withdraw: origins.iter().copied().collect(),
            }),
        };
        let pull = |origins: &[v4::TunnelOrigin]| v4::PullResponse {
            underlay: None,
            tunnel: Some(origins.iter().copied().collect()),
        };

        // Both routers have an origin.
        let push_v3 = v3::Update::from(update(&[default, named]));
        let push_v2 = v2::Update::from(push_v3.clone());
        let tunnel_v3 = push_v3.tunnel.unwrap();
        let tunnel_v2 = push_v2.tunnel.unwrap();
        assert_eq!(tunnel_v3.announce, [default_v3].into());
        assert_eq!(tunnel_v3.withdraw, [default_v3].into());
        assert_eq!(tunnel_v2.announce, [default_v2].into());
        assert_eq!(tunnel_v2.withdraw, [default_v2].into());
        let pull_v3 = v3::PullResponse::from(pull(&[default, named]));
        let pull_v2 = v2::PullResponse::from(pull_v3.clone());
        assert_eq!(pull_v3.tunnel.unwrap(), [default_v3].into());
        assert_eq!(pull_v2.tunnel.unwrap(), [default_v2].into());

        // Only the other router has an origin.
        let named_push_v3 = v3::Update::from(update(&[named]));
        assert!(named_push_v3.tunnel.is_none());
        assert!(v2::Update::from(named_push_v3).tunnel.is_none());
        let named_pull_v3 = v3::PullResponse::from(pull(&[named]));
        assert!(named_pull_v3.tunnel.is_none());
        assert!(v2::PullResponse::from(named_pull_v3).tunnel.is_none());

        // The default router's origin is serialized as before v4.
        assert_eq!(
            serde_json::to_string(&default).unwrap(),
            serde_json::to_string(&default_v3).unwrap(),
        );
    }
}
