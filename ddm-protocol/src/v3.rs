// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ALL TYPES IN THIS FILE ARE FOR DDM PROTOCOL VERSION 3. CHANGES TO THEM
//! MUST BE ADDITIVE, AS OPTIONAL FIELDS THAT OLDER V3 DECODERS IGNORE.
//! THESE TYPES CAN BE REMOVED WHEN DDMV3 CLIENTS AND SERVERS NO LONGER EXIST.
//!
//! Multicast fields on v3 updates and pull responses are optional (see
//! [RFD 488]). Decoders predating them ignore these fields.
//!
//! The multicast wire types use validated types from dendrite
//! (`dpd-types-versions`) and the mgd API (`mg-api-types-versions`).
//! The checks run during deserialization and are part of the v3 contract.
//! Changing those rules requires a new protocol version.
//!
//! [RFD 488]: https://rfd.shared.oxide.computer/rfd/488

use std::{collections::HashSet, net::Ipv6Addr};

use dpd_types_versions::v8::mcast::UnderlayMulticastIpv6;
use mg_api_types_versions::v15::mrib::MulticastRouteKey;
use oxnet::{IpNet, Ipv6Net};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, Default)]
pub struct Update {
    pub underlay: Option<UnderlayUpdate>,
    pub tunnel: Option<TunnelUpdate>,
    pub multicast: Option<MulticastUpdate>,
}

impl Update {
    /// Build an `Update` whose underlay, tunnel and multicast sections contain
    /// the announcements from `pr`.
    ///
    /// This is used by [`pull`] to project a pull response back into the
    /// update event stream.
    pub fn announce(pr: PullResponse) -> Self {
        Self {
            underlay: pr.underlay.map(UnderlayUpdate::announce),
            tunnel: pr.tunnel.map(TunnelUpdate::announce),
            multicast: pr.multicast.map(MulticastUpdate::announce),
        }
    }

    /// Whether this update announces or withdraws nothing.
    pub fn is_empty(&self) -> bool {
        // compilation barrier. a new route class must be checked here.
        let Self {
            underlay,
            tunnel,
            multicast,
        } = self;
        underlay.as_ref().is_none_or(UnderlayUpdate::is_empty)
            && tunnel.as_ref().is_none_or(TunnelUpdate::is_empty)
            && multicast.as_ref().is_none_or(MulticastUpdate::is_empty)
    }

    pub fn withdrawals_only(self) -> Self {
        Self {
            underlay: self
                .underlay
                .map(|u| UnderlayUpdate::withdraw(u.withdraw))
                .filter(|u| !u.withdraw.is_empty()),
            tunnel: self
                .tunnel
                .map(|t| TunnelUpdate::withdraw(t.withdraw))
                .filter(|t| !t.withdraw.is_empty()),
            multicast: self
                .multicast
                .map(|m| MulticastUpdate::withdraw(m.withdraw))
                .filter(|m| !m.withdraw.is_empty()),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, Default)]
pub struct PullResponse {
    pub underlay: Option<HashSet<PathVector>>,
    pub tunnel: Option<HashSet<TunnelOrigin>>,
    pub multicast: Option<HashSet<MulticastPathVector>>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, Default)]
pub struct UnderlayUpdate {
    pub announce: HashSet<PathVector>,
    pub withdraw: HashSet<PathVector>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, Default)]
pub struct TunnelUpdate {
    pub announce: HashSet<TunnelOrigin>,
    pub withdraw: HashSet<TunnelOrigin>,
}

impl TunnelUpdate {
    pub fn announce(prefixes: HashSet<TunnelOrigin>) -> Self {
        Self {
            announce: prefixes,
            ..Default::default()
        }
    }
    pub fn withdraw(prefixes: HashSet<TunnelOrigin>) -> Self {
        Self {
            withdraw: prefixes,
            ..Default::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.announce.is_empty() && self.withdraw.is_empty()
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize, JsonSchema,
)]
pub struct PathVector {
    pub destination: Ipv6Net,
    pub path: Vec<String>,
}

#[derive(
    Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema,
)]
pub struct TunnelOrigin {
    pub overlay_prefix: IpNet,
    pub boundary_addr: Ipv6Addr,
    pub vni: u32,
    #[serde(default)]
    pub metric: u64,
}

impl UnderlayUpdate {
    pub fn announce(prefixes: HashSet<PathVector>) -> Self {
        Self {
            announce: prefixes,
            ..Default::default()
        }
    }
    pub fn withdraw(prefixes: HashSet<PathVector>) -> Self {
        Self {
            withdraw: prefixes,
            ..Default::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.announce.is_empty() && self.withdraw.is_empty()
    }

    pub fn with_path_element(&self, element: String) -> Self {
        Self {
            announce: self
                .announce
                .iter()
                .map(|x| {
                    let mut pv = x.clone();
                    pv.path.push(element.clone());
                    pv
                })
                .collect(),
            withdraw: self
                .withdraw
                .iter()
                .map(|x| {
                    let mut pv = x.clone();
                    pv.path.push(element.clone());
                    pv
                })
                .collect(),
        }
    }
    pub fn break_loops(&self, hostname: &String) -> Self {
        Self {
            announce: self
                .announce
                .iter()
                .filter(|x| !x.path.contains(hostname))
                .cloned()
                .collect(),
            withdraw: self.withdraw.clone(),
        }
    }
}

impl From<UnderlayUpdate> for Update {
    fn from(u: UnderlayUpdate) -> Self {
        Update {
            underlay: Some(u),
            tunnel: None,
            multicast: None,
        }
    }
}

impl From<TunnelUpdate> for Update {
    fn from(t: TunnelUpdate) -> Self {
        Update {
            underlay: None,
            tunnel: Some(t),
            multicast: None,
        }
    }
}

impl From<MulticastUpdate> for Update {
    fn from(m: MulticastUpdate) -> Self {
        Update {
            underlay: None,
            tunnel: None,
            multicast: Some(m),
        }
    }
}

/// Multicast group subscription updates.
///
/// Each entry is a `MulticastPathVector`, containing the subscribed group
/// and the path used for loop detection.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, Default)]
pub struct MulticastUpdate {
    pub announce: HashSet<MulticastPathVector>,
    pub withdraw: HashSet<MulticastPathVector>,
}

impl MulticastUpdate {
    /// Build an update that announces `groups`.
    pub fn announce(groups: HashSet<MulticastPathVector>) -> Self {
        Self {
            announce: groups,
            ..Default::default()
        }
    }

    /// Build an update that withdraws `groups`.
    pub fn withdraw(groups: HashSet<MulticastPathVector>) -> Self {
        Self {
            withdraw: groups,
            ..Default::default()
        }
    }

    /// True if the announce and withdraw sets are both empty.
    pub fn is_empty(&self) -> bool {
        self.announce.is_empty() && self.withdraw.is_empty()
    }

    /// Append a router ID to every path vector in this update.
    pub fn with_path_element(&self, element: String) -> Self {
        Self {
            announce: self
                .announce
                .iter()
                .map(|pv| pv.with_path_element(element.clone()))
                .collect(),
            withdraw: self
                .withdraw
                .iter()
                .map(|pv| pv.with_path_element(element.clone()))
                .collect(),
        }
    }

    pub fn break_loops(&self, router_id: &str) -> Self {
        Self {
            announce: self
                .announce
                .iter()
                .filter(|pv| !pv.path.iter().any(|id| id == router_id))
                .cloned()
                .collect(),
            withdraw: self.withdraw.clone(),
        }
    }
}

/// The route key and underlay group that DDM peers exchange for a multicast
/// subscription.
#[derive(
    Debug, Copy, Clone, PartialEq, Eq, Hash, Deserialize, Serialize, JsonSchema,
)]
pub struct MulticastDestination {
    /// The multicast route key: `(S,G)` (with a source) or `(*,G)` without one.
    pub key: MulticastRouteKey,

    /// The underlay multicast group address that the overlay group maps to
    /// (1:1).
    pub underlay_group: UnderlayMulticastIpv6,
}

/// A multicast group subscription announcement that propagates through DDM.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize, JsonSchema,
)]
pub struct MulticastPathVector {
    /// The subscribed multicast group and its underlay group.
    pub destination: MulticastDestination,

    /// The router IDs on the path to the current router, ordered outward from
    /// the subscriber's router (which is first in the list).
    pub path: Vec<String>,
}

impl MulticastPathVector {
    /// Append a router ID to this path vector.
    pub fn with_path_element(&self, element: String) -> Self {
        let mut path = self.path.clone();
        path.push(element);
        Self {
            destination: self.destination,
            path,
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    // Write out the JSON schema for the DDMv3 protocol to a file for
    // validation. This should not change once a release advertises version 3.
    #[test]
    fn test_ddm_v3_protocol() {
        #[derive(JsonSchema)]
        #[allow(dead_code)]
        struct Protocol {
            update: Update,
            pull_response: PullResponse,
        }

        let schema = schemars::schema_for!(Protocol);
        expectorate::assert_contents(
            "tests/output/ddm_v3_protocol.json",
            &serde_json::to_string_pretty(&schema).unwrap(),
        );
    }

    fn mcast_destination(
        overlay: &str,
        underlay: &str,
    ) -> MulticastDestination {
        sourced_destination(overlay, underlay, None)
    }

    fn sourced_destination(
        overlay: &str,
        underlay: &str,
        source: Option<&str>,
    ) -> MulticastDestination {
        let key = MulticastRouteKey::new(
            source.map(|s| s.parse().unwrap()),
            overlay.parse().unwrap(),
        )
        .unwrap();
        MulticastDestination {
            key,
            underlay_group: underlay.parse().unwrap(),
        }
    }

    fn multicast_update() -> MulticastUpdate {
        let pv = MulticastPathVector {
            destination: mcast_destination("233.252.0.1", "ff04::1"),
            path: vec!["router-1".into()],
        };
        MulticastUpdate::announce([pv].into_iter().collect())
    }

    fn underlay_update() -> UnderlayUpdate {
        let pv = PathVector {
            destination: "fd00::/64".parse().unwrap(),
            path: vec!["router-1".into()],
        };
        UnderlayUpdate::announce([pv].into_iter().collect())
    }

    fn tunnel_update() -> TunnelUpdate {
        let origin = TunnelOrigin {
            overlay_prefix: "10.0.0.0/24".parse().unwrap(),
            boundary_addr: Ipv6Addr::LOCALHOST,
            vni: 77,
            metric: 0,
        };
        TunnelUpdate::announce([origin].into_iter().collect())
    }

    // A router advertising version 2 still transmits version 3 to us, using
    // v3 types without a multicast field. Its updates keep their underlay and
    // tunnel fields intact, defaulting the missing multicast field to None.
    #[test]
    fn update_without_multicast_deserializes() {
        let json = serde_json::json!({
            "underlay": underlay_update(),
            "tunnel": tunnel_update(),
        });
        let update: Update = serde_json::from_value(json).unwrap();
        assert!(update.underlay.is_some());
        assert!(update.tunnel.is_some());
        assert!(update.multicast.is_none());
    }

    #[test]
    fn pull_response_without_multicast_deserializes() {
        let json = serde_json::json!({
            "underlay": underlay_update().announce,
            "tunnel": tunnel_update().announce,
        });
        let pr: PullResponse = serde_json::from_value(json).unwrap();
        assert_eq!(pr.underlay, Some(underlay_update().announce));
        assert_eq!(pr.tunnel, Some(tunnel_update().announce));
        assert!(pr.multicast.is_none());
    }

    // An update containing all three fields must keep its underlay and
    // tunnel fields intact when being downconverted for v2 peers, while the
    // multicast field (which has no v2 wire form) is dropped.
    #[test]
    fn update_downconverts_to_v2() {
        let update = Update {
            underlay: Some(underlay_update()),
            tunnel: Some(tunnel_update()),
            multicast: Some(multicast_update()),
        };

        let v2 = crate::v2::Update::from(update);
        assert_eq!(
            v2.underlay.unwrap().announce,
            crate::v2::UnderlayUpdate::from(underlay_update()).announce,
        );
        assert_eq!(
            v2.tunnel.unwrap().announce,
            crate::v2::TunnelUpdate::from(tunnel_update()).announce,
        );
    }

    #[test]
    fn decoder_without_multicast_ignores_the_field() {
        #[derive(Deserialize)]
        struct UpdateWithoutMulticast {
            underlay: Option<UnderlayUpdate>,
            tunnel: Option<TunnelUpdate>,
        }
        #[derive(Deserialize)]
        struct PullResponseWithoutMulticast {
            underlay: Option<HashSet<PathVector>>,
            tunnel: Option<HashSet<TunnelOrigin>>,
        }

        let update = Update {
            underlay: Some(underlay_update()),
            tunnel: Some(tunnel_update()),
            multicast: Some(multicast_update()),
        };
        let old: UpdateWithoutMulticast =
            serde_json::from_str(&serde_json::to_string(&update).unwrap())
                .unwrap();
        assert_eq!(old.underlay.unwrap().announce, underlay_update().announce);
        assert_eq!(old.tunnel.unwrap().announce, tunnel_update().announce);

        let pr = PullResponse {
            underlay: Some(underlay_update().announce),
            tunnel: Some(tunnel_update().announce),
            multicast: Some(multicast_update().announce),
        };
        let old: PullResponseWithoutMulticast =
            serde_json::from_str(&serde_json::to_string(&pr).unwrap()).unwrap();
        assert_eq!(old.underlay, pr.underlay);
        assert_eq!(old.tunnel, pr.tunnel);
    }

    #[test]
    fn pull_response_converts_to_and_from_v2() {
        let pr = PullResponse {
            underlay: Some(underlay_update().announce),
            tunnel: Some(tunnel_update().announce),
            multicast: Some(multicast_update().announce),
        };
        let v2 = crate::v2::PullResponse::from(pr.clone());
        let up = PullResponse::from(v2);
        assert_eq!(up.underlay, pr.underlay);
        assert_eq!(up.tunnel, pr.tunnel);
        assert!(up.multicast.is_none());
    }

    #[test]
    fn v2_update_upconverts_without_multicast() {
        let update = Update {
            underlay: Some(underlay_update()),
            tunnel: Some(tunnel_update()),
            multicast: None,
        };
        let v2 = crate::v2::Update::from(update.clone());
        let up = Update::from(v2);
        assert_eq!(
            up.underlay.unwrap().announce,
            update.underlay.unwrap().announce,
        );
        assert_eq!(
            up.tunnel.unwrap().announce,
            update.tunnel.unwrap().announce
        );
        assert!(up.multicast.is_none());
    }

    #[test]
    fn withdrawals_only_remove_empty_sections() {
        let withdraw_pv = MulticastPathVector {
            destination: mcast_destination("233.252.0.2", "ff04::2"),
            path: vec![],
        };
        let underlay_withdraw = PathVector {
            destination: "fd00:1::/64".parse().unwrap(),
            path: vec!["router-1".into()],
        };

        for withdraw in [HashSet::new(), HashSet::from([withdraw_pv])] {
            let update = Update {
                underlay: Some(UnderlayUpdate {
                    withdraw: HashSet::from([underlay_withdraw.clone()]),
                    ..underlay_update()
                }),
                tunnel: Some(tunnel_update()),
                multicast: Some(MulticastUpdate {
                    withdraw: withdraw.clone(),
                    ..multicast_update()
                }),
            };

            let stripped = update.withdrawals_only();
            let underlay = stripped.underlay.unwrap();
            assert!(underlay.announce.is_empty());
            assert_eq!(
                underlay.withdraw,
                HashSet::from([underlay_withdraw.clone()])
            );
            assert!(stripped.tunnel.is_none());
            if withdraw.is_empty() {
                assert!(stripped.multicast.is_none());
            } else {
                let multicast = stripped.multicast.unwrap();
                assert!(multicast.announce.is_empty());
                assert_eq!(multicast.withdraw, withdraw);
            }
        }
    }

    #[test]
    fn announcement_only_update_has_no_withdrawals() {
        let update = Update {
            underlay: Some(underlay_update()),
            tunnel: Some(tunnel_update()),
            multicast: Some(multicast_update()),
        };
        assert!(update.withdrawals_only().is_empty());
    }

    #[test]
    fn break_loops_drops_looped_announcements() {
        let clean = MulticastPathVector {
            destination: mcast_destination("233.252.0.1", "ff04::1"),
            path: vec!["router-1".into(), "router-2".into()],
        };
        let looped = MulticastPathVector {
            destination: mcast_destination("233.252.0.2", "ff04::2"),
            path: vec!["router-1".into(), "local".into()],
        };
        let withdrawn = MulticastPathVector {
            destination: mcast_destination("233.252.0.3", "ff04::3"),
            path: vec!["local".into()],
        };
        let update = MulticastUpdate {
            announce: HashSet::from([clean.clone(), looped]),
            withdraw: HashSet::from([withdrawn.clone()]),
        };

        let sans_loops = update.break_loops("local");
        assert_eq!(sans_loops.announce, HashSet::from([clean]));
        assert_eq!(sans_loops.withdraw, HashSet::from([withdrawn]));
    }

    #[test]
    fn multicast_destination_encoding() {
        let asm = mcast_destination("233.252.0.1", "ff04::1");
        assert_eq!(
            serde_json::to_value(asm).unwrap(),
            serde_json::json!({
                "key": {"v4": {"group": "233.252.0.1"}},
                "underlay_group": "ff04::1",
            }),
        );

        let ssm =
            sourced_destination("ff3e::8000:1", "ff04::2", Some("fd00::1"));
        assert_eq!(
            serde_json::to_value(ssm).unwrap(),
            serde_json::json!({
                "key": {"v6": {"group": "ff3e::8000:1", "source": "fd00::1"}},
                "underlay_group": "ff04::2",
            }),
        );
    }

    #[test]
    fn multicast_destination_decoding() {
        let destinations = [
            mcast_destination("233.252.0.1", "ff04::1"),
            sourced_destination("ff3e::8000:1", "ff04::2", Some("fd00::1")),
            sourced_destination("232.1.1.1", "ff04::3", Some("10.0.0.1")),
            sourced_destination("233.252.0.1", "ff04::4", Some("192.168.1.1")),
        ];

        for destination in destinations {
            let json = serde_json::to_value(destination).unwrap();
            let back: MulticastDestination =
                serde_json::from_value(json).unwrap();
            assert_eq!(back, destination);
        }
    }

    fn destination_json(
        overlay: &str,
        underlay: &str,
        source: Option<&str>,
    ) -> serde_json::Value {
        let family = if overlay.contains(':') { "v6" } else { "v4" };
        serde_json::json!({
            "key": {family: {"group": overlay, "source": source}},
            "underlay_group": underlay,
        })
    }

    #[test]
    fn multicast_destination_acceptance_contract() {
        let accept = [
            // IPv4 ASM group w/o a source.
            destination_json("233.252.0.1", "ff04::1", None),
            // IPv4 SSM group w/ a source.
            destination_json("232.1.1.1", "ff04::1", Some("10.0.0.1")),
            // IPv6 SSM group w/ a source.
            destination_json("ff3e::8000:1", "ff04::1", Some("fd00::1")),
            // Underlay: low end of ff04::/64.
            destination_json("233.252.0.1", "ff04::", None),
            // Underlay: high end of ff04::/64.
            destination_json("233.252.0.1", "ff04::ffff:ffff:ffff:ffff", None),
            // ASM may carry a source. RFC 1918 sources are allowed.
            destination_json("233.252.0.1", "ff04::1", Some("192.168.1.1")),
            // Shared address space (RFC 6598) source.
            destination_json("233.252.0.1", "ff04::1", Some("100.64.0.1")),
            // Last unicast IPv4 address below 224/4.
            destination_json("233.252.0.1", "ff04::1", Some("223.255.255.255")),
            // IPv6 ULA source on an ASM group.
            destination_json("ff0e::1", "ff04::1", Some("fd00::1")),
            // IPv6 documentation-prefix source.
            destination_json("ff0e::1", "ff04::1", Some("2001:db8::1")),
            // Just below 232/8: ASM and no source needed.
            destination_json("231.255.255.255", "ff04::1", None),
            // Just above 232/8: ASM and no source needed.
            destination_json("233.0.0.1", "ff04::1", None),
            // Top of 232/8 is SSM w/ a source.
            destination_json("232.255.255.255", "ff04::1", Some("10.0.0.1")),
            // ffbx::/32 (X flag set) is SSM w/ a source.
            destination_json("ffbe::8000:1", "ff04::1", Some("fd00::1")),
            // The rsvd/RIID nibble is ignored for SSM, w/ a source.
            destination_json("ff3e:100::8000:1", "ff04::1", Some("fd00::1")),
            // source is optional on the wire.
            serde_json::json!({
                "key": {"v4": {"group": "233.252.0.1"}},
                "underlay_group": "ff04::1",
            }),
        ];

        for json in accept {
            assert!(
                serde_json::from_value::<MulticastDestination>(json.clone())
                    .is_ok(),
                "v3 must accept {json}",
            );
        }

        let reject = [
            // Overlay group is IPv4 unicast.
            destination_json("10.0.0.1", "ff04::1", None),
            // Overlay group is IPv6 unicast.
            destination_json("fd00::1", "ff04::1", None),
            // 224.0.0.0 is the reserved base address (RFC 1112 §4).
            destination_json("224.0.0.0", "ff04::1", None),
            destination_json("224.0.0.1", "ff04::1", None),
            // 232.0.0.0 is the SSM null address (even w/ a source).
            destination_json("232.0.0.0", "ff04::1", Some("10.0.0.1")),
            // Underlay outside ff04::/64 (global scope).
            destination_json("233.252.0.1", "ff0e::1", None),
            // Underlay just past the end of ff04::/64.
            destination_json("233.252.0.1", "ff04:0:0:1::1", None),
            // Underlay is unicast.
            destination_json("233.252.0.1", "fd00::1", None),
            // IPv4 SSM group w/o a source.
            destination_json("232.1.1.1", "ff04::1", None),
            // IPv6 SSM group w/o a source.
            destination_json("ff3e::8000:1", "ff04::1", None),
            // Top of 232/8 w/o a source.
            destination_json("232.255.255.255", "ff04::1", None),
            // ffbx::/32 SSM w/o a source.
            destination_json("ffbe::8000:1", "ff04::1", None),
            // SSM w/ the rsvd/RIID nibble set, w/o a source.
            destination_json("ff3e:100::8000:1", "ff04::1", None),
            // IPv6 multicast source.
            destination_json("233.252.0.1", "ff04::1", Some("ff0e::1")),
            // IPv4 multicast source.
            destination_json("233.252.0.1", "ff04::1", Some("224.0.0.1")),
            // IPv6 multicast source on an IPv6 group.
            destination_json("ff0e::1", "ff04::1", Some("ff0e::2")),
            // IPv6 source on an IPv4 group.
            destination_json("233.252.0.1", "ff04::1", Some("fd00::1")),
            // IPv4 source on an IPv6 group.
            destination_json("ff0e::1", "ff04::1", Some("10.0.0.1")),
            // Unspecified IPv4 source.
            destination_json("233.252.0.1", "ff04::1", Some("0.0.0.0")),
            // Loopback IPv4 source.
            destination_json("233.252.0.1", "ff04::1", Some("127.0.0.1")),
            // Limited broadcast source.
            destination_json("233.252.0.1", "ff04::1", Some("255.255.255.255")),
            // Link-local IPv4 source.
            destination_json("233.252.0.1", "ff04::1", Some("169.254.1.1")),
            // 0.0.0.0/8 ("this network", RFC 1122) source.
            destination_json("233.252.0.1", "ff04::1", Some("0.1.2.3")),
            // Class E (240.0.0.0/4) source.
            destination_json("233.252.0.1", "ff04::1", Some("240.0.0.1")),
            // Unspecified IPv6 source.
            destination_json("ff0e::1", "ff04::1", Some("::")),
            // Loopback IPv6 source.
            destination_json("ff0e::1", "ff04::1", Some("::1")),
            // Link-local IPv6 source.
            destination_json("ff0e::1", "ff04::1", Some("fe80::1")),
            // IPv4-mapped IPv6 source.
            destination_json("ff0e::1", "ff04::1", Some("::ffff:10.0.0.1")),
            // IPv4-compatible IPv6 source.
            destination_json("ff0e::1", "ff04::1", Some("::10.0.0.1")),
            // Missing route key.
            serde_json::json!({
                "underlay_group": "ff04::1",
            }),
            // Missing underlay group.
            serde_json::json!({
                "key": {"v4": {"group": "233.252.0.1"}},
            }),
            // v4 tag on an IPv6 group.
            serde_json::json!({
                "key": {"v4": {"group": "ff0e::1"}},
                "underlay_group": "ff04::1",
            }),
            // v6 tag on an IPv4 group.
            serde_json::json!({
                "key": {"v6": {"group": "233.252.0.1"}},
                "underlay_group": "ff04::1",
            }),
        ];

        for json in reject {
            assert!(
                serde_json::from_value::<MulticastDestination>(json.clone())
                    .is_err(),
                "v3 must reject {json}",
            );
        }
    }

    #[test]
    fn multicast_destination_group_contract() {
        let decodes = |group: &str, source: Option<&str>| {
            serde_json::from_value::<MulticastDestination>(destination_json(
                group, "ff04::1", source,
            ))
            .is_ok()
        };

        for group in [
            // Realm-local scope.
            "ff03::1",
            // Site-local scope.
            "ff05::1",
            // Unassigned scope 6.
            "ff06::1",
            // Unassigned scope 7.
            "ff07::1",
            // Organization-local scope.
            "ff08::1",
            // Unassigned scope 9.
            "ff09::1",
            // Unassigned scope d.
            "ff0d::1",
            // Global scope.
            "ff0e::1",
            // Reserved scope f is not rejected.
            "ff0f::1",
            // Admin-local scope just past the ff04::/64 underlay subnet.
            "ff04:0:0:1::1",
            // Admin-local scope outside ff04::/64 in the second segment.
            "ff04:1::1",
            // Admin-local scope outside ff04::/64 in the fourth segment.
            "ff04::1:0:0:0:1",
            // Transient admin-local. The underlay subnet only covers flags=0.
            "ff14::1",
            // A transient base address isn't the reserved ff0x::.
            "ff1e::",
            // Embedded RP w/ a /64 prefix.
            "ff7e:140:2001:db8::1",
            // Embedded RP w/ a /32 prefix.
            "ff7e:120:2001:db8::1",
            // Embedded RP w/ the rsvd nibble set, which is ignored.
            "ff7e:f140:2001:db8:beef:feed:0:1234",
            // Embedded RP w/ every prefix segment nonzero.
            "ff7e:140:2001:db8:beef:feed:0:1234",
        ] {
            assert!(decodes(group, None), "v3 must accept ASM {group}");
        }

        for group in [
            // Lowest nonzero SSM group ID.
            "ff3e::1",
            // Low SSM group ID.
            "ff3e::1234",
            // Last group ID below the null group ID.
            "ff3e::3fff:ffff",
            // Just above the null group ID ff3x::4000:0.
            "ff3e::4000:1",
            // Last group ID below the host-allocated block.
            "ff3e::7fff:ffff",
            // Start of the host-allocated block.
            "ff3e::8000:0",
            // Highest SSM group ID.
            "ff3e::ffff:ffff",
            // Site-local SSM scope.
            "ff35::4000:1",
            // SSM w/ a nonzero fourth segment.
            "ff3e:0:0:1::8000:1",
            // SSM w/ a nonzero third segment.
            "ff3e:0:1234::f000:1",
            // SSM w/ the ff2/rsvd nibbles set, which are ignored.
            "ff3e:f000:1234::1",
            // Null group ID, but a nonzero prefix makes it a different group.
            "ff3e:0:1234::4000:0",
        ] {
            assert!(
                decodes(group, Some("fd00::1")),
                "v3 must accept SSM {group}",
            );
        }

        for (group, source) in [
            // Reserved scope 0.
            ("ff00::1", None),
            // Interface-local scope.
            ("ff01::1", None),
            // Link-local scope.
            ("ff02::1", None),
            // Interface-local scope w/ the T flag. Scope is checked
            // separately.
            ("ff11::1", None),
            // Link-local SSM, even w/ a source.
            ("ff32::4000:1", Some("fd00::1")),
            // Reserved base address, realm-local.
            ("ff03::", None),
            // Reserved base address, site-local.
            ("ff05::", None),
            // Reserved base address, global.
            ("ff0e::", None),
            // Reserved base address, scope f.
            ("ff0f::", None),
            // Underlay subnet, low end.
            ("ff04::", None),
            // Underlay subnet.
            ("ff04::1", None),
            // Underlay subnet, high end.
            ("ff04::ffff:ffff:ffff:ffff", None),
            // P flag w/o T (RFC 7371 §4.1.1).
            ("ff2e::1", None),
            // P flag w/o T, w/ a prefix.
            ("ff2e:20:2001:db8::1", None),
            // SSM null group ID ff3x::4000:0, even w/ a source.
            ("ff3e::4000:0", Some("fd00::1")),
            // SSM null group ID w/ the ff2/rsvd nibbles set.
            ("ff3e:f000::4000:0", Some("fd00::1")),
            // Embedded RP (R flag) w/o P.
            ("ff5e:140:2001:db8::1", None),
            // Embedded RP w/o T.
            ("ff6e:140:2001:db8::1", None),
            // Embedded RP w/ a zero prefix length.
            ("ff7e:100:2001:db8::1", None),
            // Embedded RP w/ a prefix length over 64.
            ("ff7e:180:2001:db8::1", None),
            // Embedded RP w/ a zero RP interface ID.
            ("ff7e:40:2001:db8::1", None),
            // Embedded RP whose derived address is in ::/16.
            ("ff7e:140::1", None),
            // Embedded RP whose derived address is link-local.
            ("ff7e:140:fe80::1", None),
            // Embedded RP whose derived address is multicast.
            ("ff7e:140:ff00::1", None),
        ] {
            assert!(!decodes(group, source), "v3 must reject {group}");
        }
    }
}
