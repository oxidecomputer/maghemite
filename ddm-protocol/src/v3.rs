// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! DDM protocol version 3.
//!
//! The original v3 definitions of [`Update`] and [`PullResponse`] predate
//! multicast. The `multicast` field is optional and we can decode those
//! messages. Older v3 decoders ignore the field completely.
//!
//! DDM peers negotiate a protocol version during discovery, so further
//! changes to the wire format require a new version. Retain these types
//! while DDMv3 clients or servers are in use.
//!
//! The multicast wire types (see [RFD 488]) use validated types from
//! Dendrite (`dpd-types-versions`) and the mgd API (`mg-api-types-versions`).
//! The checks run during deserialization and are part of the v3 contract.
//! Changing those rules requires a new protocol version.
//!
//! [RFD 488]: https://rfd.shared.oxide.computer/rfd/488

use std::{collections::HashSet, hash::Hash, net::Ipv6Addr};

use dpd_types_versions::v8::mcast::UnderlayMulticastIpv6;
use mg_api_types_versions::v15::mrib::MulticastRouteKey;
use oxnet::{IpNet, Ipv6Net};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, Default)]
pub struct Update {
    pub underlay: Option<UnderlayUpdate>,
    pub tunnel: Option<TunnelUpdate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub multicast: Option<MulticastUpdate>,
}

impl Update {
    /// Build an update that announces every route in the pull response.
    pub fn announce(pr: PullResponse) -> Self {
        Self {
            underlay: pr.underlay.map(UnderlayUpdate::announce),
            tunnel: pr.tunnel.map(TunnelUpdate::announce),
            multicast: pr.multicast.map(MulticastUpdate::announce),
        }
    }

    /// Fold `other` into this update. A later announce of an entry cancels
    /// an earlier withdraw of it, and the reverse.
    pub fn merge(&mut self, other: Update) {
        let Self {
            underlay,
            tunnel,
            multicast,
        } = other;
        if let Some(u) = underlay {
            self.underlay.get_or_insert_default().merge(u);
        }
        if let Some(t) = tunnel {
            self.tunnel.get_or_insert_default().merge(t);
        }
        if let Some(m) = multicast {
            self.multicast.get_or_insert_default().merge(m);
        }
    }

    /// True if every section is absent or empty.
    pub fn is_empty(&self) -> bool {
        // Check each route class explicitly so the compiler flags new ones.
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
    /// Fold `other` into this update. A later announce of an entry cancels
    /// an earlier withdraw of it, and the reverse.
    pub fn merge(&mut self, other: Self) {
        for x in other.announce {
            self.withdraw.remove(&x);
            self.announce.insert(x);
        }
        for x in other.withdraw {
            self.announce.remove(&x);
            self.withdraw.insert(x);
        }
    }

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
    /// Fold `other` into this update. A later announce of an entry cancels
    /// an earlier withdraw of it, and the reverse.
    pub fn merge(&mut self, other: Self) {
        for x in other.announce {
            self.withdraw.remove(&x);
            self.announce.insert(x);
        }
        for x in other.withdraw {
            self.announce.remove(&x);
            self.withdraw.insert(x);
        }
    }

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
            withdraw: self
                .withdraw
                .iter()
                .filter(|x| !x.path.contains(hostname))
                .cloned()
                .collect(),
        }
    }
}

impl Update {
    /// Split an update into two.
    ///
    /// - Underlay + any other section splits to `Some((underlay, rest))`
    /// - Tunnel + multicast splits to `Some((tunnel, multicast))`
    /// - Just underlay splits with `UnderlayUpdate::split`
    /// - Just tunnel splits with `TunnelUpdate::split`
    /// - Just multicast splits with `MulticastUpdate::split`
    /// - An update without sections returns `None`, as does a single
    ///   section with at most one entry
    pub fn split(self) -> Option<(Self, Self)> {
        match self {
            Self {
                underlay: Some(u),
                tunnel: None,
                multicast: None,
            } => u.split().map(|(a, b)| (a.into(), b.into())),
            Self {
                underlay: None,
                tunnel: Some(t),
                multicast: None,
            } => t.split().map(|(a, b)| (a.into(), b.into())),
            Self {
                underlay: None,
                tunnel: None,
                multicast: Some(m),
            } => m.split().map(|(a, b)| (a.into(), b.into())),
            Self {
                underlay: None,
                tunnel: None,
                multicast: None,
            } => None,
            Self {
                underlay: Some(u),
                tunnel,
                multicast,
            } => Some((
                u.into(),
                Self {
                    underlay: None,
                    tunnel,
                    multicast,
                },
            )),
            Self {
                underlay: None,
                tunnel: Some(t),
                multicast: Some(m),
            } => Some((t.into(), m.into())),
        }
    }
}

impl UnderlayUpdate {
    /// Split an underlay update into two.
    ///
    /// An update that contains both announcements and withdraws must first be
    /// split into a (announce, withdraw) split. Otherwise we could risk
    /// splitting announcements and withdraws across updates in a way that
    /// creates unexpected intermediate states at the receiver by perturbing
    /// source update order.
    pub fn split(self) -> Option<(Self, Self)> {
        let Self { announce, withdraw } = self;
        match (announce.len(), withdraw.len()) {
            // Updates with only one element cannot be split. We must return
            // None in this case so that recursive functions perform the split
            // do not recurse infinitely.
            (0, 0 | 1) | (1, 0) => None,
            (0, _) => {
                let (a, b) = halve(withdraw);
                Some((Self::withdraw(a), Self::withdraw(b)))
            }
            (_, 0) => {
                let (a, b) = halve(announce);
                Some((Self::announce(a), Self::announce(b)))
            }
            _ => Some((Self::announce(announce), Self::withdraw(withdraw))),
        }
    }
}

impl TunnelUpdate {
    /// Split a tunnel update into two.
    ///
    /// An update that contains both announcements and withdraws must first be
    /// split into a (announce, withdraw) split. Otherwise we could risk
    /// splitting announcements and withdraws across updates in a way that
    /// creates unexpected intermediate states at the receiver by perturbing
    /// source update order.
    pub fn split(self) -> Option<(Self, Self)> {
        let Self { announce, withdraw } = self;
        match (announce.len(), withdraw.len()) {
            // Updates with only one element cannot be split. We must return
            // None in this case so that recursive functions perform the split
            // do not recurse infinitely.
            (0, 0 | 1) | (1, 0) => None,
            (0, _) => {
                let (a, b) = halve(withdraw);
                Some((Self::withdraw(a), Self::withdraw(b)))
            }
            (_, 0) => {
                let (a, b) = halve(announce);
                Some((Self::announce(a), Self::announce(b)))
            }
            _ => Some((Self::announce(announce), Self::withdraw(withdraw))),
        }
    }
}

impl MulticastUpdate {
    /// Split a multicast update into two, similar to
    /// [`UnderlayUpdate::split`].
    pub fn split(self) -> Option<(Self, Self)> {
        let Self { announce, withdraw } = self;
        match (announce.len(), withdraw.len()) {
            // An update with at most one entry is atomic. `send_update` sends
            // it in its entirety.
            (0, 0 | 1) | (1, 0) => None,
            (0, _) => {
                let (a, b) = halve(withdraw);
                Some((Self::withdraw(a), Self::withdraw(b)))
            }
            (_, 0) => {
                let (a, b) = halve(announce);
                Some((Self::announce(a), Self::announce(b)))
            }
            // Announcements go out first. When a destination is in both sets,
            // the withdrawal lands last and wins, as it does in `merge`.
            _ => Some((Self::announce(announce), Self::withdraw(withdraw))),
        }
    }
}

fn halve<T: Eq + Hash>(set: HashSet<T>) -> (HashSet<T>, HashSet<T>) {
    let n = set.len() / 2;
    let mut it = set.into_iter();
    (it.by_ref().take(n).collect(), it.collect())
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
/// Each entry is a `MulticastPathVector` containing the subscribed group and a
/// path. Announcements use this path for loop detection. A withdrawal removes
/// the sender's route for the destination and has an empty path.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, Default)]
pub struct MulticastUpdate {
    pub announce: HashSet<MulticastPathVector>,
    pub withdraw: HashSet<MulticastPathVector>,
}

impl MulticastUpdate {
    /// Match entries by destination, enabling a withdrawal to replace an
    /// announcement with a different path. If `other` has both a withdrawal
    /// and an announcement for a destination, we retain just the withdrawal.
    fn merge(&mut self, other: Self) {
        let withdrawn_dsts: HashSet<_> =
            other.withdraw.iter().map(|pv| pv.destination).collect();
        let updated_dsts: HashSet<_> = other
            .announce
            .iter()
            .map(|pv| pv.destination)
            .chain(withdrawn_dsts.iter().copied())
            .collect();
        self.announce
            .retain(|pv| !updated_dsts.contains(&pv.destination));
        self.withdraw
            .retain(|pv| !updated_dsts.contains(&pv.destination));
        self.announce.extend(
            other
                .announce
                .into_iter()
                .filter(|pv| !withdrawn_dsts.contains(&pv.destination)),
        );
        self.withdraw.extend(other.withdraw);
    }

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

    /// The transit router IDs on the path to the current router, ordered
    /// outward from the origin. Only transit routers can add themselves to the
    /// path. A server's own announcement contains an empty path.
    pub path: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    // Write out the JSON schema for the DDMv3 protocol to a file for
    // validation. This should not change.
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

    // When we added `/v3/push` and `/v3/pull`, ddmd still advertised v2.
    // The original v3 updates and pull responses contained underlay and
    // tunnel routes.
    #[test]
    fn update_without_multicast_round_trip() {
        let json = serde_json::json!({
            "underlay": underlay_update(),
            "tunnel": tunnel_update(),
        });
        let update: Update = serde_json::from_value(json.clone()).unwrap();
        assert!(update.multicast.is_none());
        assert_eq!(serde_json::to_value(update).unwrap(), json);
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

    // Conversion to v2 preserves the underlay and tunnel sections of a
    // mixed update.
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
        let dsts = [
            mcast_destination("233.252.0.1", "ff04::1"),
            sourced_destination("ff3e::8000:1", "ff04::2", Some("fd00::1")),
            sourced_destination("232.1.1.1", "ff04::3", Some("10.0.0.1")),
            sourced_destination("233.252.0.1", "ff04::4", Some("192.168.1.1")),
        ];

        for dst in dsts {
            let json = serde_json::to_value(dst).unwrap();
            let back: MulticastDestination =
                serde_json::from_value(json).unwrap();
            assert_eq!(back, dst);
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
            // 224.0.0.1 is the all-hosts group (RFC 1112 §4).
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

    fn path_vector(i: usize) -> PathVector {
        PathVector {
            destination: format!("fd00:{}::/64", i + 1).parse().unwrap(),
            path: vec!["server0".to_string()],
        }
    }

    fn tunnel_origin(i: usize) -> TunnelOrigin {
        TunnelOrigin {
            overlay_prefix: format!("10.{i}.0.0/24").parse().unwrap(),
            boundary_addr: "fd00:a::1".parse().unwrap(),
            vni: 99,
            metric: 100,
        }
    }

    fn multicast_vector(i: usize, path: Vec<String>) -> MulticastPathVector {
        MulticastPathVector {
            destination: mcast_destination(
                &format!("233.252.0.{}", i + 1),
                &format!("ff04::{:x}", i + 1),
            ),
            path,
        }
    }

    /// An update that announces or withdraws entry `i` in all three sections.
    fn change(i: usize, announce: bool) -> Update {
        let pv = HashSet::from([path_vector(i)]);
        let origin = HashSet::from([tunnel_origin(i)]);
        if announce {
            Update {
                underlay: Some(UnderlayUpdate::announce(pv)),
                tunnel: Some(TunnelUpdate::announce(origin)),
                multicast: Some(MulticastUpdate::announce(HashSet::from([
                    multicast_vector(i, vec!["transit0".into()]),
                ]))),
            }
        } else {
            Update {
                underlay: Some(UnderlayUpdate::withdraw(pv)),
                tunnel: Some(TunnelUpdate::withdraw(origin)),
                multicast: Some(MulticastUpdate::withdraw(HashSet::from([
                    multicast_vector(i, Vec::new()),
                ]))),
            }
        }
    }

    #[test]
    fn test_merge_announce_withdraw_announce_announces() {
        let mut pending = Update::default();
        pending.merge(change(0, true));
        pending.merge(change(0, false));
        pending.merge(change(0, true));

        let underlay = pending.underlay.unwrap();
        assert_eq!(underlay.announce, HashSet::from([path_vector(0)]));
        assert!(underlay.withdraw.is_empty());
        let tunnel = pending.tunnel.unwrap();
        assert_eq!(tunnel.announce, HashSet::from([tunnel_origin(0)]));
        assert!(tunnel.withdraw.is_empty());
    }

    #[test]
    fn test_merge_replaces_multicast_path_then_withdraws() {
        let mut pending = Update::default();
        pending.merge(change(0, true));

        let replacement =
            HashSet::from([multicast_vector(0, vec!["transit1".into()])]);
        pending.merge(MulticastUpdate::announce(replacement.clone()).into());
        let multicast = pending.multicast.as_ref().unwrap();
        assert_eq!(multicast.announce, replacement);
        assert!(multicast.withdraw.is_empty());

        let mut withdrawal = change(0, false);
        withdrawal.multicast.as_mut().unwrap().announce = replacement;
        pending.merge(withdrawal);

        let underlay = pending.underlay.unwrap();
        assert!(underlay.announce.is_empty());
        assert_eq!(underlay.withdraw, HashSet::from([path_vector(0)]));
        let tunnel = pending.tunnel.unwrap();
        assert!(tunnel.announce.is_empty());
        assert_eq!(tunnel.withdraw, HashSet::from([tunnel_origin(0)]));
        let multicast = pending.multicast.unwrap();
        assert!(multicast.announce.is_empty());
        assert_eq!(
            multicast.withdraw,
            HashSet::from([multicast_vector(0, Vec::new())])
        );
    }

    const ENTRIES: usize = 3;

    proptest::proptest! {
        /// Merging any sequence of announcements and withdrawals leaves each
        /// entry announced or withdrawn according to its most recent change,
        /// and never both.
        #[test]
        fn prop_merge_keeps_most_recent_change(
            changes in proptest::collection::vec(
                (0..ENTRIES, proptest::bool::ANY),
                0..32,
            ),
        ) {
            let mut pending = Update::default();
            let mut most_recent = std::collections::BTreeMap::new();
            for (i, announce) in changes {
                pending.merge(change(i, announce));
                most_recent.insert(i, announce);
            }

            let entries = |announced: bool| {
                most_recent
                    .iter()
                    .filter(move |(_, a)| **a == announced)
                    .map(|(i, _)| *i)
            };
            let underlay = pending.underlay.unwrap_or_default();
            proptest::prop_assert_eq!(
                underlay.announce,
                entries(true).map(path_vector).collect::<HashSet<_>>(),
            );
            proptest::prop_assert_eq!(
                underlay.withdraw,
                entries(false).map(path_vector).collect::<HashSet<_>>(),
            );
            let tunnel = pending.tunnel.unwrap_or_default();
            proptest::prop_assert_eq!(
                tunnel.announce,
                entries(true).map(tunnel_origin).collect::<HashSet<_>>(),
            );
            proptest::prop_assert_eq!(
                tunnel.withdraw,
                entries(false).map(tunnel_origin).collect::<HashSet<_>>(),
            );
            let multicast = pending.multicast.unwrap_or_default();
            proptest::prop_assert_eq!(
                multicast.announce,
                entries(true)
                    .map(|i| multicast_vector(i, vec!["transit0".into()]))
                    .collect::<HashSet<_>>(),
            );
            proptest::prop_assert_eq!(
                multicast.withdraw,
                entries(false)
                    .map(|i| multicast_vector(i, Vec::new()))
                    .collect::<HashSet<_>>(),
            );
        }
    }

    fn split_all(update: Update) -> Vec<Update> {
        match update.clone().split() {
            Some((a, b)) => {
                let mut leaves = split_all(a);
                leaves.extend(split_all(b));
                leaves
            }
            None => vec![update],
        }
    }

    #[test]
    fn test_split_atomic() {
        let pv = || HashSet::from([path_vector(0)]);
        let origin = || HashSet::from([tunnel_origin(0)]);
        assert!(Update::default().split().is_none());
        assert!(UnderlayUpdate::default().split().is_none());
        assert!(TunnelUpdate::default().split().is_none());
        assert!(UnderlayUpdate::announce(pv()).split().is_none());
        assert!(UnderlayUpdate::withdraw(pv()).split().is_none());
        assert!(TunnelUpdate::announce(origin()).split().is_none());
        assert!(TunnelUpdate::withdraw(origin()).split().is_none());
        assert!(
            Update::from(UnderlayUpdate::announce(pv()))
                .split()
                .is_none()
        );
        assert!(
            Update::from(TunnelUpdate::withdraw(origin()))
                .split()
                .is_none()
        );
    }

    #[test]
    fn test_split_announce_before_withdraw() {
        let (a, b) = UnderlayUpdate {
            announce: HashSet::from([path_vector(0)]),
            withdraw: HashSet::from([path_vector(1)]),
        }
        .split()
        .unwrap();
        assert_eq!(a.announce, HashSet::from([path_vector(0)]));
        assert!(a.withdraw.is_empty());
        assert!(b.announce.is_empty());
        assert_eq!(b.withdraw, HashSet::from([path_vector(1)]));

        let (a, b) = TunnelUpdate {
            announce: HashSet::from([tunnel_origin(0)]),
            withdraw: HashSet::from([tunnel_origin(1)]),
        }
        .split()
        .unwrap();
        assert_eq!(a.announce, HashSet::from([tunnel_origin(0)]));
        assert!(a.withdraw.is_empty());
        assert!(b.announce.is_empty());
        assert_eq!(b.withdraw, HashSet::from([tunnel_origin(1)]));
    }

    #[test]
    fn test_split_section_order() {
        let (a, rest) = change(0, true).split().unwrap();
        assert!(a.tunnel.is_none());
        assert!(a.multicast.is_none());
        assert_eq!(
            a.underlay.unwrap().announce,
            HashSet::from([path_vector(0)])
        );
        assert!(rest.underlay.is_none());

        let (b, c) = rest.split().unwrap();
        assert!(b.multicast.is_none());
        assert_eq!(
            b.tunnel.unwrap().announce,
            HashSet::from([tunnel_origin(0)])
        );
        assert!(c.tunnel.is_none());
        assert_eq!(
            c.multicast.unwrap().announce,
            HashSet::from([multicast_vector(0, vec!["transit0".into()])])
        );
    }

    proptest::proptest! {
        #[test]
        fn prop_split_all_atomic_ordered_complete(
            underlay in proptest::option::of((
                proptest::collection::hash_set(0..64usize, 0..32),
                proptest::collection::hash_set(0..64usize, 0..32),
            )),
            tunnel in proptest::option::of((
                proptest::collection::hash_set(0..64usize, 0..32),
                proptest::collection::hash_set(0..64usize, 0..32),
            )),
            multicast in proptest::option::of((
                proptest::collection::hash_set(0..64usize, 0..32),
                proptest::collection::hash_set(0..64usize, 0..32),
            )),
        ) {
            let mvec = |i| multicast_vector(i, vec!["transit0".into()]);
            let update = Update {
                underlay: underlay.map(|(a, w)| UnderlayUpdate {
                    announce: a.into_iter().map(path_vector).collect(),
                    withdraw: w.into_iter().map(path_vector).collect(),
                }),
                tunnel: tunnel.map(|(a, w)| TunnelUpdate {
                    announce: a.into_iter().map(tunnel_origin).collect(),
                    withdraw: w.into_iter().map(tunnel_origin).collect(),
                }),
                multicast: multicast.map(|(a, w)| MulticastUpdate {
                    announce: a.into_iter().map(mvec).collect(),
                    withdraw: w.into_iter().map(mvec).collect(),
                }),
            };

            let mut underlay_seq = Vec::new();
            let mut tunnel_seq = Vec::new();
            let mut multicast_seq = Vec::new();
            for leaf in split_all(update.clone()) {
                let sections = usize::from(leaf.underlay.is_some())
                    + usize::from(leaf.tunnel.is_some())
                    + usize::from(leaf.multicast.is_some());
                proptest::prop_assert!(sections <= 1);
                if let Some(u) = leaf.underlay {
                    proptest::prop_assert!(u.announce.len() + u.withdraw.len() <= 1);
                    underlay_seq.extend(u.announce.into_iter().map(|x| (true, x)));
                    underlay_seq.extend(u.withdraw.into_iter().map(|x| (false, x)));
                }
                if let Some(t) = leaf.tunnel {
                    proptest::prop_assert!(t.announce.len() + t.withdraw.len() <= 1);
                    tunnel_seq.extend(t.announce.into_iter().map(|x| (true, x)));
                    tunnel_seq.extend(t.withdraw.into_iter().map(|x| (false, x)));
                }
                if let Some(m) = leaf.multicast {
                    proptest::prop_assert!(m.announce.len() + m.withdraw.len() <= 1);
                    multicast_seq.extend(m.announce.into_iter().map(|x| (true, x)));
                    multicast_seq.extend(m.withdraw.into_iter().map(|x| (false, x)));
                }
            }

            proptest::prop_assert!(underlay_seq.is_sorted_by_key(|(a, _)| !*a));
            proptest::prop_assert!(tunnel_seq.is_sorted_by_key(|(a, _)| !*a));
            proptest::prop_assert!(multicast_seq.is_sorted_by_key(|(a, _)| !*a));

            let underlay = update.underlay.unwrap_or_default();
            let collect = |announced: bool| {
                underlay_seq
                    .iter()
                    .filter(|(a, _)| *a == announced)
                    .map(|(_, x)| x.clone())
                    .collect::<HashSet<_>>()
            };
            proptest::prop_assert_eq!(collect(true), underlay.announce);
            proptest::prop_assert_eq!(collect(false), underlay.withdraw);

            let tunnel = update.tunnel.unwrap_or_default();
            let collect = |announced: bool| {
                tunnel_seq
                    .iter()
                    .filter(|(a, _)| *a == announced)
                    .map(|(_, x)| *x)
                    .collect::<HashSet<_>>()
            };
            proptest::prop_assert_eq!(collect(true), tunnel.announce);
            proptest::prop_assert_eq!(collect(false), tunnel.withdraw);

            let multicast = update.multicast.unwrap_or_default();
            let collect = |announced: bool| {
                multicast_seq
                    .iter()
                    .filter(|(a, _)| *a == announced)
                    .map(|(_, x)| x.clone())
                    .collect::<HashSet<_>>()
            };
            proptest::prop_assert_eq!(collect(true), multicast.announce);
            proptest::prop_assert_eq!(collect(false), multicast.withdraw);
        }
    }
}
