// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ALL TYPES IN THIS FILE ARE FOR DDM PROTOCOL VERSION 3. THEY SHALL NEVER
//! CHANGE. THESE TYPES CAN BE REMOVED WHEN DDMV3 CLIENTS AND SERVERS NO LONGER
//! EXIST BUT THEIR DEFINITIONS SHALL NEVER CHANGE.

use std::{collections::HashSet, hash::Hash, net::Ipv6Addr};

use oxnet::{IpNet, Ipv6Net};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, Default)]
pub struct Update {
    pub underlay: Option<UnderlayUpdate>,
    pub tunnel: Option<TunnelUpdate>,
}

impl Update {
    /// Build an `Update` whose underlay/tunnel halves carry the announcements
    /// from `pr`. Used by [`pull`] to project a pull response back into the
    /// update event stream.
    pub fn announce(pr: PullResponse) -> Self {
        Self {
            underlay: pr.underlay.map(UnderlayUpdate::announce),
            tunnel: pr.tunnel.map(TunnelUpdate::announce),
        }
    }

    /// Fold `other` into this update. A later announce of an entry cancels
    /// an earlier withdraw of it, and the reverse.
    pub fn merge(&mut self, other: Update) {
        let Self { underlay, tunnel } = other;
        if let Some(u) = underlay {
            self.underlay.get_or_insert_default().merge(u);
        }
        if let Some(t) = tunnel {
            self.tunnel.get_or_insert_default().merge(t);
        }
    }

    /// Whether this update announces or withdraws nothing.
    pub fn is_empty(&self) -> bool {
        // compilation barrier. a new route class must be checked here.
        let Self { underlay, tunnel } = self;
        underlay.as_ref().is_none_or(UnderlayUpdate::is_empty)
            && tunnel.as_ref().is_none_or(TunnelUpdate::is_empty)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, Default)]
pub struct PullResponse {
    pub underlay: Option<HashSet<PathVector>>,
    pub tunnel: Option<HashSet<TunnelOrigin>>,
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
    /// - Underlay + tunnel splits to `Some((underlay, tunnel))`
    /// - Just underlay splits with `UnderlayUpdate::split`
    /// - Just tunnel splits with `TunnelUpdate::split`
    /// - An empty update returns `None`
    pub fn split(self) -> Option<(Self, Self)> {
        match self {
            Self {
                underlay: Some(u),
                tunnel: Some(t),
            } => Some((u.into(), t.into())),
            Self {
                underlay: Some(u),
                tunnel: None,
            } => u.split().map(|(a, b)| (a.into(), b.into())),
            Self {
                underlay: None,
                tunnel: Some(t),
            } => t.split().map(|(a, b)| (a.into(), b.into())),
            Self {
                underlay: None,
                tunnel: None,
            } => None,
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
        }
    }
}

impl From<TunnelUpdate> for Update {
    fn from(t: TunnelUpdate) -> Self {
        Update {
            underlay: None,
            tunnel: Some(t),
        }
    }
}

#[cfg(test)]
mod test {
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

    /// An update that announces or withdraws path vector `i` and tunnel
    /// origin `i`.
    fn change(i: usize, announce: bool) -> Update {
        let pv = HashSet::from([path_vector(i)]);
        let origin = HashSet::from([tunnel_origin(i)]);
        if announce {
            Update {
                underlay: Some(UnderlayUpdate::announce(pv)),
                tunnel: Some(TunnelUpdate::announce(origin)),
            }
        } else {
            Update {
                underlay: Some(UnderlayUpdate::withdraw(pv)),
                tunnel: Some(TunnelUpdate::withdraw(origin)),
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
    fn test_merge_announce_withdraw_withdraws() {
        let mut pending = Update::default();
        pending.merge(change(0, true));
        pending.merge(change(0, false));

        let underlay = pending.underlay.unwrap();
        assert!(underlay.announce.is_empty());
        assert_eq!(underlay.withdraw, HashSet::from([path_vector(0)]));
        let tunnel = pending.tunnel.unwrap();
        assert!(tunnel.announce.is_empty());
        assert_eq!(tunnel.withdraw, HashSet::from([tunnel_origin(0)]));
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
    fn test_split_underlay_and_tunnel() {
        let (a, b) = change(0, true).split().unwrap();
        assert!(a.tunnel.is_none());
        assert_eq!(
            a.underlay.unwrap().announce,
            HashSet::from([path_vector(0)])
        );
        assert!(b.underlay.is_none());
        assert_eq!(
            b.tunnel.unwrap().announce,
            HashSet::from([tunnel_origin(0)])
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
        ) {
            let update = Update {
                underlay: underlay.map(|(a, w)| UnderlayUpdate {
                    announce: a.into_iter().map(path_vector).collect(),
                    withdraw: w.into_iter().map(path_vector).collect(),
                }),
                tunnel: tunnel.map(|(a, w)| TunnelUpdate {
                    announce: a.into_iter().map(tunnel_origin).collect(),
                    withdraw: w.into_iter().map(tunnel_origin).collect(),
                }),
            };

            let mut underlay_seq = Vec::new();
            let mut tunnel_seq = Vec::new();
            for leaf in split_all(update.clone()) {
                proptest::prop_assert!(
                    leaf.underlay.is_none() || leaf.tunnel.is_none()
                );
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
            }

            proptest::prop_assert!(underlay_seq.is_sorted_by_key(|(a, _)| !*a));
            proptest::prop_assert!(tunnel_seq.is_sorted_by_key(|(a, _)| !*a));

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
        }
    }
}
