// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;

use ddm_api_types::db::MulticastRoute;
use ddm_api_types::net::MulticastDestination;
use tokio::sync::watch;

use super::Db;

#[derive(Default, Clone)]
pub struct MulticastDbData {
    pub imported_mcast: ImportedMulticast,
    pub originated_mcast: HashSet<MulticastDestination>,
}

/// Peer that a multicast advertisement is sent to, used for split horizon.
#[derive(Debug, Clone, Copy)]
pub struct MulticastPeer<'a> {
    /// Router ID used in path vectors and advertised as `hostname` in
    /// discovery packets.
    pub router_id: &'a str,
    /// Link-local address of the peer, matched against the nexthop of
    /// imported routes.
    pub nexthop: Ipv6Addr,
    /// Interface the peer is reached through.
    pub ifname: &'a str,
}

impl MulticastDbData {
    fn advertised_path(
        &self,
        dst: &MulticastDestination,
        peer: MulticastPeer<'_>,
    ) -> Option<&[String]> {
        if self.originated_mcast.contains(dst) {
            return Some(&[]);
        }
        self.imported_mcast
            .eligible_route(dst, peer)
            .map(|route| route.path.as_slice())
    }

    fn advertised_paths<'a>(
        &self,
        dsts: impl IntoIterator<Item = &'a MulticastDestination>,
        peer: MulticastPeer<'_>,
    ) -> HashMap<MulticastDestination, Vec<String>> {
        dsts.into_iter()
            .filter_map(|dst| {
                Some((*dst, self.advertised_path(dst, peer)?.to_vec()))
            })
            .collect()
    }
}

impl MulticastPeer<'_> {
    #[cfg(test)]
    pub const NO_PEER: MulticastPeer<'static> = MulticastPeer {
        router_id: "",
        nexthop: Ipv6Addr::UNSPECIFIED,
        ifname: "",
    };

    fn is_source_of(&self, route: &MulticastRoute) -> bool {
        (route.nexthop == self.nexthop && route.ifname == self.ifname)
            || route.path.iter().any(|id| id == self.router_id)
    }
}

fn apply_mcast_update(
    data: &mut MulticastDbData,
    update: MulticastRibUpdate<'_>,
) -> MulticastRibChanges {
    let mut imported = HashSet::new();
    for route in update.import {
        if data.imported_mcast.insert(route) {
            imported.insert(route.clone());
        }
    }

    let removed: HashSet<_> = match update.source {
        MulticastImportSource::Push => update
            .remove
            .iter()
            .filter_map(|route| data.imported_mcast.remove(route))
            .collect(),
        MulticastImportSource::Pull { nexthop, ifname } => {
            let keep: HashSet<_> = update
                .import
                .iter()
                .map(|route| &route.destination)
                .collect();
            data.imported_mcast
                .retain_nexthop_routes(nexthop, ifname, |dst| {
                    keep.contains(dst)
                })
        }
    };

    MulticastRibChanges { imported, removed }
}

impl Db {
    pub fn watch_mcast(&self) -> watch::Receiver<MulticastDbData> {
        self.mcast.subscribe()
    }

    pub fn imported_mcast(&self) -> HashSet<MulticastRoute> {
        self.mcast
            .borrow()
            .imported_mcast
            .routes()
            .cloned()
            .collect()
    }

    pub fn snapshot_all_mcast_paths(
        &self,
        peer: MulticastPeer<'_>,
    ) -> HashMap<MulticastDestination, Vec<String>> {
        let data = self.mcast.borrow();
        let dsts = data
            .originated_mcast
            .iter()
            .chain(data.imported_mcast.0.keys());
        data.advertised_paths(dsts, peer)
    }

    /// Update the multicast routes learned from a peer.
    ///
    /// We check `still_current` under the write lock. If it's not current,
    /// we bypass the update and return `None`.
    ///
    /// A `Some` can hold no changes, e.g., if we pulled the same routes prior
    /// to a push.
    pub fn update_imported_mcast(
        &self,
        update: MulticastRibUpdate<'_>,
        still_current: impl FnOnce() -> bool,
    ) -> Option<MulticastRibChanges> {
        let mut applied = None;
        self.mcast.send_if_modified(|data| {
            if !still_current() {
                return false;
            }
            let changes = apply_mcast_update(data, update);
            let modified = !changes.is_empty();
            applied = Some(changes);
            modified
        });
        applied
    }

    pub fn originate_mcast(
        &self,
        destinations: &HashSet<MulticastDestination>,
    ) {
        self.mcast.send_if_modified(|data| {
            let mut modified = false;
            for destination in destinations {
                modified |= data.originated_mcast.insert(*destination);
            }
            modified
        });
    }

    pub fn originated_mcast(&self) -> HashSet<MulticastDestination> {
        self.mcast.borrow().originated_mcast.clone()
    }

    pub fn withdraw_mcast(&self, destinations: &HashSet<MulticastDestination>) {
        self.mcast.send_if_modified(|data| {
            let mut modified = false;
            for destination in destinations {
                modified |= data.originated_mcast.remove(destination);
            }
            modified
        });
    }

    pub fn snapshot_mcast_paths<'a>(
        &self,
        destinations: impl IntoIterator<Item = &'a MulticastDestination>,
        peer: MulticastPeer<'_>,
    ) -> MulticastPathSnapshot {
        let data = self.mcast.borrow();
        MulticastPathSnapshot {
            paths: data.advertised_paths(destinations, peer),
        }
    }

    pub fn snapshot_local_mcast_paths<'a>(
        &self,
        destinations: impl IntoIterator<Item = &'a MulticastDestination>,
    ) -> MulticastPathSnapshot {
        let data = self.mcast.borrow();
        let paths = destinations
            .into_iter()
            .filter(|dst| data.originated_mcast.contains(*dst))
            .map(|dst| (*dst, Vec::new()))
            .collect();
        MulticastPathSnapshot { paths }
    }

    pub fn remove_nexthop_mcast(
        &self,
        nexthop: Ipv6Addr,
        ifname: &str,
    ) -> HashSet<MulticastRoute> {
        let mut removed = HashSet::new();
        self.mcast.send_if_modified(|data| {
            removed = data.imported_mcast.remove_nexthop(nexthop, ifname);
            !removed.is_empty()
        });
        removed
    }
}

#[derive(Debug, Default, Clone)]
pub struct ImportedMulticast(
    HashMap<MulticastDestination, Vec<MulticastRoute>>,
);

fn find_nexthop(
    nexthops: &[MulticastRoute],
    nexthop: Ipv6Addr,
    ifname: &str,
) -> Result<usize, usize> {
    nexthops.binary_search_by(|route| {
        (route.nexthop, route.ifname.as_str()).cmp(&(nexthop, ifname))
    })
}

impl ImportedMulticast {
    fn routes(&self) -> impl Iterator<Item = &MulticastRoute> {
        self.0.values().flatten()
    }

    fn insert(&mut self, route: &MulticastRoute) -> bool {
        let nexthops = self.0.entry(route.destination).or_default();
        match find_nexthop(nexthops, route.nexthop, &route.ifname) {
            Ok(idx) => {
                let existing = &mut nexthops[idx];
                if existing.path == route.path {
                    return false;
                }
                *existing = route.clone();
            }
            Err(idx) => {
                nexthops.insert(idx, route.clone());
            }
        }
        true
    }

    fn remove(&mut self, route: &MulticastRoute) -> Option<MulticastRoute> {
        let nexthops = self.0.get_mut(&route.destination)?;
        let idx = find_nexthop(nexthops, route.nexthop, &route.ifname).ok()?;
        let removed = nexthops.remove(idx);
        if nexthops.is_empty() {
            self.0.remove(&route.destination);
        }
        Some(removed)
    }

    fn remove_nexthop(
        &mut self,
        nexthop: Ipv6Addr,
        ifname: &str,
    ) -> HashSet<MulticastRoute> {
        self.retain_nexthop_routes(nexthop, ifname, |_| false)
    }

    fn retain_nexthop_routes(
        &mut self,
        nexthop: Ipv6Addr,
        ifname: &str,
        mut keep: impl FnMut(&MulticastDestination) -> bool,
    ) -> HashSet<MulticastRoute> {
        let mut removed = HashSet::new();
        self.0.retain(|destination, nexthops| {
            if let Ok(idx) = find_nexthop(nexthops, nexthop, ifname)
                && !keep(destination)
            {
                removed.insert(nexthops.remove(idx));
            }
            !nexthops.is_empty()
        });
        removed
    }

    // TODO: For multirack, revisit advertising a single vector per
    // destination to each peer. RFD 488 (Multicast Between Instances
    // Across Racks) defers the choice of replication strategy to a future RFD.
    //
    // Servers announce groups with an empty path without redistributing
    // subscriptions. Within a rack, a transit router advertises itself as
    // the root of a multicast subtree. We advertise the same vector
    // (i.e., our router ID) whichever subscribing server we select.
    //
    // Each transit router checks path eligibility for its own set of peers.
    // Advertising one path to a transit can hide the only path it could
    // advertise to another. In Nicolas's example on #976, S1 and S2
    // subscribe to the same group.
    //
    //       S1
    //        |
    //        A
    //       / \
    //      B   C
    //       \ /
    //        D
    //        |
    //       S2
    //
    // D learns [A, B] via B, [A, C] via C and [] via S2. If B and C both
    // sort ahead of S2 by nexthop, D advertises [A, C, D] to B (skipping
    // B's own route) and [A, B, D] to C.
    //
    // B and C each filter the path from D when advertising to A because
    // it includes A. This hides S2's subscription from A.
    //
    // As Ry noted on #976, a forwarding loop can form even with loop-free
    // advertisements. Suppose racks X and Y each have two switches and a
    // subscriber to the same group. If we replicate over all four links
    // between racks, a packet can follow X0 -> Y0 -> X1 -> Y1 -> X0.
    // At Y0, for example, Dendrite drops the replica for the ingress port
    // (the link to X0) and forwards the replica toward X1.
    fn eligible_route(
        &self,
        destination: &MulticastDestination,
        peer: MulticastPeer<'_>,
    ) -> Option<&MulticastRoute> {
        self.0
            .get(destination)?
            .iter()
            .find(|route| !peer.is_source_of(route))
    }
}

/// Routes to import or remove for a peer.
///
/// On a pull, we ignore `remove`. Instead, we remove the routes via the
/// nexthop and interface in `source` whose destinations are not in `import`.
#[derive(Debug, Clone, Copy)]
pub struct MulticastRibUpdate<'a> {
    pub import: &'a HashSet<MulticastRoute>,
    pub remove: &'a HashSet<MulticastRoute>,
    pub source: MulticastImportSource<'a>,
}

/// Changes made to the imported multicast routes.
#[derive(Debug, Clone)]
pub struct MulticastRibChanges {
    /// New routes and routes whose path changed on the same nexthop and
    /// interface.
    pub imported: HashSet<MulticastRoute>,
    /// Routes removed by a withdrawal or by a pull that no longer has them.
    pub removed: HashSet<MulticastRoute>,
}

impl MulticastRibChanges {
    pub fn is_empty(&self) -> bool {
        self.imported.is_empty() && self.removed.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MulticastImportSource<'a> {
    Push,
    Pull { nexthop: Ipv6Addr, ifname: &'a str },
}

#[derive(Debug, Clone)]
pub struct MulticastPathSnapshot {
    paths: HashMap<MulticastDestination, Vec<String>>,
}

impl MulticastPathSnapshot {
    /// The path to advertise for a `destination` (before our own path element).
    ///
    /// A group we originate wins over any imported route for it.
    pub fn advertised_path(
        &self,
        destination: &MulticastDestination,
    ) -> Option<&[String]> {
        self.paths.get(destination).map(Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use ddm_api_types::db::TunnelRoute;
    use ddm_api_types::net::{
        ExternalMulticastIp, MulticastRouteKey, TunnelOrigin,
        UnderlayMulticastIpv6,
    };
    use pretty_assertions::assert_eq;

    use super::*;

    const NO_PEER: MulticastPeer<'static> = MulticastPeer::NO_PEER;

    fn mcast_destination(group: &str, underlay: &str) -> MulticastDestination {
        MulticastDestination {
            key: MulticastRouteKey::any_source(
                ExternalMulticastIp::new(group.parse().unwrap()).unwrap(),
            )
            .unwrap(),
            underlay_group: UnderlayMulticastIpv6::new(
                underlay.parse().unwrap(),
            )
            .unwrap(),
        }
    }

    fn route(
        destination: MulticastDestination,
        nexthop: &str,
    ) -> MulticastRoute {
        MulticastRoute {
            destination,
            nexthop: nexthop.parse().unwrap(),
            ifname: "test0".into(),
            path: vec!["remote".into()],
        }
    }

    fn import(db: &Db, routes: &HashSet<MulticastRoute>) {
        for route in routes {
            db.update_imported_mcast(
                MulticastRibUpdate {
                    import: &HashSet::from([route.clone()]),
                    remove: &HashSet::new(),
                    source: MulticastImportSource::Push,
                },
                || true,
            );
        }
    }

    fn withdraw(
        db: &Db,
        route: &MulticastRoute,
    ) -> Option<HashSet<MulticastRoute>> {
        db.update_imported_mcast(
            MulticastRibUpdate {
                import: &HashSet::new(),
                remove: &HashSet::from([route.clone()]),
                source: MulticastImportSource::Push,
            },
            || true,
        )
        .map(|changes| changes.removed)
    }

    fn pull(
        db: &Db,
        routes: HashSet<MulticastRoute>,
        nexthop: Ipv6Addr,
        still_current: impl FnOnce() -> bool,
    ) -> Option<HashSet<MulticastRoute>> {
        db.update_imported_mcast(
            MulticastRibUpdate {
                import: &routes,
                remove: &HashSet::new(),
                source: MulticastImportSource::Pull {
                    nexthop,
                    ifname: "test0",
                },
            },
            still_current,
        )
        .map(|changes| changes.removed)
    }

    #[test]
    fn snapshot_mcast_paths_reads_both_sources() {
        let db = Db::new();

        let local = mcast_destination("233.252.0.1", "ff04::1");
        let imported = mcast_destination("233.252.0.2", "ff04::2");
        let route = route(imported, "fe80::2");

        db.originate_mcast(&HashSet::from([local]));
        import(&db, &HashSet::from([route.clone()]));

        let paths = db.snapshot_mcast_paths([&local, &imported], NO_PEER);
        assert_eq!(
            paths.advertised_path(&imported),
            Some(route.path.as_slice())
        );
        assert_eq!(paths.advertised_path(&local), Some(&[][..]));
    }

    #[test]
    fn pull_prefers_local_origin_until_withdrawn() {
        let db = Db::new();
        let group = mcast_destination("233.252.0.1", "ff04::1");
        let groups = HashSet::from([group]);
        let remote = route(group, "fe80::2");
        import(&db, &HashSet::from([remote.clone()]));
        db.originate_mcast(&groups);

        assert_eq!(
            db.snapshot_all_mcast_paths(NO_PEER),
            HashMap::from([(group, Vec::new())])
        );
        db.withdraw_mcast(&groups);
        assert_eq!(
            db.snapshot_all_mcast_paths(NO_PEER),
            HashMap::from([(group, remote.path)])
        );
    }

    #[test]
    fn originate_and_withdraw_mcast() {
        let db = Db::new();
        let destination = mcast_destination("233.252.0.1", "ff04::1");

        db.originate_mcast(&HashSet::from([destination]));
        db.originate_mcast(&HashSet::from([destination]));
        assert_eq!(db.originated_mcast(), HashSet::from([destination]));

        db.withdraw_mcast(&HashSet::from([destination]));
        assert!(db.originated_mcast().is_empty());
    }

    #[test]
    fn remove_all_routes_via_nexthop() {
        let db = Db::new();

        let multicast_a =
            route(mcast_destination("233.252.0.1", "ff04::1"), "fe80::a");
        let multicast_b =
            route(mcast_destination("233.252.0.2", "ff04::2"), "fe80::b");
        import(
            &db,
            &HashSet::from([multicast_a.clone(), multicast_b.clone()]),
        );

        let underlay = |nexthop: &str, dst: &str| crate::db::Route {
            destination: dst.parse().unwrap(),
            nexthop: nexthop.parse().unwrap(),
            ifname: "test0".into(),
            path: vec!["remote".into()],
        };
        let underlay_a = underlay("fe80::a", "fd00:a::/64");
        let underlay_b = underlay("fe80::b", "fd00:b::/64");
        db.import(&HashSet::from([underlay_a.clone(), underlay_b.clone()]));

        let tunnel = |nexthop: &str, boundary: &str| TunnelRoute {
            origin: TunnelOrigin {
                overlay_prefix: "203.0.113.0/24".parse().unwrap(),
                boundary_addr: boundary.parse().unwrap(),
                vni: 47,
                metric: 0,
            },
            nexthop: nexthop.parse().unwrap(),
        };
        let tunnel_a = tunnel("fe80::a", "fd00:1701::a");
        let tunnel_b = tunnel("fe80::b", "fd00:1701::b");
        db.import_tunnel(&HashSet::from([tunnel_a, tunnel_b]));

        let nexthop = "fe80::a".parse().unwrap();
        let (removed, removed_tnl) = db.remove_nexthop_routes(nexthop);
        let removed_mcast = db.remove_nexthop_mcast(nexthop, "test0");

        assert_eq!(removed, HashSet::from([underlay_a]));
        assert_eq!(removed_tnl, HashSet::from([tunnel_a]));
        assert_eq!(removed_mcast, HashSet::from([multicast_a.clone()]));
        let paths = db.snapshot_mcast_paths(
            [&multicast_a.destination, &multicast_b.destination],
            NO_PEER,
        );
        assert!(paths.advertised_path(&multicast_a.destination).is_none());
        assert_eq!(
            paths.advertised_path(&multicast_b.destination),
            Some(multicast_b.path.as_slice())
        );
        assert_eq!(db.imported(), HashSet::from([underlay_b]));
        assert_eq!(db.imported_tunnel(), HashSet::from([tunnel_b]));
    }

    #[test]
    fn pull_replaces_the_peers_routes_with_its_snapshot() {
        let db = Db::new();
        let kept =
            route(mcast_destination("233.252.0.1", "ff04::1"), "fe80::a");
        let omitted =
            route(mcast_destination("233.252.0.2", "ff04::2"), "fe80::a");
        let other_peer =
            route(mcast_destination("233.252.0.3", "ff04::3"), "fe80::b");
        import(
            &db,
            &HashSet::from([kept.clone(), omitted.clone(), other_peer.clone()]),
        );

        let added =
            route(mcast_destination("233.252.0.4", "ff04::4"), "fe80::a");
        let removed = pull(
            &db,
            HashSet::from([kept.clone(), added.clone()]),
            kept.nexthop,
            || true,
        );

        assert_eq!(removed, Some(HashSet::from([omitted])));
        assert_eq!(
            db.imported_mcast(),
            HashSet::from([kept, added, other_peer])
        );
    }

    #[test]
    fn empty_pull_clears_only_its_link() {
        let db = Db::new();
        let pulled_route =
            route(mcast_destination("233.252.0.1", "ff04::1"), "fe80::a");
        let other_link = MulticastRoute {
            ifname: "test1".into(),
            ..pulled_route.clone()
        };
        import(
            &db,
            &HashSet::from([pulled_route.clone(), other_link.clone()]),
        );

        let removed = pull(&db, HashSet::new(), pulled_route.nexthop, || true);

        assert_eq!(removed, Some(HashSet::from([pulled_route])));
        assert_eq!(db.imported_mcast(), HashSet::from([other_link]));
    }

    #[test]
    fn superseded_update_does_not_notify_watchers() {
        let db = Db::new();
        let a = route(mcast_destination("233.252.0.1", "ff04::1"), "fe80::a");
        import(&db, &HashSet::from([a.clone()]));
        let mut mcast = db.watch_mcast();
        mcast.mark_unchanged();

        let b = route(mcast_destination("233.252.0.2", "ff04::2"), "fe80::a");
        assert_eq!(pull(&db, HashSet::from([b]), a.nexthop, || false), None);

        assert_eq!(db.imported_mcast(), HashSet::from([a]));
        assert!(!mcast.has_changed().unwrap());
    }

    #[test]
    fn withdrawal_of_absent_route_is_applied_without_removals() {
        let db = Db::new();
        let g = route(mcast_destination("233.252.0.1", "ff04::1"), "fe80::1");
        assert_eq!(withdraw(&db, &g), Some(HashSet::new()));
        assert!(db.imported_mcast().is_empty());
    }

    #[test]
    fn reimport_refreshes_path_per_link() {
        let db = Db::new();
        let old = route(mcast_destination("233.252.0.1", "ff04::1"), "fe80::1");
        import(&db, &HashSet::from([old.clone()]));

        let mut mcast = db.watch_mcast();
        mcast.mark_unchanged();
        import(&db, &HashSet::from([old.clone()]));
        assert!(!mcast.has_changed().unwrap());

        let refreshed = MulticastRoute {
            path: vec!["other".into()],
            ..old.clone()
        };
        import(&db, &HashSet::from([refreshed.clone()]));
        assert!(mcast.has_changed().unwrap());

        let imported = db.imported_mcast();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported.iter().next().unwrap().path, refreshed.path);

        let other_link = MulticastRoute {
            ifname: "test1".into(),
            ..old.clone()
        };
        import(&db, &HashSet::from([other_link.clone()]));

        let imported = db.imported_mcast();
        assert_eq!(imported.len(), 2);
        assert!(imported.contains(&refreshed));
        assert!(imported.contains(&other_link));
    }

    #[test]
    fn eligible_route_falls_back() {
        let db = Db::new();
        let destination = mcast_destination("233.252.0.1", "ff04::1");
        let other = mcast_destination("233.252.0.2", "ff04::2");
        let mut routes = HashSet::from([
            route(destination, "fe80::1"),
            route(destination, "fe80::2"),
        ]);
        import(&db, &routes);

        let eligible = |destination: &MulticastDestination| {
            db.mcast
                .borrow()
                .imported_mcast
                .eligible_route(destination, NO_PEER)
                .cloned()
        };
        let selected = eligible(&destination).unwrap();
        assert!(routes.remove(&selected));
        let remaining = routes.into_iter().next().unwrap();
        withdraw(&db, &selected);
        assert_eq!(eligible(&destination), Some(remaining.clone()));

        let via_selected = HashSet::from([
            selected.clone(),
            MulticastRoute {
                destination: other,
                ..selected.clone()
            },
        ]);
        import(&db, &via_selected);
        let removed =
            db.remove_nexthop_mcast(selected.nexthop, &selected.ifname);
        assert_eq!(removed, via_selected);
        assert_eq!(eligible(&destination), Some(remaining.clone()));
        assert_eq!(eligible(&other), None);

        db.remove_nexthop_mcast(remaining.nexthop, &remaining.ifname);
        assert_eq!(eligible(&destination), None);
        assert!(db.imported_mcast().is_empty());
    }

    #[test]
    fn eligible_route_skips_peer_routes() {
        let mut imported = ImportedMulticast::default();
        let destination = mcast_destination("233.252.0.1", "ff04::1");
        let via = |nexthop: &str, path: &[&str]| MulticastRoute {
            destination,
            nexthop: nexthop.parse().unwrap(),
            ifname: "test0".into(),
            path: path.iter().map(|id| id.to_string()).collect(),
        };

        let learned_from_peer = via("fe80::1", &[]);
        let peer_in_path = via("fe80::2", &["peer"]);
        imported.insert(&learned_from_peer);
        imported.insert(&peer_in_path);

        let peer = MulticastPeer {
            router_id: "peer",
            nexthop: learned_from_peer.nexthop,
            ifname: "test0",
        };
        assert!(imported.eligible_route(&destination, peer).is_none());

        let other_link = MulticastPeer {
            ifname: "test1",
            ..peer
        };
        assert_eq!(
            imported.eligible_route(&destination, other_link),
            Some(&learned_from_peer)
        );

        let other = via("fe80::3", &[]);
        imported.insert(&other);
        assert_eq!(imported.eligible_route(&destination, peer), Some(&other));
    }

    #[test]
    fn multicast_writes_unicast_watch_unchanged() {
        let db = Db::new();
        let mut unicast = db.watch();
        let mut mcast = db.watch_mcast();
        unicast.mark_unchanged();
        mcast.mark_unchanged();

        let destination = mcast_destination("233.252.0.1", "ff04::1");
        let g = route(destination, "fe80::1");
        import(&db, &HashSet::from([g.clone()]));
        db.originate_mcast(&HashSet::from([destination]));

        assert!(!unicast.has_changed().unwrap());
        assert!(mcast.has_changed().unwrap());
        let data = mcast.borrow_and_update();
        assert_eq!(
            data.imported_mcast
                .routes()
                .cloned()
                .collect::<HashSet<_>>(),
            HashSet::from([g.clone()])
        );
        assert_eq!(data.originated_mcast, HashSet::from([destination]));
        drop(data);

        db.remove_nexthop_mcast(g.nexthop, &g.ifname);
        assert!(!unicast.has_changed().unwrap());
        assert!(mcast.has_changed().unwrap());
        assert!(mcast.borrow_and_update().imported_mcast.0.is_empty());
    }

    #[test]
    fn imported_mcast_drops_emptied_destinations() {
        let mut imported = ImportedMulticast::default();
        let a = route(mcast_destination("233.252.0.1", "ff04::1"), "fe80::1");

        imported.insert(&a);
        assert_eq!(imported.remove(&a), Some(a.clone()));
        assert!(imported.0.is_empty());

        imported.insert(&a);
        assert_eq!(
            imported.remove_nexthop(a.nexthop, &a.ifname),
            HashSet::from([a])
        );
        assert!(imported.0.is_empty());
    }
}
