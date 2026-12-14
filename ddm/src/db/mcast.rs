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
pub struct MulticastData {
    pub imported_mcast: ImportedMulticast,
    pub originated_mcast: HashSet<MulticastDestination>,
}

fn apply_mcast_update(
    data: &mut MulticastData,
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
    pub fn watch_mcast(&self) -> watch::Receiver<MulticastData> {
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

    pub fn shortest_path_mcast(
        &self,
        peer_router_id: &str,
    ) -> Vec<MulticastRoute> {
        self.mcast
            .borrow()
            .imported_mcast
            .shortest_path_routes(peer_router_id)
            .cloned()
            .collect()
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
        peer_router_id: &str,
    ) -> MulticastPathSnapshot {
        let destinations: Vec<_> = destinations.into_iter().collect();
        let data = self.mcast.borrow();
        let imported = destinations
            .iter()
            .filter_map(|destination| {
                data.imported_mcast
                    .shortest_path(destination, peer_router_id)
            })
            .map(|route| (route.destination, route.clone()))
            .collect();
        Self::path_snapshot(&data, &destinations, imported)
    }

    pub fn snapshot_local_mcast_paths<'a>(
        &self,
        destinations: impl IntoIterator<Item = &'a MulticastDestination>,
    ) -> MulticastPathSnapshot {
        let destinations: Vec<_> = destinations.into_iter().collect();
        let data = self.mcast.borrow();
        Self::path_snapshot(&data, &destinations, HashMap::new())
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

    fn path_snapshot(
        data: &MulticastData,
        destinations: &[&MulticastDestination],
        imported: HashMap<MulticastDestination, MulticastRoute>,
    ) -> MulticastPathSnapshot {
        let originated = destinations
            .iter()
            .filter(|destination| data.originated_mcast.contains(*destination))
            .map(|destination| **destination)
            .collect();
        MulticastPathSnapshot {
            imported,
            originated,
        }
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
    pub(crate) fn routes(&self) -> impl Iterator<Item = &MulticastRoute> {
        self.0.values().flatten()
    }

    fn shortest_path_routes<'a>(
        &'a self,
        peer_router_id: &'a str,
    ) -> impl Iterator<Item = &'a MulticastRoute> {
        self.0.keys().filter_map(move |destination| {
            self.shortest_path(destination, peer_router_id)
        })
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

    fn shortest_path(
        &self,
        destination: &MulticastDestination,
        peer_router_id: &str,
    ) -> Option<&MulticastRoute> {
        self.0
            .get(destination)?
            .iter()
            .filter(|route| !route.path.iter().any(|id| id == peer_router_id))
            .min_by_key(|route| {
                (route.path.len(), route.nexthop, route.ifname.as_str())
            })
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
    imported: HashMap<MulticastDestination, MulticastRoute>,
    originated: HashSet<MulticastDestination>,
}

impl MulticastPathSnapshot {
    pub fn imported(
        &self,
        destination: &MulticastDestination,
    ) -> Option<&MulticastRoute> {
        self.imported.get(destination)
    }

    pub fn originated(&self) -> &HashSet<MulticastDestination> {
        &self.originated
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

    const NO_PEER: &str = "";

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
        let imported_route = paths.imported(&imported).unwrap();
        assert_eq!(imported_route, &route);
        assert_eq!(imported_route.path, route.path);
        assert_eq!(imported_route.ifname, route.ifname);
        assert_eq!(paths.originated(), &HashSet::from([local]));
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
        assert!(paths.imported(&multicast_a.destination).is_none());
        assert_eq!(
            paths.imported(&multicast_b.destination),
            Some(&multicast_b)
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
    fn shortest_path_falls_back() {
        let db = Db::new();
        let destination = mcast_destination("233.252.0.1", "ff04::1");
        let other = mcast_destination("233.252.0.2", "ff04::2");
        let low = route(destination, "fe80::1");
        let high = route(destination, "fe80::2");
        let other_low = route(other, "fe80::1");
        import(&db, &HashSet::from([low.clone(), high.clone(), other_low]));

        let shortest = |db: &Db, destination: &MulticastDestination| {
            db.snapshot_mcast_paths([destination], NO_PEER)
                .imported(destination)
                .map(|route| (route.nexthop, route.path.clone()))
        };
        assert_eq!(
            shortest(&db, &destination),
            Some((low.nexthop, low.path.clone()))
        );

        withdraw(&db, &low);
        assert_eq!(
            shortest(&db, &destination),
            Some((high.nexthop, high.path.clone()))
        );

        let refreshed = MulticastRoute {
            path: vec!["refreshed".into()],
            ..high.clone()
        };
        import(&db, &HashSet::from([refreshed.clone()]));
        assert_eq!(
            shortest(&db, &destination),
            Some((high.nexthop, refreshed.path.clone()))
        );

        import(&db, &HashSet::from([low.clone()]));
        let removed = db.remove_nexthop_mcast(low.nexthop, &low.ifname);
        assert_eq!(removed.len(), 2);
        assert_eq!(
            shortest(&db, &destination),
            Some((high.nexthop, refreshed.path))
        );
        assert_eq!(shortest(&db, &other), None);

        db.remove_nexthop_mcast(high.nexthop, &high.ifname);
        assert_eq!(shortest(&db, &destination), None);
        assert!(db.imported_mcast().is_empty());
    }

    #[test]
    fn shortest_path_avoids_loops() {
        let mut imported = ImportedMulticast::default();
        let destination = mcast_destination("233.252.0.1", "ff04::1");
        let via = |nexthop: &str, path: &[&str]| MulticastRoute {
            destination,
            nexthop: nexthop.parse().unwrap(),
            ifname: "test0".into(),
            path: path.iter().map(|id| id.to_string()).collect(),
        };

        let peer_in_path = via("fe80::1", &["peer", "x"]);
        let long = via("fe80::2", &["a", "b", "c"]);
        let short = via("fe80::3", &["d", "e"]);
        imported.insert(&peer_in_path);
        imported.insert(&long);
        imported.insert(&short);

        let picked = imported.shortest_path(&destination, "peer").unwrap();
        assert_eq!(picked.nexthop, short.nexthop);

        let picked = imported.shortest_path(&destination, "other").unwrap();
        assert_eq!(picked.nexthop, peer_in_path.nexthop);
    }

    #[test]
    fn shortest_path_breaks_length_ties_by_nexthop() {
        let mut imported = ImportedMulticast::default();
        let destination = mcast_destination("233.252.0.1", "ff04::1");
        let via = |nexthop: &str, path: &[&str]| MulticastRoute {
            destination,
            nexthop: nexthop.parse().unwrap(),
            ifname: "test0".into(),
            path: path.iter().map(|id| id.to_string()).collect(),
        };

        let high_nexthop = via("fe80::2", &["c", "d"]);
        let low_nexthop = via("fe80::1", &["a", "b"]);
        let shorter = via("fe80::3", &["e"]);
        imported.insert(&high_nexthop);
        imported.insert(&low_nexthop);

        let picked = imported.shortest_path(&destination, "peer").unwrap();
        assert_eq!(picked.nexthop, low_nexthop.nexthop);

        imported.insert(&shorter);
        let picked = imported.shortest_path(&destination, "peer").unwrap();
        assert_eq!(picked.nexthop, shorter.nexthop);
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
