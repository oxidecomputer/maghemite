// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Multicast routes originated locally as well as routes learned from DDM
//! peers.
//!
//! We use a path to detect loops, and only transit routers redistribute
//! multicast routes. A server announces a group with an empty path, and
//! each transit router appends its own router ID when it redistributes
//! (an underlay route differs: the originating router's ID is first in the
//! path and this path is part of the route's key). A multicast route is
//! keyed by destination, nexthop and interface.
//!
//! Two servers can advertise the same group with identical (empty) paths.
//! A transit router retains both routes, one per `(nexthop, interface)`
//! pair. For example, suppose transit router T has only S1's route. When S2
//! subscribes, T can advertise the group to S1. If S2 withdraws, T withdraws
//! the group from S1 and can continue to use S1's route to advertise the group
//! toward a third server.
//!
//! Within a rack, a transit router advertises itself as the root of a
//! multicast subtree. Whichever subscribing server T selects, the path
//! it advertises is `[T]`.
//!
//! ## Multirack
//!
//! TODO: Revisit advertising a single vector per destination to each peer.
//! The cross-rack section of RFD 488 defers the choice of replication
//! strategy to a future RFD.
//!
//! Each transit router checks path eligibility for its own set of peers.
//! Advertising one path to a transit router can hide the only path it
//! could advertise to another. In the example from #976, S1 and S2
//! subscribe to the same group.
//!
//! ```text
//!       S1
//!        |
//!        A
//!       / \
//!      B   C
//!       \ /
//!        D
//!        |
//!       S2
//! ```
//!
//! D prefers the empty path from S2 and advertises `[D]` to B and C.
//! A can then learn `[D, B]` via B and `[D, C]` via C.
//!
//! Now put a transit router E between D and S2. Only E sees the empty
//! path from S2. D learns `[E]` via E, `[A, B]` via B and `[A, C]` via C.
//! If E sorts last by nexthop, D advertises `[A, C, D]` to B and
//! `[A, B, D]` to C. Since both paths include A, B and C each filter out
//! the path from D when advertising to A.
//!
//! If D had advertised `[E, D]` to B, B could have then advertised
//! `[E, D, B]` to A. D sends `[E, D]` to neither peer, and A never
//! learns of S2's subscription.
//!
//! Only transit routers append their IDs to paths. A server that receives
//! its own subscription via a second transit router sees a path of transit
//! IDs alone and can then import the route.
//!
//! As noted on #976, a forwarding loop can form even with loop-free
//! advertisements. Suppose racks X and Y each have two switches and a
//! subscriber to the same group. If we replicate over all four links
//! between racks, a packet can follow `X0 -> Y0 -> X1 -> Y1 -> X0`.
//! At Y0, for example, Dendrite drops the replica for the ingress port
//! (the link to X0) and forwards the replica toward X1.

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

/// The peer for which we select a multicast path.
///
/// We exclude routes learned from this peer on this interface and routes
/// whose path contains its router ID.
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

#[cfg(test)]
impl MulticastPeer<'static> {
    pub(crate) const NO_PEER: Self = Self {
        router_id: "",
        nexthop: Ipv6Addr::UNSPECIFIED,
        ifname: "",
    };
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
    /// Routes in `remove` are matched via destination, nexthop, and interface.
    pub fn update_imported_mcast(
        &self,
        import: &HashSet<MulticastRoute>,
        remove: &HashSet<MulticastRoute>,
    ) -> MulticastRibChanges {
        let mut changes = MulticastRibChanges::default();
        self.mcast.send_if_modified(|data| {
            for route in import {
                if data.imported_mcast.insert(route) {
                    changes.imported.insert(route.clone());
                }
            }
            changes.removed = remove
                .iter()
                .filter_map(|route| data.imported_mcast.remove(route))
                .collect();
            !changes.is_empty()
        });
        changes
    }

    pub fn originate_mcast(
        &self,
        destinations: &HashSet<MulticastDestination>,
    ) {
        self.mcast.send_if_modified(|data| {
            let mut modified = false;
            for dst in destinations {
                modified |= data.originated_mcast.insert(*dst);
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
            for dst in destinations {
                modified |= data.originated_mcast.remove(dst);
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

    /// Return an empty path for each requested destination this router
    /// originates.
    ///
    /// A server uses this to refresh a push. Once the local subscription
    /// has been withdrawn, the server sends a withdrawal even if it still
    /// has an imported route for that destination.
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

/// Imported multicast routes by destination.
///
/// Each destination has at least one route, where routes are sorted and
/// unique via the `(nexthop, ifname)` pairing, and `insert`, `remove` and
/// `remove_nexthop` find a route over binary search.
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
        let mut removed = HashSet::new();
        self.0.retain(|_, nexthops| {
            if let Ok(idx) = find_nexthop(nexthops, nexthop, ifname) {
                removed.insert(nexthops.remove(idx));
            }
            !nexthops.is_empty()
        });
        removed
    }

    /// Prefer a directly connected subscriber (empty path) over a route via a
    /// transit router. We break ties in `(nexthop, ifname)` order.
    ///
    /// We skip routes learned from `peer` on this interface and routes whose
    /// path includes the peer's router ID.
    fn eligible_route(
        &self,
        destination: &MulticastDestination,
        peer: MulticastPeer<'_>,
    ) -> Option<&MulticastRoute> {
        let mut routes = self.0.get(destination)?.iter().filter(|route| {
            route.nexthop != peer.nexthop || route.ifname != peer.ifname
        });
        let fst = routes
            .find(|route| route.path.iter().all(|id| id != peer.router_id))?;
        match fst.path.as_slice() {
            [] => Some(fst),
            _ => routes.find(|route| route.path.is_empty()).or(Some(fst)),
        }
    }
}

/// Changes made to the imported multicast routes.
#[derive(Debug, Clone, Default)]
pub struct MulticastRibChanges {
    /// New routes and routes whose path changed on the same nexthop and
    /// interface.
    pub imported: HashSet<MulticastRoute>,
    /// Routes as they appeared in the RIB prior to removal.
    pub removed: HashSet<MulticastRoute>,
}

impl MulticastRibChanges {
    pub fn is_empty(&self) -> bool {
        self.imported.is_empty() && self.removed.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct MulticastPathSnapshot {
    paths: HashMap<MulticastDestination, Vec<String>>,
}

impl MulticastPathSnapshot {
    /// The path to advertise for a `destination` (before our own path element).
    ///
    /// A group we originate takes precedence over any imported route for it.
    pub fn advertised_path(
        &self,
        destination: &MulticastDestination,
    ) -> Option<&[String]> {
        self.paths.get(destination).map(Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use ddm_api_types::db::{MulticastRoute, TunnelRoute};
    use ddm_api_types::net::{
        ExternalMulticastIp, MulticastDestination, MulticastRouteKey,
        TunnelOrigin, UnderlayMulticastIpv6,
    };
    use pretty_assertions::assert_eq;

    use super::{ImportedMulticast, MulticastPeer};
    use crate::db::{Db, Route};

    fn mcast_dst(group: &str, underlay: &str) -> MulticastDestination {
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

    fn route(dst: MulticastDestination, nexthop: &str) -> MulticastRoute {
        MulticastRoute {
            destination: dst,
            nexthop: nexthop.parse().unwrap(),
            ifname: "test0".into(),
            path: vec!["remote".into()],
        }
    }

    fn import(db: &Db, routes: &HashSet<MulticastRoute>) {
        db.update_imported_mcast(routes, &HashSet::new());
    }

    fn withdraw(db: &Db, route: &MulticastRoute) -> HashSet<MulticastRoute> {
        db.update_imported_mcast(
            &HashSet::new(),
            &HashSet::from([route.clone()]),
        )
        .removed
    }

    #[test]
    fn snapshot_mcast_paths_reads_both_sources() {
        let db = Db::new();

        let local = mcast_dst("233.252.0.1", "ff04::1");
        let imported = mcast_dst("233.252.0.2", "ff04::2");
        let route = route(imported, "fe80::2");

        db.originate_mcast(&HashSet::from([local]));
        import(&db, &HashSet::from([route.clone()]));

        let paths = db
            .snapshot_mcast_paths([&local, &imported], MulticastPeer::NO_PEER);
        assert_eq!(
            paths.advertised_path(&imported),
            Some(route.path.as_slice())
        );
        assert_eq!(paths.advertised_path(&local), Some(&[][..]));
    }

    #[test]
    fn pull_prefers_local_origin_until_withdrawn() {
        let db = Db::new();
        let group = mcast_dst("233.252.0.1", "ff04::1");
        let groups = HashSet::from([group]);
        let remote = route(group, "fe80::2");
        import(&db, &HashSet::from([remote.clone()]));
        db.originate_mcast(&groups);

        assert_eq!(
            db.snapshot_all_mcast_paths(MulticastPeer::NO_PEER),
            HashMap::from([(group, Vec::new())])
        );
        db.withdraw_mcast(&groups);
        assert_eq!(
            db.snapshot_all_mcast_paths(MulticastPeer::NO_PEER),
            HashMap::from([(group, remote.path)])
        );
    }

    #[test]
    fn originate_and_withdraw_mcast() {
        let db = Db::new();
        let dst = mcast_dst("233.252.0.1", "ff04::1");

        db.originate_mcast(&HashSet::from([dst]));
        db.originate_mcast(&HashSet::from([dst]));
        assert_eq!(db.originated_mcast(), HashSet::from([dst]));

        db.withdraw_mcast(&HashSet::from([dst]));
        assert!(db.originated_mcast().is_empty());
    }

    #[test]
    fn remove_all_routes_via_nexthop() {
        let db = Db::new();

        let multicast_a = route(mcast_dst("233.252.0.1", "ff04::1"), "fe80::a");
        let multicast_b = route(mcast_dst("233.252.0.2", "ff04::2"), "fe80::b");
        import(
            &db,
            &HashSet::from([multicast_a.clone(), multicast_b.clone()]),
        );

        let underlay = |nexthop: &str, dst: &str| Route {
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
            MulticastPeer::NO_PEER,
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
    fn withdraw_missing_route() {
        // A route we never imported; nothing to remove.
        let db = Db::new();
        let g = route(mcast_dst("233.252.0.1", "ff04::1"), "fe80::1");
        assert!(withdraw(&db, &g).is_empty());
        assert!(db.imported_mcast().is_empty());
    }

    #[test]
    fn reimport_refreshes_path_per_link() {
        let db = Db::new();
        let old = route(mcast_dst("233.252.0.1", "ff04::1"), "fe80::1");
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
    fn direct_subscriber_precedes_transit() {
        let db = Db::new();
        let dst = mcast_dst("233.252.0.1", "ff04::1");
        let other = mcast_dst("233.252.0.2", "ff04::2");
        let transit = route(dst, "fe80::1");
        let direct = MulticastRoute {
            path: Vec::new(),
            ..route(dst, "fe80::2")
        };
        import(&db, &HashSet::from([transit.clone(), direct.clone()]));

        let eligible = |destination: &MulticastDestination| {
            db.mcast
                .borrow()
                .imported_mcast
                .eligible_route(destination, MulticastPeer::NO_PEER)
                .cloned()
        };
        // We remove the selected route twice: first by a withdrawal and then
        // (after importing it again, with a route for `other` via the same
        // nexthop) by removing its nexthop.
        //
        // Both times the route via the other nexthop is selected.
        assert_eq!(eligible(&dst), Some(direct.clone()));
        withdraw(&db, &direct);
        assert_eq!(eligible(&dst), Some(transit.clone()));

        let via_direct = HashSet::from([
            direct.clone(),
            MulticastRoute {
                destination: other,
                ..direct.clone()
            },
        ]);
        import(&db, &via_direct);
        assert_eq!(eligible(&dst), Some(direct.clone()));
        let removed = db.remove_nexthop_mcast(direct.nexthop, &direct.ifname);
        assert_eq!(removed, via_direct);
        assert_eq!(eligible(&dst), Some(transit.clone()));
        assert_eq!(eligible(&other), None);

        db.remove_nexthop_mcast(transit.nexthop, &transit.ifname);
        assert_eq!(eligible(&dst), None);
        assert!(db.imported_mcast().is_empty());
    }

    #[test]
    fn eligible_route_omits_peer_routes() {
        let mut imported = ImportedMulticast::default();
        let dst = mcast_dst("233.252.0.1", "ff04::1");
        let via = |nexthop: &str, path: &[&str]| MulticastRoute {
            destination: dst,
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
        assert!(imported.eligible_route(&dst, peer).is_none());

        let other_link = MulticastPeer {
            ifname: "test1",
            ..peer
        };
        assert_eq!(
            imported.eligible_route(&dst, other_link),
            Some(&learned_from_peer)
        );

        let other = via("fe80::3", &[]);
        imported.insert(&other);
        assert_eq!(imported.eligible_route(&dst, peer), Some(&other));
    }

    #[test]
    fn multicast_writes_unicast_watch_unchanged() {
        let db = Db::new();
        let mut unicast = db.watch();
        let mut mcast = db.watch_mcast();
        unicast.mark_unchanged();
        mcast.mark_unchanged();

        let dst = mcast_dst("233.252.0.1", "ff04::1");
        let g = route(dst, "fe80::1");
        import(&db, &HashSet::from([g.clone()]));
        db.originate_mcast(&HashSet::from([dst]));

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
        assert_eq!(data.originated_mcast, HashSet::from([dst]));
        drop(data);

        db.remove_nexthop_mcast(g.nexthop, &g.ifname);
        assert!(!unicast.has_changed().unwrap());
        assert!(mcast.has_changed().unwrap());
        assert!(mcast.borrow_and_update().imported_mcast.0.is_empty());
    }

    #[test]
    fn imported_mcast_drops_emptied_dsts() {
        let mut imported = ImportedMulticast::default();
        let a = route(mcast_dst("233.252.0.1", "ff04::1"), "fe80::1");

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
