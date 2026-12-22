// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use ddm_api_types::db::TunnelRoute;
use ddm_api_types::net::TunnelOrigin;
use ddm_protocol::v3::PathVector;
use oxnet::{IpNet, Ipv6Net};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::Ipv6Addr;
use tokio::sync::watch;

mod mcast;

pub use mcast::{
    ImportedMulticast, MulticastDbData, MulticastPathSnapshot, MulticastPeer,
    MulticastRibChanges,
};

/// A wrapper around a [`watch::Sender`] that only exposes methods relevant
/// to [`Db`].
///
/// The inner watch channel maintains the data in an RwLock. This means that we
/// should hold borrows for as short a time as possible to not block the sender.
#[derive(Clone)]
struct DbDataSender<T> {
    sender: watch::Sender<T>,
}

impl<T: Default> DbDataSender<T> {
    fn new() -> Self {
        Self {
            sender: watch::Sender::new(T::default()),
        }
    }

    fn subscribe(&self) -> watch::Receiver<T> {
        self.sender.subscribe()
    }

    fn borrow(&self) -> watch::Ref<'_, T> {
        self.sender.borrow()
    }

    fn send_modify<F>(&self, modify: F)
    where
        F: FnOnce(&mut T),
    {
        self.sender.send_modify(modify);
    }

    fn send_if_modified<F>(&self, modify: F) -> bool
    where
        F: FnOnce(&mut T) -> bool,
    {
        self.sender.send_if_modified(modify)
    }
}

/// Unicast and multicast routes for a router, stored in separate `watch`
/// channels, with underlay and tunnel routes in the unicast channel. Each
/// channel notifies only its own subscribers.
///
/// The channels have separate locks and are updated independently, so a
/// reader can borrow one table while a writer updates the other. Peer expiry
/// removes a peer's unicast routes before its multicast routes, and a reader
/// of both tables can see the peer's multicast routes after its unicast
/// routes are gone.
#[derive(Clone)]
pub struct Db {
    unicast: DbDataSender<UnicastDbData>,
    mcast: DbDataSender<MulticastDbData>,
}

// All state is held in memory only. Sled-agent's DDM reconciler re-advertises
// underlay prefixes, mg-lower re-advertises tunnel endpoints.
#[derive(Default, Clone)]
pub struct UnicastDbData {
    pub imported: HashSet<Route>,
    pub imported_tunnel: HashSet<TunnelRoute>,
    pub external_peers: BTreeSet<String>,
    pub originated: HashSet<Ipv6Net>,
    pub originated_tunnel: HashSet<TunnelOrigin>,
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Db>()
};

impl Db {
    pub fn new() -> Self {
        Self {
            unicast: DbDataSender::new(),
            mcast: DbDataSender::new(),
        }
    }

    /// Subscribe to unicast updates (see [`Self::watch_mcast`] for multicast).
    pub fn watch(&self) -> watch::Receiver<UnicastDbData> {
        self.unicast.subscribe()
    }

    pub fn imported(&self) -> HashSet<Route> {
        self.unicast.borrow().imported.clone()
    }

    /// Imported routes for which `filter` returns true.
    fn imported_matching(
        &self,
        filter: impl Fn(&Route) -> bool,
    ) -> HashSet<Route> {
        self.unicast
            .borrow()
            .imported
            .iter()
            .filter(|r| filter(r))
            .cloned()
            .collect()
    }

    /// Imported routes learned from the peer at `nexthop`.
    pub fn imported_from(&self, nexthop: Ipv6Addr) -> HashSet<Route> {
        self.imported_matching(|r| r.nexthop == nexthop)
    }

    /// The number of imported routes learned from the peer at `nexthop`.
    pub fn imported_count_from(&self, nexthop: Ipv6Addr) -> usize {
        self.unicast
            .borrow()
            .imported
            .iter()
            .filter(|r| r.nexthop == nexthop)
            .count()
    }

    pub fn imported_tunnel(&self) -> HashSet<TunnelRoute> {
        self.unicast.borrow().imported_tunnel.clone()
    }

    /// The number of imported tunnel routes learned from the peer at
    /// `nexthop`.
    pub fn imported_tunnel_count_from(&self, nexthop: Ipv6Addr) -> usize {
        self.unicast
            .borrow()
            .imported_tunnel
            .iter()
            .filter(|r| r.nexthop == nexthop)
            .count()
    }

    /// Add `routes` to the imported set.
    ///
    /// Returns the path vectors that became reachable. Routes that were
    /// already imported change nothing and are not returned.
    pub fn import(&self, routes: &HashSet<Route>) -> HashSet<PathVector> {
        let mut added_paths = HashSet::new();
        self.unicast.send_if_modified(|d| {
            let mut modified = false;
            for r in routes {
                if d.imported.contains(r) {
                    continue;
                }
                let reachable = d.imported.iter().any(|x| {
                    x.destination == r.destination && x.path == r.path
                });
                d.imported.insert(r.clone());
                modified = true;
                if !reachable {
                    added_paths.insert(PathVector::from(r.clone()));
                }
            }
            modified
        });
        added_paths
    }

    /// Add `routes` to the imported tunnel set.
    ///
    /// Returns the tunnel origins that became reachable.
    pub fn import_tunnel(
        &self,
        routes: &HashSet<TunnelRoute>,
    ) -> HashSet<TunnelOrigin> {
        let mut added_origins = HashSet::new();
        self.unicast.send_if_modified(|d| {
            let mut modified = false;
            for r in routes {
                if d.imported_tunnel.contains(r) {
                    continue;
                }
                let reachable =
                    d.imported_tunnel.iter().any(|x| x.origin == r.origin);
                d.imported_tunnel.insert(*r);
                modified = true;
                if !reachable {
                    added_origins.insert(r.origin);
                }
            }
            modified
        });
        added_origins
    }

    /// Remove `routes` from the imported set.
    ///
    /// Returns the path vectors that are no longer reachable. Routes that
    /// were not imported change nothing and are not returned.
    pub fn delete_import(
        &self,
        routes: &HashSet<Route>,
    ) -> HashSet<PathVector> {
        let mut removed_paths = HashSet::new();
        self.unicast.send_if_modified(|d| {
            let mut modified = false;
            for r in routes {
                if !d.imported.remove(r) {
                    continue;
                }
                modified = true;
                let reachable = d.imported.iter().any(|x| {
                    x.destination == r.destination && x.path == r.path
                });
                if !reachable {
                    removed_paths.insert(PathVector::from(r.clone()));
                }
            }
            modified
        });
        removed_paths
    }

    /// Remove `routes` from the imported tunnel set.
    ///
    /// Returns the tunnel origins that are no longer reachable.
    pub fn delete_import_tunnel(
        &self,
        routes: &HashSet<TunnelRoute>,
    ) -> HashSet<TunnelOrigin> {
        let mut removed_origins = HashSet::new();
        self.unicast.send_if_modified(|d| {
            let mut modified = false;
            for r in routes {
                if !d.imported_tunnel.remove(r) {
                    continue;
                }
                modified = true;
                let reachable =
                    d.imported_tunnel.iter().any(|x| x.origin == r.origin);
                if !reachable {
                    removed_origins.insert(r.origin);
                }
            }
            modified
        });
        removed_origins
    }

    /// Record `prefixes` as locally originated underlay prefixes.
    pub fn originate(&self, prefixes: &HashSet<Ipv6Net>) {
        self.unicast
            .send_modify(|d| d.originated.extend(prefixes.iter().copied()));
    }

    /// Record `origins` as locally originated tunnel endpoints.
    pub fn originate_tunnel(&self, origins: &HashSet<TunnelOrigin>) {
        self.unicast.send_modify(|d| {
            d.originated_tunnel.extend(origins.iter().copied())
        });
    }

    pub fn originated(&self) -> HashSet<Ipv6Net> {
        self.unicast.borrow().originated.clone()
    }

    pub fn originated_count(&self) -> usize {
        self.unicast.borrow().originated.len()
    }

    pub fn originated_tunnel(&self) -> HashSet<TunnelOrigin> {
        self.unicast.borrow().originated_tunnel.clone()
    }

    pub fn originated_tunnel_count(&self) -> usize {
        self.unicast.borrow().originated_tunnel.len()
    }

    /// Remove `prefixes` from the set of locally originated underlay prefixes.
    pub fn withdraw(&self, prefixes: &HashSet<Ipv6Net>) {
        self.unicast.send_modify(|d| {
            for p in prefixes {
                d.originated.remove(p);
            }
        });
    }

    /// Remove `origins` from the set of locally originated tunnel endpoints.
    pub fn withdraw_tunnel(&self, origins: &HashSet<TunnelOrigin>) {
        self.unicast.send_modify(|d| {
            for o in origins {
                d.originated_tunnel.remove(o);
            }
        });
    }

    pub fn remove_nexthop_routes(
        &self,
        nexthop: Ipv6Addr,
    ) -> (HashSet<Route>, HashSet<TunnelRoute>) {
        // Routes are generally held in sets to prevent duplication and provide
        // handy set-algebra operations.
        let mut removed = HashSet::new();
        let mut tnl_removed = HashSet::new();
        self.unicast.send_modify(|d| {
            for x in &d.imported {
                if x.nexthop == nexthop {
                    removed.insert(x.clone());
                }
            }
            for x in &removed {
                d.imported.remove(x);
            }

            for x in &d.imported_tunnel {
                if x.nexthop == nexthop {
                    tnl_removed.insert(*x);
                }
            }
            for x in &tnl_removed {
                d.imported_tunnel.remove(x);
            }
        });
        (removed, tnl_removed)
    }

    pub fn get_external_peers(&self) -> BTreeSet<String> {
        self.unicast.borrow().external_peers.clone()
    }

    pub fn set_external_peers(&mut self, value: BTreeSet<String>) {
        self.unicast.send_modify(|d| d.external_peers = value);
    }
}

impl Default for Db {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema,
)]
pub struct Route {
    pub destination: Ipv6Net,
    pub nexthop: Ipv6Addr,
    pub ifname: String,
    pub path: Vec<String>,
}

impl From<Route> for PathVector {
    fn from(val: Route) -> Self {
        Self {
            destination: val.destination,
            path: val.path,
        }
    }
}

#[derive(Debug, Clone)]
enum EffectiveTunnelRouteSet {
    /// The routes in the contained set are active with priority greater than
    /// zero.
    Active(HashSet<TunnelRoute>),

    /// The routes in the contained set are inactive with a priority equal to
    /// zero.
    Inactive(HashSet<TunnelRoute>),
}

impl EffectiveTunnelRouteSet {
    fn values(&self) -> &HashSet<TunnelRoute> {
        match self {
            EffectiveTunnelRouteSet::Active(s) => s,
            EffectiveTunnelRouteSet::Inactive(s) => s,
        }
    }
}

//NOTE this is the same algorithm as rdb::Db::effective_route set but for
//     tunnel routes. We need to apply the same logic here, but because
//     the server routers get tunnel endpoint information from a disparate
//     set of transit routers that are not in cahoots, we need to calculate
//     the effective set for all the tunneled routes for all endpoints.
pub fn effective_route_set(
    full: &HashSet<TunnelRoute>,
) -> HashSet<TunnelRoute> {
    let mut sets = HashMap::<IpNet, EffectiveTunnelRouteSet>::new();
    for x in full.iter() {
        // The underlying systems clear host bits, so clear them here to make sure
        // our basis of comparison is the same.
        let key = x.origin.overlay_prefix.clear_host();
        match sets.get_mut(&key) {
            Some(set) => {
                if x.origin.metric > 0 {
                    match set {
                        EffectiveTunnelRouteSet::Active(s) => {
                            s.insert(*x);
                        }
                        EffectiveTunnelRouteSet::Inactive(_) => {
                            let mut value = HashSet::new();
                            value.insert(*x);
                            sets.insert(
                                key,
                                EffectiveTunnelRouteSet::Active(value),
                            );
                        }
                    }
                } else {
                    match set {
                        EffectiveTunnelRouteSet::Active(_) => {
                            //Nothing to do here, the active set takes priority
                        }
                        EffectiveTunnelRouteSet::Inactive(s) => {
                            s.insert(*x);
                        }
                    }
                }
            }
            None => {
                let mut value = HashSet::new();
                value.insert(*x);
                if x.origin.metric > 0 {
                    sets.insert(key, EffectiveTunnelRouteSet::Active(value));
                } else {
                    sets.insert(key, EffectiveTunnelRouteSet::Inactive(value));
                }
            }
        }
    }
    let mut result = HashSet::new();
    for xs in sets.values() {
        for x in xs.values() {
            let mut v = *x;
            //NOTE the point of this function is to determine an effective set
            //     of routes based on the metric value to send to a data plane.
            //     So from the data plane's perspective all routes returned
            //     from this function are equally viable. Thus, we set the
            //     metric to zero so there are not hash function differences
            //     on subsequent operations involving the returned set.
            v.origin.metric = 0;
            v.origin.overlay_prefix = v.origin.overlay_prefix.clear_host();
            result.insert(v);
        }
    }
    result
}

#[cfg(test)]
mod test {
    use super::*;
    use pretty_assertions::assert_eq;
    use proptest::prelude::*;
    use std::collections::HashSet;

    #[test]
    fn test_effective_tunnel_route_set() {
        let mut before = HashSet::<TunnelRoute>::new();
        before.insert(TunnelRoute {
            origin: TunnelOrigin {
                overlay_prefix: "0.0.0.0/0".parse().unwrap(),
                boundary_addr: "fd00:a::1".parse().unwrap(),
                vni: 99,
                metric: 0,
            },
            nexthop: "fe80:a::1".parse().unwrap(),
        });
        before.insert(TunnelRoute {
            origin: TunnelOrigin {
                overlay_prefix: "0.0.0.0/0".parse().unwrap(),
                boundary_addr: "fd00:b::1".parse().unwrap(),
                vni: 99,
                metric: 0,
            },
            nexthop: "fe80:b::1".parse().unwrap(),
        });
        let effective_before = effective_route_set(&before);

        let mut after = HashSet::<TunnelRoute>::new();
        after.insert(TunnelRoute {
            origin: TunnelOrigin {
                overlay_prefix: "0.0.0.0/0".parse().unwrap(),
                boundary_addr: "fd00:a::1".parse().unwrap(),
                vni: 99,
                metric: 0,
            },
            nexthop: "fe80:a::1".parse().unwrap(),
        });
        after.insert(TunnelRoute {
            origin: TunnelOrigin {
                overlay_prefix: "0.0.0.0/0".parse().unwrap(),
                boundary_addr: "fd00:b::1".parse().unwrap(),
                vni: 99,
                metric: 100,
            },
            nexthop: "fe80:b::1".parse().unwrap(),
        });
        let effective_after = effective_route_set(&after);

        let to_add: HashSet<TunnelRoute> = effective_after
            .difference(&effective_before)
            .copied()
            .collect();

        let expected_add = HashSet::<TunnelRoute>::new();
        assert_eq!(to_add, expected_add);

        let to_del: HashSet<TunnelRoute> = effective_before
            .difference(&effective_after)
            .copied()
            .collect();

        let mut expected_del = HashSet::<TunnelRoute>::new();
        expected_del.insert(TunnelRoute {
            origin: TunnelOrigin {
                overlay_prefix: "0.0.0.0/0".parse().unwrap(),
                boundary_addr: "fd00:a::1".parse().unwrap(),
                vni: 99,
                metric: 0,
            },
            nexthop: "fe80:a::1".parse().unwrap(),
        });
        assert_eq!(to_del, expected_del);
    }

    fn tnl_route(prefix: &str, tep: &str, metric: u64) -> TunnelRoute {
        TunnelRoute {
            origin: TunnelOrigin {
                overlay_prefix: prefix.parse().unwrap(),
                boundary_addr: tep.parse().unwrap(),
                vni: 99,
                metric,
            },
            nexthop: "fe80::1".parse().unwrap(),
        }
    }

    #[test]
    fn test_effective_tunnel_route_set_groups_by_masked_prefix() {
        let full = HashSet::from([
            tnl_route("10.0.0.1/24", "fd00:a::1", 100),
            tnl_route("10.0.0.2/24", "fd00:b::1", 100),
            tnl_route("10.0.0.3/24", "fd00:c::1", 0),
        ]);
        let expected = HashSet::from([
            tnl_route("10.0.0.0/24", "fd00:a::1", 0),
            tnl_route("10.0.0.0/24", "fd00:b::1", 0),
        ]);
        assert_eq!(effective_route_set(&full), expected);
    }

    #[test]
    fn test_effective_tunnel_route_set_merges_host_bit_variants() {
        let full = HashSet::from([
            tnl_route("fd01::/64", "fd00:a::1", 100),
            tnl_route("fd01::1/64", "fd00:a::1", 100),
            tnl_route("fd01::2/64", "fd00:b::1", 0),
        ]);
        let expected = HashSet::from([tnl_route("fd01::/64", "fd00:a::1", 0)]);
        assert_eq!(effective_route_set(&full), expected);
    }

    fn route(nexthop: &str) -> Route {
        Route {
            destination: "fd00:1::/64".parse().unwrap(),
            nexthop: nexthop.parse().unwrap(),
            ifname: "test0".to_string(),
            path: vec!["server0".to_string()],
        }
    }

    fn path_vector() -> PathVector {
        PathVector {
            destination: "fd00:1::/64".parse().unwrap(),
            path: vec!["server0".to_string()],
        }
    }

    fn tunnel_route(nexthop: &str) -> TunnelRoute {
        TunnelRoute {
            origin: tunnel_origin(),
            nexthop: nexthop.parse().unwrap(),
        }
    }

    fn tunnel_origin() -> TunnelOrigin {
        TunnelOrigin {
            overlay_prefix: "10.0.0.0/24".parse().unwrap(),
            boundary_addr: "fd00:a::1".parse().unwrap(),
            vni: 99,
            metric: 100,
        }
    }

    #[test]
    fn test_import_returns_only_newly_reachable_path_vectors() {
        let db = Db::new();

        assert_eq!(
            db.import(&HashSet::from([route("fe80::1")])),
            HashSet::from([path_vector()]),
        );

        // The same route again changes nothing.
        assert_eq!(
            db.import(&HashSet::from([route("fe80::1")])),
            HashSet::new()
        );

        // The same destination and path through another nexthop is a new
        // route, but the path vector was already reachable.
        assert_eq!(
            db.import(&HashSet::from([route("fe80::2")])),
            HashSet::new()
        );
        assert_eq!(db.imported().len(), 2);
    }

    #[test]
    fn test_delete_import_returns_only_unreachable_path_vectors() {
        let db = Db::new();
        db.import(&HashSet::from([route("fe80::1"), route("fe80::2")]));

        // fe80::2 still provides the path vector.
        assert_eq!(
            db.delete_import(&HashSet::from([route("fe80::1")])),
            HashSet::new(),
        );

        // Deleting a route that isn't imported changes nothing.
        assert_eq!(
            db.delete_import(&HashSet::from([route("fe80::1")])),
            HashSet::new(),
        );

        assert_eq!(
            db.delete_import(&HashSet::from([route("fe80::2")])),
            HashSet::from([path_vector()]),
        );
        assert!(db.imported().is_empty());
    }

    #[test]
    fn test_import_tunnel_returns_only_newly_reachable_origins() {
        let db = Db::new();

        assert_eq!(
            db.import_tunnel(&HashSet::from([tunnel_route("fe80::1")])),
            HashSet::from([tunnel_origin()]),
        );

        // The same route again changes nothing.
        assert_eq!(
            db.import_tunnel(&HashSet::from([tunnel_route("fe80::1")])),
            HashSet::new(),
        );

        // The same origin through another nexthop is a new route, but the
        // origin was already reachable.
        assert_eq!(
            db.import_tunnel(&HashSet::from([tunnel_route("fe80::2")])),
            HashSet::new(),
        );
        assert_eq!(db.imported_tunnel().len(), 2);
    }

    #[test]
    fn test_delete_import_tunnel_returns_only_unreachable_origins() {
        let db = Db::new();
        db.import_tunnel(&HashSet::from([
            tunnel_route("fe80::1"),
            tunnel_route("fe80::2"),
        ]));

        // fe80::2 still provides the origin.
        assert_eq!(
            db.delete_import_tunnel(&HashSet::from([tunnel_route("fe80::1")])),
            HashSet::new(),
        );

        // Deleting a route that isn't imported changes nothing.
        assert_eq!(
            db.delete_import_tunnel(&HashSet::from([tunnel_route("fe80::1")])),
            HashSet::new(),
        );

        assert_eq!(
            db.delete_import_tunnel(&HashSet::from([tunnel_route("fe80::2")])),
            HashSet::from([tunnel_origin()]),
        );
        assert!(db.imported_tunnel().is_empty());
    }

    #[test]
    fn test_import_notifies_watchers_only_on_change() {
        let db = Db::new();
        let mut rx = db.watch();

        db.import(&HashSet::from([route("fe80::1")]));
        assert!(rx.has_changed().unwrap());
        rx.mark_unchanged();

        db.import(&HashSet::from([route("fe80::1")]));
        db.delete_import(&HashSet::from([route("fe80::2")]));
        assert!(!rx.has_changed().unwrap());
    }

    /// An import or a delete of a batch of routes.
    #[derive(Debug, Clone)]
    enum Op<R> {
        Import(HashSet<R>),
        Delete(HashSet<R>),
    }

    /// The nexthops of the generated routes. There are more nexthops than
    /// destinations or paths so that the same destination and path is often
    /// learned through more than one nexthop.
    const NEXTHOPS: [&str; 3] = ["fe80::1", "fe80::2", "fe80::3"];

    fn route_strategy() -> impl Strategy<Value = Route> + Clone {
        let destinations = ["fd00:1::/64", "fd00:2::/64"];
        let paths = [vec!["server0"], vec!["server0", "transit0"]];
        (0..destinations.len(), 0..paths.len(), 0..NEXTHOPS.len()).prop_map(
            move |(d, p, n)| Route {
                destination: destinations[d].parse().unwrap(),
                nexthop: NEXTHOPS[n].parse().unwrap(),
                // An interface goes with each nexthop, as it does for real
                // peers.
                ifname: format!("test{n}"),
                path: paths[p].iter().map(|s| s.to_string()).collect(),
            },
        )
    }

    fn tunnel_route_strategy() -> impl Strategy<Value = TunnelRoute> + Clone {
        let prefixes = ["10.0.0.0/24", "10.1.0.0/24"];
        (0..prefixes.len(), 0..NEXTHOPS.len()).prop_map(move |(p, n)| {
            TunnelRoute {
                origin: TunnelOrigin {
                    overlay_prefix: prefixes[p].parse().unwrap(),
                    boundary_addr: "fd00:a::1".parse().unwrap(),
                    vni: 99,
                    metric: 100,
                },
                nexthop: NEXTHOPS[n].parse().unwrap(),
            }
        })
    }

    fn ops_strategy<R: std::hash::Hash + Eq + std::fmt::Debug + Clone>(
        route: impl Strategy<Value = R> + Clone,
    ) -> impl Strategy<Value = Vec<Op<R>>> {
        let batch = proptest::collection::hash_set(route, 0..4);
        let op = prop_oneof![
            batch.clone().prop_map(Op::Import),
            batch.prop_map(Op::Delete),
        ];
        proptest::collection::vec(op, 0..32)
    }

    fn path_vectors(routes: &HashSet<Route>) -> HashSet<PathVector> {
        routes.iter().cloned().map(PathVector::from).collect()
    }

    fn origins(routes: &HashSet<TunnelRoute>) -> HashSet<TunnelOrigin> {
        routes.iter().map(|r| r.origin).collect()
    }

    proptest! {
        /// `import` returns exactly the path vectors that the call added to
        /// the set of reachable path vectors, and `delete_import` returns
        /// exactly the ones it removed. Watchers are notified only when the
        /// imported set changed.
        #[test]
        fn prop_import_and_delete_return_reachability_changes(
            ops in ops_strategy(route_strategy()),
        ) {
            let db = Db::new();
            let mut rx = db.watch();
            let mut model = HashSet::new();

            for op in ops {
                let model_before = model.clone();
                let before = path_vectors(&model);
                match op {
                    Op::Import(routes) => {
                        let added_paths = db.import(&routes);
                        model.extend(routes);
                        let after = path_vectors(&model);
                        prop_assert_eq!(
                            added_paths,
                            after.difference(&before).cloned().collect(),
                        );
                    }
                    Op::Delete(routes) => {
                        let removed_paths = db.delete_import(&routes);
                        model.retain(|r| !routes.contains(r));
                        let after = path_vectors(&model);
                        prop_assert_eq!(
                            removed_paths,
                            before.difference(&after).cloned().collect(),
                        );
                    }
                }
                prop_assert_eq!(db.imported(), model.clone());
                prop_assert_eq!(rx.has_changed().unwrap(), model != model_before);
                rx.mark_unchanged();
            }
        }

        /// `import_tunnel` and `delete_import_tunnel` return exactly the
        /// tunnel origins that the call made reachable or unreachable.
        /// Watchers are notified only when the imported tunnel set changed.
        #[test]
        fn prop_tunnel_import_and_delete_return_reachability_changes(
            ops in ops_strategy(tunnel_route_strategy()),
        ) {
            let db = Db::new();
            let mut rx = db.watch();
            let mut model = HashSet::new();

            for op in ops {
                let model_before = model.clone();
                let before = origins(&model);
                match op {
                    Op::Import(routes) => {
                        let added_origins = db.import_tunnel(&routes);
                        model.extend(routes);
                        let after = origins(&model);
                        prop_assert_eq!(
                            added_origins,
                            after.difference(&before).copied().collect(),
                        );
                    }
                    Op::Delete(routes) => {
                        let removed_origins = db.delete_import_tunnel(&routes);
                        model.retain(|r| !routes.contains(r));
                        let after = origins(&model);
                        prop_assert_eq!(
                            removed_origins,
                            before.difference(&after).copied().collect(),
                        );
                    }
                }
                prop_assert_eq!(db.imported_tunnel(), model.clone());
                prop_assert_eq!(rx.has_changed().unwrap(), model != model_before);
                rx.mark_unchanged();
            }
        }
    }

    /// Several threads import and delete the same path vector through
    /// different nexthops at the same time, as the exchange servers for two
    /// links to the same transit router can. Over the whole run, the number of
    /// times the path vector became reachable must equal the number of times
    /// it became unreachable. If they differ, a downstream peer was told about
    /// it twice or was never told it went away.
    #[test]
    fn test_concurrent_import_and_delete_balance() {
        const ITERATIONS: usize = 10_000;
        let db = Db::new();
        let barrier = std::sync::Barrier::new(NEXTHOPS.len());

        let (added_paths, removed_paths) = std::thread::scope(|s| {
            let handles: Vec<_> = NEXTHOPS
                .iter()
                .map(|nexthop| {
                    let db = &db;
                    let barrier = &barrier;
                    s.spawn(move || {
                        let routes = HashSet::from([route(nexthop)]);
                        let mut added_paths = 0;
                        let mut removed_paths = 0;
                        barrier.wait();
                        for _ in 0..ITERATIONS {
                            added_paths += db.import(&routes).len();
                            removed_paths += db.delete_import(&routes).len();
                        }
                        (added_paths, removed_paths)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .fold((0, 0), |(a, w), (ta, tw)| (a + ta, w + tw))
        });

        assert!(db.imported().is_empty());
        assert!(added_paths > 0);
        assert_eq!(added_paths, removed_paths);
    }
}
