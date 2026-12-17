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

/// A wrapper around a [`watch::Sender`] that only exposes methods relevant
/// to [`Db`].
///
/// The inner watch channel maintains the data in an RwLock. This means that we
/// should hold borrows for as short a time as possible to not block the sender.
#[derive(Clone)]
struct DbDataSender {
    sender: watch::Sender<DbData>,
}

impl DbDataSender {
    pub fn new(sender: watch::Sender<DbData>) -> DbDataSender {
        Self { sender }
    }

    pub fn subscribe(&self) -> watch::Receiver<DbData> {
        self.sender.subscribe()
    }

    pub fn borrow(&self) -> watch::Ref<'_, DbData> {
        self.sender.borrow()
    }

    pub fn send_modify<F>(&self, modify: F)
    where
        F: FnOnce(&mut DbData),
    {
        self.sender.send_modify(modify);
    }

    pub fn send_if_modified<F>(&self, modify: F) -> bool
    where
        F: FnOnce(&mut DbData) -> bool,
    {
        self.sender.send_if_modified(modify)
    }
}

#[derive(Clone)]
pub struct Db {
    data: DbDataSender,
}

// All state is held in memory only. Sled-agent's DDM reconciler re-advertises
// underlay prefixes, mg-lower re-advertises tunnel endpoints.
#[derive(Default, Clone)]
pub struct DbData {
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
            data: DbDataSender::new(watch::Sender::new(DbData::default())),
        }
    }

    /// A receiver that is notified whenever the database changes.
    pub fn watch(&self) -> watch::Receiver<DbData> {
        self.data.subscribe()
    }

    pub fn imported(&self) -> HashSet<Route> {
        self.data.borrow().imported.clone()
    }

    /// Imported routes for which `filter` returns true.
    fn imported_matching(
        &self,
        filter: impl Fn(&Route) -> bool,
    ) -> HashSet<Route> {
        self.data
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
        self.data
            .borrow()
            .imported
            .iter()
            .filter(|r| r.nexthop == nexthop)
            .count()
    }

    pub fn imported_tunnel(&self) -> HashSet<TunnelRoute> {
        self.data.borrow().imported_tunnel.clone()
    }

    /// The number of imported tunnel routes learned from the peer at
    /// `nexthop`.
    pub fn imported_tunnel_count_from(&self, nexthop: Ipv6Addr) -> usize {
        self.data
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
        let mut announced = HashSet::new();
        self.data.send_if_modified(|d| {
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
                    announced.insert(PathVector::from(r.clone()));
                }
            }
            modified
        });
        announced
    }

    /// Add `routes` to the imported tunnel set.
    ///
    /// Returns the tunnel origins that became reachable.
    pub fn import_tunnel(
        &self,
        routes: &HashSet<TunnelRoute>,
    ) -> HashSet<TunnelOrigin> {
        let mut announced = HashSet::new();
        self.data.send_if_modified(|d| {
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
                    announced.insert(r.origin);
                }
            }
            modified
        });
        announced
    }

    /// Remove `routes` from the imported set.
    ///
    /// Returns the path vectors that are no longer reachable. Routes that
    /// were not imported change nothing and are not returned.
    pub fn delete_import(
        &self,
        routes: &HashSet<Route>,
    ) -> HashSet<PathVector> {
        let mut withdrawn = HashSet::new();
        self.data.send_if_modified(|d| {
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
                    withdrawn.insert(PathVector::from(r.clone()));
                }
            }
            modified
        });
        withdrawn
    }

    /// Remove `routes` from the imported tunnel set.
    ///
    /// Returns the tunnel origins that are no longer reachable.
    pub fn delete_import_tunnel(
        &self,
        routes: &HashSet<TunnelRoute>,
    ) -> HashSet<TunnelOrigin> {
        let mut withdrawn = HashSet::new();
        self.data.send_if_modified(|d| {
            let mut modified = false;
            for r in routes {
                if !d.imported_tunnel.remove(r) {
                    continue;
                }
                modified = true;
                let reachable =
                    d.imported_tunnel.iter().any(|x| x.origin == r.origin);
                if !reachable {
                    withdrawn.insert(r.origin);
                }
            }
            modified
        });
        withdrawn
    }

    /// Mark `prefixes` as originated.
    pub fn originate(&self, prefixes: &HashSet<Ipv6Net>) {
        self.data
            .send_modify(|d| d.originated.extend(prefixes.iter().copied()));
    }

    /// Mark `origins` as originated.
    pub fn originate_tunnel(&self, origins: &HashSet<TunnelOrigin>) {
        self.data.send_modify(|d| {
            d.originated_tunnel.extend(origins.iter().copied())
        });
    }

    pub fn originated(&self) -> HashSet<Ipv6Net> {
        self.data.borrow().originated.clone()
    }

    pub fn originated_count(&self) -> usize {
        self.data.borrow().originated.len()
    }

    pub fn originated_tunnel(&self) -> HashSet<TunnelOrigin> {
        self.data.borrow().originated_tunnel.clone()
    }

    pub fn originated_tunnel_count(&self) -> usize {
        self.data.borrow().originated_tunnel.len()
    }

    /// Stop marking `prefixes` as originated.
    pub fn withdraw(&self, prefixes: &HashSet<Ipv6Net>) {
        self.data.send_modify(|d| {
            for p in prefixes {
                d.originated.remove(p);
            }
        });
    }

    /// Stop marking `origins` as originated.
    pub fn withdraw_tunnel(&self, origins: &HashSet<TunnelOrigin>) {
        self.data.send_modify(|d| {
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
        self.data.send_modify(|d| {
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
        self.data.borrow().external_peers.clone()
    }

    pub fn set_external_peers(&mut self, value: BTreeSet<String>) {
        self.data.send_modify(|d| d.external_peers = value);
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
}
