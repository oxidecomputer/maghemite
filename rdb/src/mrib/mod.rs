// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Multicast Routing Information Base (MRIB).
//!
//! The MRIB manages in-memory multicast routing state, including:
//!
//! - `(*,G)` entries (any-source multicast)
//! - `(S,G)` entries (source-specific multicast)
//!
//! ## Selection
//!
//! [`Mrib::add_routes`] inserts `(*,G)` routes into `mrib_loc` without a
//! source lookup.
//! The multicast lower half advertises the selected group via DDM for underlay
//! replication.
//!
//! `(S,G)` routes use the longest prefix in the unicast loc-rib that covers
//! S (default included). A shutdown-only match still counts because unicast
//! [bestpath] continues to select those paths.
//!
//! [bestpath]: crate::bestpath::bestpaths
//!
//! ```text
//! mrib_in: configured (*,G) and (S,G) routes
//!   |
//!   +-- (*,G) --> mrib_in -> mrib_loc
//!   |
//!   +-- (S,G) --> group keys by source S
//!   |               for each chunk of up to 64 keys:
//!   |                 hold the IP family's loc-rib lock
//!   |                 covering prefix for S in the loc-rib?
//!   |                   yes: mrib_in -> mrib_loc
//!   |                   no:  mrib_loc -= keys
//!   |
//!   +-- then: notify modified keys as one batch, if any
//! ```
//!
//! The MRIB selects or withdraws `(S,G)` routes indexed by `S` according to
//! the source's unicast reachability. Group `G` distinguishes among keys
//! sharing a source. No RPF neighbor or incoming interface is derived.
//!
//! ## Updates and Notifications
//!
//! Static adds and removes update `mrib_in` and the source index one batch at
//! a time. An add selects its `(*,G)` routes in the same step. `(S,G)`
//! selection after an add rereads `mrib_in` and only selects keys still
//! present there. Readers can see a partly updated `mrib_loc` during `(S,G)`
//! selection.
//!
//! Concurrent operations can notify in a different order from their updates.
//! Notifications list changed keys. Watchers should reread the current tables.
//!
//! ## Lock Ordering
//!
//! Acquire multiple locks in this order:
//!
//! 1. `Db::rib4_in` or `Db::rib6_in`, when a unicast path also modifies the
//!    loc-rib
//! 2. `Db::rib4_loc` or `Db::rib6_loc`, held across an `(S,G)` source check
//!    and its `mrib_loc` update
//! 3. `Mrib::state` (`mrib_in`, `mrib_loc`, and the source index)
//! 4. `Mrib::watchers`, taken after `Mrib::state` is released
//!
//! The `unicast` module keeps the RIB guards private. Unicast paths release
//! these guards before notifying `Db::watchers` or revalidating the MRIB.
//! For lock preconditions on method calls, see
//! [Static Lock Capabilities for Deadlock Freedom, §4.4][lock-capabilities].
//!
//! [lock-capabilities]: https://homes.cs.washington.edu/~mernst/pubs/lock-capabilities-tr111001.pdf#page=10

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, RwLock};

use iddqd::{IdOrdItem, IdOrdMap, id_upcast};
use mg_api_types::rdb::rib::AddressFamily;
use mg_common::{lock, read_lock, write_lock};
use oxnet::IpNet;
use slog::Logger;
use uuid::Uuid;

use crate::log::rdb_log;
use crate::types::{
    MribChangeNotification, MulticastRoute, MulticastRouteKey,
    MulticastSourceProtocol, RouteOriginFilter, StaticMulticastGroupKey,
};

/// Log unit for MRIB operations.
const UNIT_MRIB: &str = "mrib";

/// MRIB table mapping multicast route keys to routes.
pub type MribTable = BTreeMap<MulticastRouteKey, MulticastRoute>;

/// Extension methods on [`MribTable`] that don't fit on the underlying
/// `BTreeMap`.
pub trait MribTableExt {
    /// Drop routes whose origin does not match `origin`. `None` is a
    /// pass-through.
    fn filter_by_origin(self, origin: Option<RouteOriginFilter>) -> Self;
}

impl MribTableExt for MribTable {
    fn filter_by_origin(mut self, origin: Option<RouteOriginFilter>) -> Self {
        if let Some(origin) = origin {
            self.retain(|_, route| match (origin, route.source_protocol) {
                (
                    RouteOriginFilter::Static,
                    MulticastSourceProtocol::Static,
                ) => true,
                (
                    RouteOriginFilter::Dynamic,
                    MulticastSourceProtocol::Static,
                ) => false,
            });
        }
        self
    }
}

/// The Multicast Routing Information Base.
///
/// In-memory multicast routing tables and the watchers notified of their
/// changes. This follows the unicast RIB pattern.
///
/// The MRIB maintains two tables:
///
/// - `mrib_in`: All configured multicast routes (currently static only).
/// - `mrib_loc`: Routes that passed selection.
///   - A `(*,G)` route is selected when it is added.
///   - An `(S,G)` route is selected when the unicast loc-rib has a prefix
///     that covers source S. The lookup stops at the longest prefix like
///     this (default included), even if all its paths are marked for
///     shutdown.
///
///     This is a next-hop reachability rule in the vein of
///     [RFC 4271 §9.1.2.1][RFC 4271], and not an RPF check. We do not
///     currently track which neighbor or interface resolved source S.
///
/// Today, both tables hold one route per [`MulticastRouteKey`].
///
/// NOTE: Dynamically learned routes may later share a key with a static one.
/// In that case, `mrib_in` will need to track each origin's contribution and
/// keep the rest when an origin is withdrawn. `mrib_loc` will still hold at
/// most one selected route per key. Origin tracking does not change the route
/// key.
///
/// [RFC 4271]: https://www.rfc-editor.org/rfc/rfc4271.html#section-9.1.2.1
#[derive(Clone)]
pub(crate) struct Mrib {
    /// One lock covers both tables and the source index, so selection and
    /// removal actions do not need to order multiple locks.
    state: Arc<Mutex<MribState>>,

    /// Watchers notified of MRIB changes.
    ///
    /// Each registration has its own inner `Arc`. Cleanup in
    /// [`Self::notify`] uses that identity to keep a newer registration
    /// under the same tag.
    watchers: Arc<RwLock<IdOrdMap<WatcherHandle>>>,

    log: Logger,
}

#[derive(Default)]
struct MribState {
    /// All configured multicast routes (currently static only).
    mrib_in: MribTable,

    /// Selected multicast routes. See the [`Mrib`] docs for the selection
    /// rules.
    mrib_loc: MribTable,

    /// Keys of the `(S,G)` routes in `mrib_in`, indexed by source address.
    ///
    /// A unicast prefix mutation finds the routes it affects via a range
    /// query over the prefix's addresses, instead of scanning every route.
    sources: BTreeMap<IpAddr, BTreeSet<MulticastRouteKey>>,
}

struct MribWatcher {
    /// Name that a watcher registers under.
    ///
    /// A later registration with the same tag replaces this one.
    tag: String,
    /// Sends MRIB change notifications to the watcher.
    sender: Sender<MribChangeNotification>,
}

/// A registered watcher, keyed by its tag in [`Mrib::watchers`].
struct WatcherHandle(Arc<MribWatcher>);

impl IdOrdItem for WatcherHandle {
    type Key<'a> = &'a str;

    fn key(&self) -> Self::Key<'_> {
        &self.0.tag
    }

    id_upcast!();
}

/// Remove `key` from the source index.
///
/// A source with no remaining keys associated with it is dropped.
fn unindex(
    sources: &mut BTreeMap<IpAddr, BTreeSet<MulticastRouteKey>>,
    key: &MulticastRouteKey,
) {
    let Some(source) = key.source() else {
        return;
    };
    if let Entry::Occupied(mut e) = sources.entry(source) {
        e.get_mut().remove(key);
        if e.get().is_empty() {
            e.remove();
        }
    }
}

impl MribState {
    fn remove_keys(
        &mut self,
        keys: &[MulticastRouteKey],
    ) -> BTreeSet<MulticastRouteKey> {
        let Self {
            mrib_in,
            mrib_loc,
            sources,
            ..
        } = self;
        keys.iter()
            .filter(|key| {
                let removed_in = mrib_in.remove(key).is_some();
                let removed_loc = mrib_loc.remove(key).is_some();
                if removed_in {
                    unindex(sources, key);
                }
                removed_in || removed_loc
            })
            .copied()
            .collect()
    }
}

/// Insert or refresh `route` in `mrib_loc`.
///
/// Returns `true` if `mrib_loc` was modified.
fn install(mrib_loc: &mut MribTable, route: &MulticastRoute) -> bool {
    match mrib_loc.entry(route.key) {
        Entry::Occupied(mut e) => {
            let changed = e.get() != route;
            if changed {
                e.insert(route.clone());
            }
            changed
        }
        Entry::Vacant(e) => {
            e.insert(route.clone());
            true
        }
    }
}

impl Mrib {
    /// Create an empty MRIB with an empty set of registered watchers.
    pub(crate) fn new(log: Logger) -> Self {
        Self {
            state: Arc::new(Mutex::new(MribState::default())),
            watchers: Arc::new(RwLock::new(IdOrdMap::new())),
            log: log.new(slog::o!("unit" => UNIT_MRIB)),
        }
    }

    /// Register a watcher for MRIB changes.
    ///
    /// A registration under an existing tag replaces the previous watcher.
    ///
    /// NOTE: Each consumer must use its own, unique tag.
    pub(crate) fn watch(
        &self,
        tag: String,
        sender: Sender<MribChangeNotification>,
    ) {
        write_lock!(self.watchers).insert_overwrite(WatcherHandle(Arc::new(
            MribWatcher { tag, sender },
        )));
    }

    /// Notify all watchers of MRIB changes.
    ///
    /// [`Self::add_routes`], [`Self::remove_routes`], and
    /// [`Self::set_source_reachable`] do not trigger notifications.
    ///
    /// [`crate::Db`] calls this once per operation, with all keys that the
    /// operation modified.
    ///
    /// Sends happen under the read lock. A watcher whose channel has closed
    /// is logged and then removed under the write lock, matched by its `Arc`
    /// and not its tag. A consumer that re-registers under the same tag
    /// between the send and the removal holds a new `Arc` and is kept.
    pub(crate) fn notify(&self, n: MribChangeNotification) {
        let mut closed = Vec::new();
        for WatcherHandle(watcher) in read_lock!(self.watchers).iter() {
            if let Err(e) = watcher.sender.send(n.clone()) {
                rdb_log!(
                    self,
                    error,
                    "failed to send MRIB change notification to watcher \
                     {}: {e}",
                    watcher.tag;
                    "message" => "mrib_change_notification",
                    "message_contents" => format!("{n}"),
                    "error" => format!("{e}")
                );
                closed.push(Arc::clone(watcher));
            }
        }
        if !closed.is_empty() {
            let mut watchers = write_lock!(self.watchers);
            for closed in &closed {
                if watchers
                    .get(closed.tag.as_str())
                    .is_some_and(|current| Arc::ptr_eq(&current.0, closed))
                {
                    watchers.remove(closed.tag.as_str());
                }
            }
        }
    }

    /// Get the MRIB input table, optionally filtered by address family.
    pub(crate) fn full_mrib(&self, af: Option<AddressFamily>) -> MribTable {
        let state = lock!(self.state);
        Self::filter_routes(&state.mrib_in, af)
    }

    /// Get the selected MRIB table, optionally filtered by address family.
    pub(crate) fn loc_mrib(&self, af: Option<AddressFamily>) -> MribTable {
        let state = lock!(self.state);
        Self::filter_routes(&state.mrib_loc, af)
    }

    fn filter_routes(
        table: &MribTable,
        af: Option<AddressFamily>,
    ) -> MribTable {
        let filter = |route: &&MulticastRoute| -> bool {
            matches!(
                (af, &route.key),
                (None, _)
                    | (Some(AddressFamily::Ipv4), MulticastRouteKey::V4(_))
                    | (Some(AddressFamily::Ipv6), MulticastRouteKey::V6(_))
            )
        };

        table
            .values()
            .filter(filter)
            .map(|route| (route.key, route.clone()))
            .collect()
    }

    /// Get a specific multicast route from `mrib_in`.
    ///
    /// Returns a cloned [`MulticastRoute`] if present.
    pub(crate) fn get_route(
        &self,
        key: &MulticastRouteKey,
    ) -> Option<MulticastRoute> {
        lock!(self.state).mrib_in.get(key).cloned()
    }

    /// Get a specific multicast route from `mrib_loc` (selected routes).
    ///
    /// Returns a cloned [`MulticastRoute`], if present.
    pub(crate) fn get_selected_route(
        &self,
        key: &MulticastRouteKey,
    ) -> Option<MulticastRoute> {
        lock!(self.state).mrib_loc.get(key).cloned()
    }

    /// Select or withdraw `(S,G)` routes according to their shared source's
    /// reachability.
    ///
    /// If the source is reachable, each route in `keys` is installed or
    /// refreshed in `mrib_loc` from its current `mrib_in` entry. Otherwise, or
    /// if a key is no longer in `mrib_in`, the key is removed from `mrib_loc`.
    ///
    /// All reads and updates in the batch share one table lock.
    ///
    /// Returns the keys whose `mrib_loc` entry was modified.
    pub(crate) fn set_source_reachable(
        &self,
        keys: &[MulticastRouteKey],
        reachable: bool,
    ) -> BTreeSet<MulticastRouteKey> {
        let mut state = lock!(self.state);
        let MribState {
            mrib_in, mrib_loc, ..
        } = &mut *state;
        let mut changed = BTreeSet::new();
        for key in keys {
            let modified = match mrib_in.get(key) {
                Some(route) if reachable => install(mrib_loc, route),
                _ => mrib_loc.remove(key).is_some(),
            };
            if modified {
                changed.insert(*key);
            }
        }
        changed
    }

    /// Add or update a batch of multicast routes in `mrib_in`.
    ///
    /// The same state lock covers the whole batch here and in
    /// [`Self::remove_routes`].
    ///
    /// An upsert of an unchanged route leaves the entry untouched. Otherwise,
    /// the upsert replaces the existing entry with the new route. If `routes`
    /// has a key more than once, the last entry wins.
    ///
    /// The same lock also covers `mrib_loc` updates for `(*,G)` routes.
    /// The caller (`Db`) selects `(S,G)` routes.
    ///
    /// Returns the keys whose `mrib_in` or `mrib_loc` entry was modified.
    pub(crate) fn add_routes(
        &self,
        routes: impl IntoIterator<Item = MulticastRoute>,
    ) -> BTreeSet<MulticastRouteKey> {
        let mut state = lock!(self.state);
        let MribState {
            mrib_in,
            mrib_loc,
            sources,
        } = &mut *state;
        let mut changed = BTreeSet::new();
        for route in routes {
            let key = route.key;
            let entry = match mrib_in.entry(key) {
                Entry::Occupied(mut e) => {
                    if *e.get() != route {
                        e.insert(route);
                        changed.insert(key);
                    }
                    e.into_mut()
                }
                Entry::Vacant(e) => {
                    if let Some(source) = key.source() {
                        sources.entry(source).or_default().insert(key);
                    }
                    changed.insert(key);
                    e.insert(route)
                }
            };
            if key.source().is_none() && install(mrib_loc, entry) {
                changed.insert(key);
            }
        }
        changed
    }

    /// Remove multicast routes from both `mrib_in` and `mrib_loc`.
    ///
    /// Returns the keys removed from either table.
    pub(crate) fn remove_routes(
        &self,
        keys: &[MulticastRouteKey],
    ) -> BTreeSet<MulticastRouteKey> {
        lock!(self.state).remove_keys(keys)
    }

    /// Remove the `keys` that were installed under `group_id`.
    ///
    /// Returns the keys removed from either table for which the `keys` exist.
    pub(crate) fn remove_group_routes(
        &self,
        group_id: Uuid,
        keys: &[MulticastRouteKey],
    ) -> BTreeSet<MulticastRouteKey> {
        let mut state = lock!(self.state);
        let keys: Vec<MulticastRouteKey> = keys
            .iter()
            .filter(|key| {
                state
                    .mrib_in
                    .get(key)
                    .is_some_and(|route| route.group_id == Some(group_id))
            })
            .copied()
            .collect();
        state.remove_keys(&keys)
    }

    /// Remove each group's routes that were installed under the group's ID.
    ///
    /// Returns the keys removed from either table.
    pub(crate) fn remove_groups(
        &self,
        groups: &[StaticMulticastGroupKey],
    ) -> BTreeSet<MulticastRouteKey> {
        let groups: HashSet<StaticMulticastGroupKey> =
            groups.iter().copied().collect();
        let mut state = lock!(self.state);
        let keys: Vec<MulticastRouteKey> = state
            .mrib_in
            .iter()
            .filter_map(|(key, route)| {
                let group_id = route.group_id?;
                let group = StaticMulticastGroupKey {
                    group: key.group(),
                    group_id,
                };
                groups.contains(&group).then_some(*key)
            })
            .collect();
        state.remove_keys(&keys)
    }

    /// Group the `(S,G)` keys in `mrib_in` by source.
    ///
    /// `prefixes` selects which sources are returned:
    ///
    /// - `None`: every source
    /// - `Some(prefixes)`: sources covered by any prefix in the set
    /// - `Some` with an empty set: no sources
    ///
    /// Sources are found with one range query per prefix over the source
    /// index. A prefix already covered by an earlier one in the set is
    /// skipped.
    pub(crate) fn source_specific_keys(
        &self,
        prefixes: Option<&BTreeSet<IpNet>>,
    ) -> BTreeMap<IpAddr, Vec<MulticastRouteKey>> {
        let state = lock!(self.state);
        let collect = |keys: &BTreeSet<MulticastRouteKey>| {
            keys.iter().copied().collect::<Vec<_>>()
        };
        let Some(prefixes) = prefixes else {
            return state
                .sources
                .iter()
                .map(|(source, keys)| (*source, collect(keys)))
                .collect();
        };

        let mut grouped = BTreeMap::new();
        let mut cover: Option<&IpNet> = None;
        for prefix in prefixes {
            if cover.is_some_and(|c| prefix.is_subnet_of(c)) {
                continue;
            }
            cover = Some(prefix);
            let range: RangeInclusive<IpAddr> = match prefix {
                IpNet::V4(p) => p.first_addr().into()..=p.last_addr().into(),
                IpNet::V6(p) => p.first_addr().into()..=p.last_addr().into(),
            };
            for (source, keys) in state.sources.range(range) {
                grouped.entry(*source).or_insert_with(|| collect(keys));
            }
        }
        grouped
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::mpsc::channel;

    use mg_common::log::*;

    use super::*;
    use crate::test::underlay_group;
    use crate::types::{
        ExternalMulticastIp, ExternalMulticastIpv4, ExternalMulticastIpv6,
        MulticastSourceProtocol, UnicastAddrV4, UnicastAddrV6,
    };

    #[test]
    fn test_mrib_watchers() {
        let log = init_file_logger("mrib_watcher_test.log");
        let mrib = Mrib::new(log);

        let (tx, rx) = channel();
        mrib.watch("test-watcher".to_string(), tx);

        let group = ExternalMulticastIp::new("225.3.3.3".parse().unwrap())
            .expect("valid mcast");
        let key = MulticastRouteKey::any_source(group).expect("ASM group");
        let route = MulticastRoute::new(
            key,
            underlay_group(),
            MulticastSourceProtocol::Static,
        );

        // The caller batches notifications after updating the tables.
        assert!(mrib.add_routes([route]).contains(&key));
        assert!(mrib.remove_routes(&[key]).contains(&key));
        assert!(rx.try_recv().is_err());

        mrib.notify(MribChangeNotification::from(key));
        let notification = rx.try_recv().expect("receive notification");
        assert_eq!(notification.changed.len(), 1);
        assert!(notification.changed.contains(&key));
    }

    #[test]
    fn test_mrib_watch_replaces_same_tag() {
        let log = init_file_logger("mrib_watcher_replace_test.log");
        let mrib = Mrib::new(log);

        let (dead_tx, dead_rx) = channel();
        mrib.watch("same-tag".to_string(), dead_tx);
        drop(dead_rx);

        let (live_tx, live_rx) = channel();
        mrib.watch("same-tag".to_string(), live_tx);
        assert_eq!(read_lock!(mrib.watchers).len(), 1);

        let group = ExternalMulticastIp::new("225.6.6.6".parse().unwrap())
            .expect("valid mcast");
        let key = MulticastRouteKey::any_source(group).expect("ASM group");

        mrib.notify(MribChangeNotification::from(key));
        assert_eq!(read_lock!(mrib.watchers).len(), 1);
        assert!(live_rx.try_recv().unwrap().changed.contains(&key));

        mrib.notify(MribChangeNotification::from(key));
        assert!(live_rx.try_recv().unwrap().changed.contains(&key));
    }

    #[test]
    fn test_mrib_notify_reaps_on_closed_watcher() {
        let log = init_file_logger("mrib_watcher_reap_test.log");
        let mrib = Mrib::new(log);

        let (dead_tx, dead_rx) = channel();
        mrib.watch("dead".to_string(), dead_tx);
        drop(dead_rx);

        let (live_tx, live_rx) = channel();
        mrib.watch("live".to_string(), live_tx);
        assert_eq!(read_lock!(mrib.watchers).len(), 2);

        let group = ExternalMulticastIp::new("225.7.7.7".parse().unwrap())
            .expect("valid mcast");
        let key = MulticastRouteKey::any_source(group).expect("ASM group");

        mrib.notify(MribChangeNotification::from(key));
        assert!(live_rx.try_recv().unwrap().changed.contains(&key));

        let watchers = read_lock!(mrib.watchers);
        assert_eq!(watchers.len(), 1);
        assert!(watchers.get("live").is_some());
    }

    #[test]
    fn test_mrib_in_vs_loc() {
        let log = init_file_logger("mrib_in_loc_test.log");
        let mrib = Mrib::new(log);

        let group = ExternalMulticastIp::new("225.4.4.4".parse().unwrap())
            .expect("valid mcast");
        let key = MulticastRouteKey::any_source(group).expect("ASM group");
        let route = MulticastRoute::new(
            key,
            underlay_group(),
            MulticastSourceProtocol::Static,
        );

        mrib.add_routes([route]);

        let source = UnicastAddrV4::new(Ipv4Addr::new(10, 0, 0, 1))
            .expect("valid unicast");
        let group_v4 = ExternalMulticastIpv4::new(Ipv4Addr::new(225, 4, 4, 4))
            .expect("valid mcast");
        let key_sg = MulticastRouteKey::source_specific_v4(source, group_v4);
        mrib.add_routes([MulticastRoute::new(
            key_sg,
            underlay_group(),
            MulticastSourceProtocol::Static,
        )]);

        assert_eq!(mrib.full_mrib(None).len(), 2);
        assert_eq!(mrib.loc_mrib(None).len(), 1);
        assert!(mrib.get_route(&key).is_some());
        assert!(mrib.get_selected_route(&key).is_some());
        assert!(mrib.get_route(&key_sg).is_some());
        assert!(mrib.get_selected_route(&key_sg).is_none());

        assert!(mrib.remove_routes(&[key]).contains(&key));
        assert_eq!(mrib.full_mrib(None).len(), 1);
        assert_eq!(mrib.loc_mrib(None).len(), 0);
        assert!(mrib.get_route(&key).is_none());
        assert!(mrib.get_selected_route(&key).is_none());
        assert!(mrib.get_route(&key_sg).is_some());
    }

    #[test]
    fn test_mrib_source_idx() {
        let log = init_file_logger("mrib_source_idx_test.log");
        let mrib = Mrib::new(log);

        let shared = UnicastAddrV4::new(Ipv4Addr::new(10, 1, 1, 1))
            .expect("valid unicast");
        let other = UnicastAddrV4::new(Ipv4Addr::new(10, 2, 2, 2))
            .expect("valid unicast");
        let keys: Vec<MulticastRouteKey> =
            [(shared, 1u8), (shared, 2), (other, 3)]
                .into_iter()
                .map(|(source, octet)| {
                    let group = ExternalMulticastIpv4::new(Ipv4Addr::new(
                        232, 1, 1, octet,
                    ))
                    .expect("valid mcast");
                    MulticastRouteKey::source_specific_v4(source, group)
                })
                .collect();
        for key in &keys {
            mrib.add_routes([MulticastRoute::new(
                *key,
                underlay_group(),
                MulticastSourceProtocol::Static,
            )]);
        }
        let any_source = MulticastRouteKey::any_source(
            ExternalMulticastIp::new("225.1.1.1".parse().unwrap())
                .expect("valid mcast"),
        )
        .expect("ASM group");
        mrib.add_routes([MulticastRoute::new(
            any_source,
            underlay_group(),
            MulticastSourceProtocol::Static,
        )]);

        assert_eq!(mrib.source_specific_keys(None).len(), 2);

        let covering: BTreeSet<IpNet> =
            BTreeSet::from(["10.1.0.0/16".parse().unwrap()]);
        let grouped = mrib.source_specific_keys(Some(&covering));
        assert_eq!(grouped.len(), 1);
        assert_eq!(grouped[&IpAddr::from(shared)], keys[..2]);

        let nested: BTreeSet<IpNet> = BTreeSet::from([
            "10.0.0.0/8".parse().unwrap(),
            "10.1.0.0/16".parse().unwrap(),
            "10.2.2.0/24".parse().unwrap(),
        ]);
        let grouped = mrib.source_specific_keys(Some(&nested));
        assert_eq!(grouped.len(), 2);
        assert_eq!(grouped[&IpAddr::from(shared)], keys[..2]);
        assert_eq!(grouped[&IpAddr::from(other)], keys[2..]);

        let unrelated: BTreeSet<IpNet> =
            BTreeSet::from(["192.0.2.0/24".parse().unwrap()]);
        assert!(mrib.source_specific_keys(Some(&unrelated)).is_empty());

        let v6_default: BTreeSet<IpNet> =
            BTreeSet::from(["::/0".parse().unwrap()]);
        assert!(mrib.source_specific_keys(Some(&v6_default)).is_empty());

        let v6_source =
            UnicastAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
                .expect("valid unicast");
        let v6_group = ExternalMulticastIpv6::new(Ipv6Addr::new(
            0xff3e, 0, 0, 0, 0, 0, 0x8000, 1,
        ))
        .expect("valid mcast");
        let v6_key = MulticastRouteKey::source_specific_v6(v6_source, v6_group);
        mrib.add_routes([MulticastRoute::new(
            v6_key,
            underlay_group(),
            MulticastSourceProtocol::Static,
        )]);

        let mixed: BTreeSet<IpNet> = BTreeSet::from([
            "10.1.0.0/16".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ]);
        let grouped = mrib.source_specific_keys(Some(&mixed));
        assert_eq!(grouped.len(), 2);
        assert_eq!(grouped[&IpAddr::from(shared)], keys[..2]);
        assert_eq!(grouped[&IpAddr::from(v6_source)], [v6_key]);

        mrib.remove_routes(&keys[..1]);
        let grouped = mrib.source_specific_keys(None);
        assert_eq!(grouped[&IpAddr::from(shared)], keys[1..2]);

        mrib.remove_routes(&keys);
        mrib.remove_routes(&[v6_key]);
        assert!(mrib.source_specific_keys(None).is_empty());
    }

    #[test]
    fn test_mrib_set_source_reachable() {
        let log = init_file_logger("mrib_reachable_test.log");
        let mrib = Mrib::new(log);

        let source = UnicastAddrV4::new(Ipv4Addr::new(10, 0, 0, 7))
            .expect("valid unicast");
        let group = ExternalMulticastIpv4::new(Ipv4Addr::new(232, 7, 7, 7))
            .expect("valid mcast");
        let key = MulticastRouteKey::source_specific_v4(source, group);
        let route = MulticastRoute::new(
            key,
            underlay_group(),
            MulticastSourceProtocol::Static,
        );

        mrib.add_routes([route]);
        assert!(mrib.get_selected_route(&key).is_none());

        mrib.set_source_reachable(&[key], true);
        assert!(mrib.get_selected_route(&key).is_some());

        mrib.set_source_reachable(&[key], false);
        assert!(mrib.get_selected_route(&key).is_none());

        mrib.set_source_reachable(&[key], true);
        assert!(mrib.get_selected_route(&key).is_some());

        mrib.remove_routes(&[key]);
        assert!(mrib.source_specific_keys(None).is_empty());
        mrib.set_source_reachable(&[key], true);
        assert!(mrib.get_selected_route(&key).is_none());
        assert_eq!(mrib.loc_mrib(None).len(), 0);
    }

    #[test]
    fn test_mrib_ipv6_groups() {
        let log = init_file_logger("mrib_v6_test.log");
        let mrib = Mrib::new(log);

        // IPv6 any-source multicast route (*,G)
        let group = ExternalMulticastIp::new("ff0e::1".parse().unwrap())
            .expect("valid mcast");
        let key = MulticastRouteKey::any_source(group).expect("ASM group");
        let route = MulticastRoute::new(
            key,
            underlay_group(),
            MulticastSourceProtocol::Static,
        );

        mrib.add_routes([route]);
        assert!(mrib.get_route(&key).is_some());

        // IPv6 source-specific multicast route (S,G)
        let source =
            UnicastAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
                .expect("valid unicast");
        let group_v6 = ExternalMulticastIpv6::new(Ipv6Addr::new(
            0xff0e, 0, 0, 0, 0, 0, 0, 1,
        ))
        .expect("valid mcast");
        let key_sg = MulticastRouteKey::source_specific_v6(source, group_v6);
        let route_sg = MulticastRoute::new(
            key_sg,
            underlay_group(),
            MulticastSourceProtocol::Static,
        );

        mrib.add_routes([route_sg]);
        assert_eq!(mrib.full_mrib(None).len(), 2);

        let v6_routes = mrib.full_mrib(Some(AddressFamily::Ipv6));
        assert_eq!(v6_routes.len(), 2);
        let v4_routes = mrib.full_mrib(Some(AddressFamily::Ipv4));
        assert!(v4_routes.is_empty());
        assert_eq!(mrib.loc_mrib(None).len(), 1);

        let v4_key = MulticastRouteKey::any_source(
            ExternalMulticastIp::new("225.1.1.1".parse().unwrap())
                .expect("valid mcast"),
        )
        .expect("ASM group");
        mrib.add_routes([MulticastRoute::new(
            v4_key,
            underlay_group(),
            MulticastSourceProtocol::Static,
        )]);
        assert_eq!(mrib.full_mrib(None).len(), 3);
        assert_eq!(mrib.full_mrib(Some(AddressFamily::Ipv6)).len(), 2);
        let v4_routes = mrib.full_mrib(Some(AddressFamily::Ipv4));
        assert_eq!(v4_routes.len(), 1);
        assert!(v4_routes.contains_key(&v4_key));

        assert_eq!(mrib.loc_mrib(None).len(), 2);
        let v6_selected = mrib.loc_mrib(Some(AddressFamily::Ipv6));
        assert_eq!(v6_selected.len(), 1);
        assert!(v6_selected.contains_key(&key));
        let v4_selected = mrib.loc_mrib(Some(AddressFamily::Ipv4));
        assert_eq!(v4_selected.len(), 1);
        assert!(v4_selected.contains_key(&v4_key));

        assert_eq!(
            mrib.remove_routes(&[key, key_sg, v4_key]),
            BTreeSet::from([key, key_sg, v4_key])
        );
        assert_eq!(mrib.full_mrib(None).len(), 0);
    }
}
