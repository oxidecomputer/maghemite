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
//! ## Installation
//!
//! [`Mrib::add_routes`] installs `(*,G)` and `(S,G)` routes into `mrib_loc`
//! in the same step that adds them to `mrib_in`.
//!
//! Note: there is no source reachability (RPF) check. Watchers of the MRIB read
//! installed groups from `mrib_loc`.
//!
//! ```text
//! (*,G) and (S,G) routes
//!     |
//!     v
//! add to mrib_in -> install in mrib_loc  (one state lock for the batch)
//!     |
//!     v
//! release the state lock
//!     |
//!     v
//! notify watchers once if any keys changed
//! ```
//!
//! ## Updates and Notifications
//!
//! Adds and removes update both tables as one atomic batch under the
//! state lock.
//!
//! Concurrent operations can notify in a different order from their updates.
//! Notifications list changed keys. Watchers should reread the current tables.
//!
//! ## Lock Ordering
//!
//! The MRIB uses `Mrib::state` and `Mrib::watchers` in separate scopes.
//! Route updates release the state lock before notifying watchers.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, RwLock};

use iddqd::{IdOrdItem, IdOrdMap, id_upcast};
use mg_api_types::rdb::rib::AddressFamily;
use mg_common::{lock, read_lock, write_lock};
use slog::Logger;

use crate::log::rdb_log;
use crate::types::{MribChangeNotification, MulticastRoute, MulticastRouteKey};

/// Log unit for MRIB operations.
const UNIT_MRIB: &str = "mrib";

/// MRIB table mapping multicast route keys to routes.
pub type MribTable = BTreeMap<MulticastRouteKey, MulticastRoute>;

/// The Multicast Routing Information Base.
///
/// In-memory multicast routing tables and the watchers notified of their
/// changes. This follows the unicast RIB pattern.
///
/// The MRIB maintains two tables:
///
/// - `mrib_in`: All configured multicast routes (currently static only).
/// - `mrib_loc`: Installed multicast routes. A route is installed when it is
///   added, ensuring that both tables currently hold the same routes.
///
/// Today, both tables hold one route per [`MulticastRouteKey`].
///
/// NOTE: Dynamically learned routes may later share a key with a static one.
/// In that case, `mrib_in` will need to track each origin's contribution and
/// keep the rest when an origin is removed. `mrib_loc` will still hold at
/// most one installed route per key. Origin tracking does not change the route
/// key.
#[derive(Clone)]
pub(crate) struct Mrib {
    /// One lock covers both tables, so installs and removals do not need to
    /// order multiple locks.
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

    /// Installed multicast routes. See the [`Mrib`] docs.
    mrib_loc: MribTable,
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
    /// [`Self::add_routes`] and [`Self::remove_routes`] do not trigger
    /// notifications.
    ///
    /// [`crate::Db`] calls this once per operation, with all keys that the
    /// operation modified.
    ///
    /// Sends and error logging happen under the read lock. Cleanup looks up
    /// each closed watcher by tag under the write lock. It removes the entry
    /// only if its `Arc` still matches the failed registration.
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

    /// Get the installed MRIB table, optionally filtered by address family.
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

    /// Add or update a batch of multicast routes in both MRIB tables.
    ///
    /// Updates to `mrib_in` and `mrib_loc` are atomic across the batch under
    /// the state lock.
    ///
    /// An upsert of an unchanged route leaves the entry untouched. Otherwise,
    /// the upsert replaces the existing entry with the new route. If `routes`
    /// has a key more than once, the last entry wins.
    ///
    /// Returns the keys whose `mrib_in` or `mrib_loc` entry was modified.
    pub(crate) fn add_routes(
        &self,
        routes: impl IntoIterator<Item = MulticastRoute>,
    ) -> BTreeSet<MulticastRouteKey> {
        let mut state = lock!(self.state);
        let MribState { mrib_in, mrib_loc } = &mut *state;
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
                    changed.insert(key);
                    e.insert(route)
                }
            };
            if install(mrib_loc, entry) {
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
        let mut state = lock!(self.state);
        let MribState { mrib_in, mrib_loc } = &mut *state;
        let mut removed = BTreeSet::new();
        for key in keys {
            let removed_in = mrib_in.remove(key).is_some();
            let removed_loc = mrib_loc.remove(key).is_some();
            if removed_in || removed_loc {
                removed.insert(*key);
            }
        }
        removed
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
        assert_eq!(mrib.loc_mrib(None).len(), 2);
        assert!(mrib.get_route(&key).is_some());
        assert!(mrib.loc_mrib(None).contains_key(&key));
        assert!(mrib.get_route(&key_sg).is_some());
        assert!(mrib.loc_mrib(None).contains_key(&key_sg));

        assert!(mrib.remove_routes(&[key]).contains(&key));
        assert_eq!(mrib.full_mrib(None).len(), 1);
        assert_eq!(mrib.loc_mrib(None).len(), 1);
        assert!(mrib.get_route(&key).is_none());
        assert!(!mrib.loc_mrib(None).contains_key(&key));
        assert!(mrib.get_route(&key_sg).is_some());
        assert!(mrib.loc_mrib(None).contains_key(&key_sg));
    }

    #[test]
    fn test_mrib_loc_matches_in() {
        let mrib = Mrib::new(init_file_logger("mrib_loc_matches_in.log"));
        let source = UnicastAddrV4::new(Ipv4Addr::new(10, 0, 0, 1))
            .expect("valid unicast");
        let keys: Vec<MulticastRouteKey> = (1u8..=4)
            .map(|octet| {
                if octet % 2 == 0 {
                    let group = ExternalMulticastIpv4::new(Ipv4Addr::new(
                        232, 1, 1, octet,
                    ))
                    .expect("valid mcast");
                    MulticastRouteKey::source_specific_v4(source, group)
                } else {
                    let group = ExternalMulticastIp::new(
                        Ipv4Addr::new(225, 1, 1, octet).into(),
                    )
                    .expect("valid mcast");
                    MulticastRouteKey::any_source(group).expect("ASM group")
                }
            })
            .collect();
        let route = |key: MulticastRouteKey| {
            MulticastRoute::new(
                key,
                underlay_group(),
                MulticastSourceProtocol::Static,
            )
        };
        let assert_match = |mrib: &Mrib| {
            assert_eq!(mrib.full_mrib(None), mrib.loc_mrib(None));
        };

        mrib.add_routes(keys.iter().copied().map(route));
        assert_match(&mrib);
        mrib.remove_routes(&keys[..2]);
        assert_match(&mrib);
        mrib.add_routes([route(keys[0])]);
        assert_match(&mrib);
        mrib.remove_routes(&keys);
        assert_match(&mrib);
        assert!(mrib.loc_mrib(None).is_empty());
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
        assert_eq!(mrib.loc_mrib(None).len(), 2);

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

        assert_eq!(mrib.loc_mrib(None).len(), 3);
        let v6_installed = mrib.loc_mrib(Some(AddressFamily::Ipv6));
        assert_eq!(v6_installed.len(), 2);
        assert!(v6_installed.contains_key(&key));
        assert!(v6_installed.contains_key(&key_sg));
        let v4_installed = mrib.loc_mrib(Some(AddressFamily::Ipv4));
        assert_eq!(v4_installed.len(), 1);
        assert!(v4_installed.contains_key(&v4_key));

        assert_eq!(
            mrib.remove_routes(&[key, key_sg, v4_key]),
            BTreeSet::from([key, key_sg, v4_key])
        );
        assert_eq!(mrib.full_mrib(None).len(), 0);
    }
}
