// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The routing database (rdb).
//!
//! This is the maghemite routing database. The routing database holds both
//! volatile and non-volatile information. Non-volatile information is stored
//! in a sled key-value store that is persisted to disk via flush operations.
//! Volatile information is stored in in-memory data structures such as hash
//! sets.
use crate::error::Error;
use crate::log::rdb_log;
use crate::mrib::{Mrib, MribTable};
use crate::types::*;
use chrono::Utc;
use mg_api_types::bfd::BfdPeerConfig;
use mg_api_types::bgp::peer::PeerId;
use mg_api_types::rdb::neighbor::{BgpNeighborInfo, BgpUnnumberedNeighborInfo};
use mg_api_types::rdb::path::Path;
use mg_api_types::rdb::rib::AddressFamily;
use mg_api_types::rdb::router::BgpRouterInfo;
use mg_api_types_versions::v11::static_routes::{StaticRoute4, StaticRoute6};
use mg_api_types_versions::v12;
use mg_common::{lock, read_lock, write_lock};
use oxnet::{Ipv4Net, Ipv6Net};
use serde::de::DeserializeOwned;
use sled::Tree;
use slog::{Logger, error};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU8;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{sleep, spawn};

use unicast::{PathRemoval, UnicastRib};

/// Log unit for persistence operations.
pub(crate) const UNIT_PERSISTENT: &str = "persistent";
const UNIT_RIB: &str = "rib";

/// The handle used to open a persistent key-value tree for BGP IPv4 origin
/// information.
const BGP_ORIGIN4: &str = "bgp_origin";

/// The handle used to open a persistent key-value tree for BGP IPv6 origin
/// information.
const BGP_ORIGIN6: &str = "bgp_origin6";

/// The handle used to open a persistent key-value tree for BGP router
/// information.
const BGP_ROUTER: &str = "bgp_router";

/// The handle used to open a persistent key-value tree for BGP neighbor
/// information.
const BGP_NEIGHBOR: &str = "bgp_neighbor";

/// The handle used to open a persistent key-value tree for BGP neighbor
/// information.
const BGP_UNNUMBERED_NEIGHBOR: &str = "bgp_unnumbered_neighbor";

/// The handle used to open a persistent key-value tree for settings
/// information.
const SETTINGS: &str = "settings";

/// The handle used to open a persistent key-value tree for IPv4 static routes.
const STATIC4_ROUTES: &str = "static4_routes";

/// The handle used to open a persistent key-value tree for IPv6 static routes.
const STATIC6_ROUTES: &str = "static6_routes";

/// Key used in settings tree for tunnel endpoint setting
const TEP_KEY: &str = "tep";

/// The handle used to open a persistent key-value tree for BFD neighbor
/// information.
const BFD_NEIGHBOR: &str = "bfd_neighbor";

/// Key used in settings tree for bestpath fanout setting
const BESTPATH_FANOUT: &str = "bestpath_fanout";

/// Default bestpath fanout value, i.e., the maximum number of ECMP paths
/// in the RIB.
const DEFAULT_BESTPATH_FANOUT: NonZeroU8 = NonZeroU8::MIN;

use crate::rib::{Rib, Rib4, Rib6, RibPrefix, RibPrefixV4, RibPrefixV6};

/// The central routing information base. Both persistent an volatile route
/// information is managed through this structure.
#[derive(Clone)]
pub struct Db {
    /// A sled database handle where persistent routing information is stored.
    persistent: sled::Db,

    /// IPv4 unicast RIB.
    ///
    /// It contains the routes learned from BGP or added as
    /// static routes, the paths bestpath selects from them, and the fanout it
    /// runs with.
    rib4: UnicastRib<RibPrefixV4>,

    /// IPv6 unicast RIB, as `rib4`.
    rib6: UnicastRib<RibPrefixV6>,

    /// Maximum number of paths bestpath can select per prefix.
    ///
    /// [`Db::set_bestpath_fanout`] holds the lock across the sled write,
    /// flush, and both IP families' recomputations, applying concurrent
    /// updates in the same order to sled and the RIBs.
    ///
    /// It releases the lock before notifying watchers.
    ///
    /// Note: clones of `Db` share this setting.
    fanout: Arc<Mutex<NonZeroU8>>,

    /// Multicast routing information base (MRIB).
    mrib: Mrib,

    /// A generation number for the overall data store.
    generation: Arc<AtomicU64>,

    /// A set of watchers that are notified when changes to the data store occur.
    watchers: Arc<RwLock<Vec<Watcher>>>,

    /// Reaper for stale BGP paths.
    ///
    /// It is detached from the unicast RIBs; see the TODO on [`Reaper`].
    reaper: Arc<Reaper>,

    /// Switch slot reported from MGS.
    /// Information is not available until first successful communication with MGS.
    slot: Arc<RwLock<Option<u16>>>,

    log: Logger,
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Db>()
};

/// Width in bytes of the ASN prefix prepended to keys in router-scoped trees
/// (neighbors, originated prefixes). Scoping every per-router key by ASN keeps
/// state belonging to distinct routers from colliding in the shared sled trees
/// and lets a router's state be enumerated/dropped with a single prefix scan.
const ASN_KEY_LEN: usize = 4;

/// Prepend `asn` to `key`, producing the on-disk key for a router-scoped entry.
fn asn_scoped_key(asn: u32, key: &[u8]) -> Vec<u8> {
    let mut buf = asn.to_be_bytes().to_vec();
    buf.extend_from_slice(key);
    buf
}

/// Strip the ASN prefix from a router-scoped key, yielding the inner key bytes.
fn strip_asn(key: &[u8]) -> &[u8] {
    &key[ASN_KEY_LEN..]
}

/// Remove every entry in `tree` scoped to `asn`.
fn remove_asn_scoped(tree: &sled::Tree, asn: u32) -> Result<(), Error> {
    for item in tree.scan_prefix(asn.to_be_bytes()) {
        let (key, _) = item?;
        tree.remove(key)?;
    }
    Ok(())
}

#[derive(Clone)]
struct Watcher {
    tag: String,
    sender: Sender<PrefixChangeNotification>,
}

// TODO we need bulk operations with atomic semantics here.
impl Db {
    /// Create a new routing database that stores persistent data at `path`.
    pub fn new(path: &str, log: Logger) -> Result<Self, Error> {
        let rib_loc = Arc::new(Mutex::new(Rib::new()));
        let persistent = sled::open(path)?;
        let fanout = match read_bestpath_fanout(&persistent) {
            Ok(fanout) => fanout,
            Err(e @ Error::DbValue(_)) => {
                slog::warn!(
                    log,
                    "failed to read bestpath fanout, using default";
                    "component" => crate::COMPONENT_RDB,
                    "module" => crate::MOD_DB,
                    "unit" => UNIT_PERSISTENT,
                    "default" => DEFAULT_BESTPATH_FANOUT.get(),
                    "error" => format!("{e}")
                );
                DEFAULT_BESTPATH_FANOUT
            }
            Err(e) => return Err(e),
        };
        let db = Self {
            persistent,
            rib4: UnicastRib::new(fanout),
            rib6: UnicastRib::new(fanout),
            fanout: Arc::new(Mutex::new(fanout)),
            mrib: Mrib::new(log.clone()),
            generation: Arc::new(AtomicU64::new(0)),
            watchers: Arc::new(RwLock::new(Vec::new())),
            reaper: Reaper::new(rib_loc),
            slot: Arc::new(RwLock::new(None)),
            log,
        };

        db.load_static_routes()?;
        db.reaper.run();

        Ok(db)
    }

    pub fn set_reaper_interval(&self, interval: std::time::Duration) {
        *lock!(self.reaper.interval) = interval;
    }

    pub fn set_reaper_stale_max(&self, stale_max: chrono::Duration) {
        *lock!(self.reaper.stale_max) = stale_max;
    }

    /// Register a routing databse watcher.
    pub fn watch(&self, tag: String, sender: Sender<PrefixChangeNotification>) {
        write_lock!(self.watchers).push(Watcher { tag, sender });
    }

    fn notify(&self, n: PrefixChangeNotification) {
        for Watcher { tag, sender } in read_lock!(self.watchers).iter() {
            if let Err(e) = sender.send(n.clone()) {
                rdb_log!(
                    self,
                    error,
                    "failed to send prefix change notification to watcher {tag}: {e}";
                    "unit" => UNIT_RIB,
                    "message" => "prefix_change_notification",
                    "message_contents" => format!("{n}"),
                    "error" => format!("{e}")
                );
            }
        }
    }

    fn loc_rib4(&self) -> Rib4 {
        self.rib4.loc_snapshot()
    }

    fn loc_rib6(&self) -> Rib6 {
        self.rib6.loc_snapshot()
    }

    pub fn loc_rib(&self, af: Option<AddressFamily>) -> Rib {
        match af {
            Some(AddressFamily::Ipv4) => self
                .loc_rib4()
                .into_iter()
                .map(|(p4, paths)| (RibPrefix::from(p4), paths))
                .collect(),

            Some(AddressFamily::Ipv6) => self
                .loc_rib6()
                .into_iter()
                .map(|(p6, paths)| (RibPrefix::from(p6), paths))
                .collect(),

            None => {
                let mut rib: Rib = self
                    .loc_rib4()
                    .into_iter()
                    .map(|(p4, paths)| (RibPrefix::from(p4), paths))
                    .collect();
                rib.extend(
                    self.loc_rib6()
                        .into_iter()
                        .map(|(p6, paths)| (RibPrefix::from(p6), paths)),
                );
                rib
            }
        }
    }

    fn full_rib4(&self) -> Rib4 {
        self.rib4.in_snapshot()
    }

    fn full_rib6(&self) -> Rib6 {
        self.rib6.in_snapshot()
    }

    pub fn full_rib(&self, af: Option<AddressFamily>) -> Rib {
        match af {
            Some(AddressFamily::Ipv4) => self
                .full_rib4()
                .into_iter()
                .map(|(p4, paths)| (RibPrefix::from(p4), paths))
                .collect(),
            Some(AddressFamily::Ipv6) => self
                .full_rib6()
                .into_iter()
                .map(|(p6, paths)| (RibPrefix::from(p6), paths))
                .collect(),
            None => {
                let mut rib: Rib = self
                    .full_rib4()
                    .into_iter()
                    .map(|(p4, paths)| (RibPrefix::from(p4), paths))
                    .collect();
                rib.extend(
                    self.full_rib6()
                        .into_iter()
                        .map(|(p6, paths)| (RibPrefix::from(p6), paths)),
                );
                rib
            }
        }
    }

    pub fn add_bgp_router(
        &self,
        asn: u32,
        info: BgpRouterInfo,
    ) -> Result<(), Error> {
        let tree = self.persistent.open_tree(BGP_ROUTER)?;
        let key = asn.to_string();
        let value = serde_json::to_string(&info)?;
        tree.insert(key.as_str(), value.as_str())?;
        tree.flush()?;
        Ok(())
    }

    pub fn remove_bgp_router(&self, asn: u32) -> Result<(), Error> {
        let tree = self.persistent.open_tree(BGP_ROUTER)?;
        let key = asn.to_string();
        tree.remove(key.as_str())?;
        tree.flush()?;
        Ok(())
    }

    pub fn get_bgp_routers(
        &self,
    ) -> Result<BTreeMap<u32, BgpRouterInfo>, Error> {
        let tree = self.persistent.open_tree(BGP_ROUTER)?;
        let result = tree
            .scan_prefix(vec![])
            .filter_map(|item| {
                let (key, value) = match item {
                    Ok(item) => item,
                    Err(ref e) => {
                        rdb_log!(self,
                            error,
                            "error fetching bgp router entry {item:?}: {e}";
                            "unit" => UNIT_PERSISTENT
                        );
                        return None;
                    }
                };
                let key = match String::from_utf8_lossy(&key).parse() {
                    Ok(item) => item,
                    Err(e) => {
                        rdb_log!(self,
                            error,
                            "error parsing bgp router entry key {key:?}: {e}";
                            "unit" => UNIT_PERSISTENT
                        );
                        return None;
                    }
                };
                let value = String::from_utf8_lossy(&value);
                let value: BgpRouterInfo = match serde_json::from_str(&value) {
                    Ok(item) => item,
                    Err(e) => {
                        rdb_log!(self,
                            error,
                            "error parsing bgp router entry value {value:?}: {e}";
                            "unit" => UNIT_PERSISTENT
                        );
                        return None;
                    }
                };
                Some((key, value))
            })
            .collect();
        Ok(result)
    }

    pub fn add_bgp_neighbor(&self, nbr: BgpNeighborInfo) -> Result<(), Error> {
        let tree = self.persistent.open_tree(BGP_NEIGHBOR)?;
        let key = asn_scoped_key(nbr.asn, nbr.host.ip().to_string().as_bytes());
        let value = serde_json::to_string(&nbr)?;
        tree.insert(key, value.as_str())?;
        tree.flush()?;
        Ok(())
    }

    pub fn add_unnumbered_bgp_neighbor(
        &self,
        nbr: BgpUnnumberedNeighborInfo,
    ) -> Result<(), Error> {
        let tree = self.persistent.open_tree(BGP_UNNUMBERED_NEIGHBOR)?;
        let key = asn_scoped_key(nbr.asn, nbr.interface.as_bytes());
        let value = serde_json::to_string(&nbr)?;
        tree.insert(key, value.as_str())?;
        tree.flush()?;
        Ok(())
    }

    pub fn remove_unnumbered_bgp_neighbor(
        &self,
        asn: Asn,
        interface: &str,
    ) -> Result<(), Error> {
        let tree = self.persistent.open_tree(BGP_UNNUMBERED_NEIGHBOR)?;
        tree.remove(asn_scoped_key(asn.as_u32(), interface.as_bytes()))?;
        tree.flush()?;
        Ok(())
    }

    pub fn remove_bgp_neighbor(
        &self,
        asn: Asn,
        addr: IpAddr,
    ) -> Result<(), Error> {
        let tree = self.persistent.open_tree(BGP_NEIGHBOR)?;
        tree.remove(asn_scoped_key(asn.as_u32(), addr.to_string().as_bytes()))?;
        tree.flush()?;
        Ok(())
    }

    pub fn get_bgp_neighbors(&self) -> Result<Vec<BgpNeighborInfo>, Error> {
        let tree = self.persistent.open_tree(BGP_NEIGHBOR)?;
        let result = tree
            .scan_prefix(vec![])
            .filter_map(|item| {
                let (_key, value) = match item {
                    Ok(item) => item,
                    Err(ref e) => {
                        rdb_log!(
                            self,
                            error,
                            "error fetching bgp neighbor entry {item:?}: {e}";
                            "unit" => UNIT_PERSISTENT
                        );
                        return None;
                    }
                };
                let value = String::from_utf8_lossy(&value);
                let value: BgpNeighborInfo = match serde_json::from_str(&value)
                {
                    Ok(item) => item,
                    Err(ref e) => {
                        rdb_log!(
                            self,
                            error,
                            "error parsing bgp neighbor entry value {value:?}: {e}";
                            "unit" => UNIT_PERSISTENT
                        );
                        return None;
                    }
                };
                Some(value)
            })
            .collect();
        Ok(result)
    }

    pub fn get_unnumbered_bgp_neighbors(
        &self,
    ) -> Result<Vec<BgpUnnumberedNeighborInfo>, Error> {
        let tree = self.persistent.open_tree(BGP_UNNUMBERED_NEIGHBOR)?;
        let result = tree
            .scan_prefix(vec![])
            .filter_map(|item| {
                let (_key, value) = match item {
                    Ok(item) => item,
                    Err(ref e) => {
                        rdb_log!(
                            self,
                            error,
                            "error fetching unnumbered bgp neighbor entry {item:?}: {e}";
                            "unit" => UNIT_PERSISTENT
                        );
                        return None;
                    }
                };
                let value = String::from_utf8_lossy(&value);
                let value: BgpUnnumberedNeighborInfo = match serde_json::from_str(&value)
                {
                    Ok(item) => item,
                    Err(ref e) => {
                        rdb_log!(
                            self,
                            error,
                            "error parsing unnumbered bgp neighbor entry value {value:?}: {e}";
                            "unit" => UNIT_PERSISTENT
                        );
                        return None;
                    }
                };
                Some(value)
            })
            .collect();
        Ok(result)
    }

    pub fn add_bfd_neighbor(&self, cfg: BfdPeerConfig) -> Result<(), Error> {
        let tree = self.persistent.open_tree(BFD_NEIGHBOR)?;
        let key = cfg.peer.to_string();
        // Use the fixed v12 identifiers for persistent storage.
        let value = serde_json::to_string(&v12::bfd::BfdPeerConfig::from(cfg))?;
        tree.insert(key.as_str(), value.as_str())?;
        tree.flush()?;
        Ok(())
    }

    pub fn remove_bfd_neighbor(&self, addr: IpAddr) -> Result<(), Error> {
        let tree = self.persistent.open_tree(BFD_NEIGHBOR)?;
        let key = addr.to_string();
        tree.remove(key)?;
        tree.flush()?;
        Ok(())
    }

    pub fn get_bfd_neighbors(&self) -> Result<Vec<BfdPeerConfig>, Error> {
        let tree = self.persistent.open_tree(BFD_NEIGHBOR)?;
        let result = tree
            .scan_prefix(vec![])
            .filter_map(|item| {
                let (_key, value) = match item {
                    Ok(item) => item,
                    Err(ref e) => {
                        rdb_log!(
                            self,
                            error,
                            "error parsing bfd entry {item:?}: {e}";
                            "unit" => UNIT_PERSISTENT
                        );
                        return None;
                    }
                };
                let value = String::from_utf8_lossy(&value);
                let value: v12::bfd::BfdPeerConfig =
                    match serde_json::from_str(&value) {
                        Ok(item) => item,
                        Err(ref e) => {
                            rdb_log!(
                                self,
                                error,
                                "error parsing bfd entry value {value:?}: {e}";
                                "unit" => UNIT_PERSISTENT,
                                "error" => format!("{e}")
                            );
                            return None;
                        }
                    };
                Some(BfdPeerConfig::from(value))
            })
            .collect();
        Ok(result)
    }

    pub fn create_origin4(
        &self,
        asn: Asn,
        ps: &[Ipv4Net],
    ) -> Result<(), Error> {
        rdb_log!(self, info,
            "create origin4 (asn {asn}): {ps:?}";
            "unit" => UNIT_PERSISTENT
        );

        let current = self.get_origin4(asn)?;
        if !current.is_empty() {
            return Err(Error::Conflict("origin already exists".to_string()));
        }

        self.set_origin4(asn, ps)
    }

    pub fn set_origin4(&self, asn: Asn, ps: &[Ipv4Net]) -> Result<(), Error> {
        let asn = asn.as_u32();
        let tree = self.persistent.open_tree(BGP_ORIGIN4)?;
        remove_asn_scoped(&tree, asn)?;
        for p in ps.iter() {
            tree.insert(asn_scoped_key(asn, &p.db_key()), "")?;
        }
        tree.flush()?;
        Ok(())
    }

    pub fn clear_origin4(&self, asn: Asn) -> Result<(), Error> {
        let asn = asn.as_u32();
        let tree = self.persistent.open_tree(BGP_ORIGIN4)?;
        remove_asn_scoped(&tree, asn)?;
        tree.flush()?;
        Ok(())
    }

    pub fn get_origin4(&self, asn: Asn) -> Result<Vec<Ipv4Net>, Error> {
        let asn = asn.as_u32();
        let tree = self.persistent.open_tree(BGP_ORIGIN4)?;
        let result = tree
            .scan_prefix(asn.to_be_bytes())
            .filter_map(|item| {
                let (key, _value) = match item {
                    Ok(item) => item,
                    Err(ref e) => {
                        rdb_log!(
                            self,
                            error,
                            "error fetching bgp origin entry {item:?}: {e}";
                            "unit" => UNIT_PERSISTENT
                        );
                        return None;
                    }
                };
                Some(match Ipv4Net::from_db_key(strip_asn(&key)) {
                    Ok(item) => item,
                    Err(ref e) => {
                        rdb_log!(
                            self,
                            error,
                            "error parsing bgp origin entry value {key:?}: {e}";
                            "unit" => UNIT_PERSISTENT
                        );
                        return None;
                    }
                })
            })
            .collect();
        Ok(result)
    }

    pub fn create_origin6(
        &self,
        asn: Asn,
        ps: &[Ipv6Net],
    ) -> Result<(), Error> {
        let current = self.get_origin6(asn)?;
        if !current.is_empty() {
            return Err(Error::Conflict("origin already exists".to_string()));
        }

        self.set_origin6(asn, ps)
    }

    pub fn set_origin6(&self, asn: Asn, ps: &[Ipv6Net]) -> Result<(), Error> {
        let asn = asn.as_u32();
        let tree = self.persistent.open_tree(BGP_ORIGIN6)?;
        remove_asn_scoped(&tree, asn)?;
        for p in ps.iter() {
            tree.insert(asn_scoped_key(asn, &p.db_key()), "")?;
        }
        tree.flush()?;
        Ok(())
    }

    pub fn clear_origin6(&self, asn: Asn) -> Result<(), Error> {
        let asn = asn.as_u32();
        let tree = self.persistent.open_tree(BGP_ORIGIN6)?;
        remove_asn_scoped(&tree, asn)?;
        tree.flush()?;
        Ok(())
    }

    pub fn get_origin6(&self, asn: Asn) -> Result<Vec<Ipv6Net>, Error> {
        let asn = asn.as_u32();
        let tree = self.persistent.open_tree(BGP_ORIGIN6)?;
        let result = tree
            .scan_prefix(asn.to_be_bytes())
            .filter_map(|item| {
                let (key, _value) = match item {
                    Ok(item) => item,
                    Err(ref e) => {
                        rdb_log!(
                            self,
                            error,
                            "error fetching bgp origin entry {item:?}: {e}";
                            "unit" => UNIT_PERSISTENT
                        );
                        return None;
                    }
                };
                Some(match Ipv6Net::from_db_key(strip_asn(&key)) {
                    Ok(item) => item,
                    Err(e) => {
                        rdb_log!(
                            self,
                            error,
                            "error parsing bgp origin entry value {key:?}: {e}";
                            "unit" => UNIT_PERSISTENT
                        );
                        return None;
                    }
                })
            })
            .collect();
        Ok(result)
    }

    pub fn get_prefix_paths(&self, prefix: &RibPrefix) -> Vec<Path> {
        match prefix {
            RibPrefix::V4(p4) => self.rib4.in_paths(*p4),
            RibPrefix::V6(p6) => self.rib6.in_paths(*p6),
        }
    }

    pub fn get_selected_prefix_paths(&self, prefix: &RibPrefix) -> Vec<Path> {
        match prefix {
            RibPrefix::V4(p4) => self.rib4.loc_paths(*p4),
            RibPrefix::V6(p6) => self.rib6.loc_paths(*p6),
        }
    }

    fn add_prefix_path(&self, prefix: RibPrefix, path: &Path) {
        match prefix {
            RibPrefix::V4(prefix) => self.rib4.add_path(prefix, path),
            RibPrefix::V6(prefix) => self.rib6.add_path(prefix, path),
        }
    }

    fn add_static_routes_to_tree(
        &self,
        tree: Tree,
        routes: &[StaticRouteKey],
        pcn: &mut PrefixChangeNotification,
    ) -> Result<(), Error> {
        let mut route_keys = Vec::new();

        for route in routes {
            route_keys.push(route.sled_key()?);
        }

        tree.transaction(|tx_db| {
            for key in &route_keys {
                tx_db.insert(key.as_str(), "")?;
            }
            Ok(())
        })?;
        tree.flush()?;

        for route in routes {
            self.add_prefix_path(route.prefix, &Path::from(*route));
            pcn.changed.insert(route.prefix);
        }

        Ok(())
    }

    /// Persist static unicast routes to sled and add them to the RIB.
    ///
    /// # Errors
    ///
    /// Returns an error on a sled storage or key failure.
    ///
    /// IPv4 routes are added before IPv6 ones:
    ///
    /// - On IPv4 write failure, the call returns before the IPv6 write
    ///   happens.
    /// - On IPv6 write failure, the IPv4 routes stay in sled and the RIB, and
    ///   watchers are still notified of their prefixes.
    /// - If a flush fails after the transaction commits, the rows remain in
    ///   sled, but the RIB does not get their paths until a retry or the next
    ///   startup.
    pub fn add_static_routes(
        &self,
        routes: &[StaticRouteKey],
    ) -> Result<(), Error> {
        let mut pcn = PrefixChangeNotification::default();
        let (routes4, routes6) = routes.iter().cloned().fold(
            (Vec::new(), Vec::new()),
            |(mut v4, mut v6), srk| {
                match srk.prefix {
                    RibPrefix::V4(_) => v4.push(srk),
                    RibPrefix::V6(_) => v6.push(srk),
                }
                (v4, v6)
            },
        );

        let res = [(STATIC4_ROUTES, routes4), (STATIC6_ROUTES, routes6)]
            .into_iter()
            .try_for_each(|(tree_name, routes)| {
                let tree = self.persistent.open_tree(tree_name)?;
                self.add_static_routes_to_tree(tree, &routes, &mut pcn)
            });

        if !pcn.changed.is_empty() {
            self.notify(pcn);
        }
        res
    }

    pub fn add_bgp_prefixes(&self, prefixes: &[RibPrefix], path: Path) {
        let mut pcn = PrefixChangeNotification::default();
        for prefix in prefixes {
            self.add_prefix_path(*prefix, &path);
            pcn.changed.insert(*prefix);
        }
        self.notify(pcn);
    }

    fn get_static_from_tree<T: DeserializeOwned + Into<StaticRoute>>(
        &self,
        tree: Tree,
    ) -> Vec<StaticRouteKey> {
        tree.scan_prefix(vec![])
            .filter_map(|item| {
                let (key, _) = match item {
                    Ok(item) => item,
                    Err(e) => {
                        rdb_log!(
                            self,
                            error,
                            "error fetching static route entry: {e}";
                            "unit" => UNIT_PERSISTENT
                        );
                        return None;
                    }
                };

                let key_str = String::from_utf8_lossy(&key);
                match serde_json::from_str::<T>(&key_str) {
                    Ok(item) => {
                        let route: StaticRoute = item.into();
                        if !route.prefix.is_network_address() {
                            rdb_log!(
                                self,
                                error,
                                "skipping static route entry {key_str:?} \
                                 with host bits set";
                                "unit" => UNIT_PERSISTENT
                            );
                            return None;
                        }
                        Some(StaticRouteKey::with_host_cleared(route))
                    }
                    Err(e) => {
                        rdb_log!(
                            self,
                            error,
                            "error parsing static route entry {key_str:?}: {e}";
                            "unit" => UNIT_PERSISTENT
                        );
                        None
                    }
                }
            })
            .collect()
    }

    pub fn get_static(
        &self,
        af: Option<AddressFamily>,
    ) -> Result<Vec<StaticRouteKey>, Error> {
        match af {
            Some(AddressFamily::Ipv4) => {
                let tree = self.persistent.open_tree(STATIC4_ROUTES)?;
                Ok(self.get_static_from_tree::<StaticRoute4>(tree))
            }
            Some(AddressFamily::Ipv6) => {
                let tree = self.persistent.open_tree(STATIC6_ROUTES)?;
                Ok(self.get_static_from_tree::<StaticRoute6>(tree))
            }
            None => {
                let tree = self.persistent.open_tree(STATIC4_ROUTES)?;
                let mut routes =
                    self.get_static_from_tree::<StaticRoute4>(tree);
                let tree = self.persistent.open_tree(STATIC6_ROUTES)?;
                routes.extend(self.get_static_from_tree::<StaticRoute6>(tree));
                Ok(routes)
            }
        }
    }

    pub fn get_static4_count(&self) -> Result<usize, Error> {
        let tree = self.persistent.open_tree(STATIC4_ROUTES)?;
        Ok(tree.len())
    }

    pub fn get_static_nexthop4_count(&self) -> Result<usize, Error> {
        let entries = self.get_static(Some(AddressFamily::Ipv4))?;
        let mut nexthops = BTreeSet::new();
        for e in entries {
            nexthops.insert(e.nexthop);
        }
        Ok(nexthops.len())
    }

    pub fn get_static6_count(&self) -> Result<usize, Error> {
        let tree = self.persistent.open_tree(STATIC6_ROUTES)?;
        Ok(tree.len())
    }

    pub fn get_static_nexthop6_count(&self) -> Result<usize, Error> {
        let entries = self.get_static(Some(AddressFamily::Ipv6))?;
        let mut nexthops = BTreeSet::new();
        for e in entries {
            nexthops.insert(e.nexthop);
        }
        Ok(nexthops.len())
    }

    pub fn set_nexthop_shutdown(&self, nexthop: IpAddr, shutdown: bool) {
        let mod4 = self.rib4.set_nexthop_shutdown(nexthop, shutdown);
        let mod6 = self.rib6.set_nexthop_shutdown(nexthop, shutdown);

        let mut pcn = PrefixChangeNotification::default();
        pcn.changed.extend(mod4.into_iter().map(RibPrefix::from));
        pcn.changed.extend(mod6.into_iter().map(RibPrefix::from));
        if !pcn.changed.is_empty() {
            self.notify(pcn);
        }
    }

    fn remove_prefix_path(&self, prefix: RibPrefix, path: &Path) {
        match prefix {
            RibPrefix::V4(prefix) => {
                self.rib4.remove_paths(&[prefix], PathRemoval::Exact(path));
            }
            RibPrefix::V6(prefix) => {
                self.rib6.remove_paths(&[prefix], PathRemoval::Exact(path));
            }
        }
    }

    fn remove_bgp_peer_paths(
        &self,
        prefixes: &[RibPrefix],
        peer: &PeerId,
    ) -> Vec<RibPrefix> {
        // split prefixes into v4 and v6 groups. this allows us to lock the v4
        // and v6 RIBs independently, preventing operations for one protocol
        // from inhibiting the other.
        let (prefixes4, prefixes6) = prefixes.iter().cloned().fold(
            (Vec::new(), Vec::new()),
            |(mut v4, mut v6), prefix| {
                match prefix {
                    RibPrefix::V4(p4) => v4.push(p4),
                    RibPrefix::V6(p6) => v6.push(p6),
                }
                (v4, v6)
            },
        );

        let mod4 = self
            .rib4
            .remove_paths(&prefixes4, PathRemoval::BgpPeer(peer));
        let mod6 = self
            .rib6
            .remove_paths(&prefixes6, PathRemoval::BgpPeer(peer));

        mod4.into_iter()
            .map(RibPrefix::from)
            .chain(mod6.into_iter().map(RibPrefix::from))
            .collect()
    }

    // TODO: Move `rib_priority` out of the sled key and into the value itself.
    // The key should then only capture the prefix, nexthop, and VLAN ID (static
    // routes in the sled have no interface).
    //
    // Adding the same route at a new `rib_priority` replaces the RIB path,
    // and sled keeps both rows intact. Deleting at a different priority can
    // remove the RIB path, leaving the sled row behind. Replaying on restart
    // can restore an old priority or bring back a deleted route.
    fn remove_static_routes_from_tree(
        &self,
        tree: Tree,
        routes: &[StaticRouteKey],
    ) -> Result<(), Error> {
        let mut pcn = PrefixChangeNotification::default();
        pcn.changed.extend(routes.iter().map(|route| route.prefix));

        let route_keys = routes
            .iter()
            .map(StaticRouteKey::sled_key)
            .collect::<Result<Vec<_>, _>>()?;

        tree.transaction(|tx_db| {
            for key in &route_keys {
                tx_db.remove(key.as_str())?;
            }
            Ok(())
        })?;
        tree.flush()?;

        for route in routes {
            self.remove_prefix_path(route.prefix, &Path::from(*route));
        }

        if !pcn.changed.is_empty() {
            self.notify(pcn);
        }
        Ok(())
    }

    /// Remove static unicast routes from sled and the RIB.
    ///
    /// # Errors
    ///
    /// Returns an error on a sled storage or key failure.
    ///
    /// IPv4 routes are removed before IPv6 ones:
    ///
    /// - On IPv4 removal failure, the call returns before the IPv6 removal
    ///   happens.
    /// - On IPv6 removal failure, the IPv4 removals stay around.
    /// - If a flush fails after the transaction commits, the rows stay deleted
    ///   in sled, while the RIB keeps their paths until a retry or the next
    ///   startup.
    pub fn remove_static_routes(
        &self,
        routes: &[StaticRouteKey],
    ) -> Result<(), Error> {
        let (routes4, routes6) = routes.iter().fold(
            (Vec::new(), Vec::new()),
            |(mut r4, mut r6), srk| {
                match srk.prefix {
                    RibPrefix::V4(_) => r4.push(*srk),
                    RibPrefix::V6(_) => r6.push(*srk),
                }
                (r4, r6)
            },
        );

        {
            let tree = self.persistent.open_tree(STATIC4_ROUTES)?;
            self.remove_static_routes_from_tree(tree, &routes4)?;
        }
        {
            let tree = self.persistent.open_tree(STATIC6_ROUTES)?;
            self.remove_static_routes_from_tree(tree, &routes6)?;
        }

        Ok(())
    }

    fn load_static_routes(&self) -> Result<(), Error> {
        let mut pcn = PrefixChangeNotification::default();
        // Replay in key order: the same path can be stored at more than one
        // `rib_priority` (see the TODO above `remove_static_routes_from_tree`),
        // with last writer wins semantics. On replay, the last writer is the
        // highest `rib_priority`.
        let mut routes = self.get_static(None)?;
        routes.sort_unstable();
        for route in routes {
            self.add_prefix_path(route.prefix, &Path::from(route));
            pcn.changed.insert(route.prefix);
        }

        if !pcn.changed.is_empty() {
            self.notify(pcn);
        }

        Ok(())
    }

    // for each route in @prefixes, remove all bgp paths learned from @peer
    pub fn remove_bgp_prefixes(&self, prefixes: &[RibPrefix], peer: &PeerId) {
        let mut pcn = PrefixChangeNotification::default();
        pcn.changed
            .extend(self.remove_bgp_peer_paths(prefixes, peer));
        if !pcn.changed.is_empty() {
            self.notify(pcn);
        }
    }

    // wrapper for remove_bgp_prefixes to handle the "all routes" corner case.
    // e.g. when peer is deleted or exits Established state
    pub fn remove_bgp_prefixes_from_peer(&self, peer: &PeerId) {
        // TODO(ipv6): call this just for enabled address-families.
        // no need to walk the full rib for an AF that isn't affected
        let peer_routes4: Vec<_> =
            self.full_rib4().into_keys().map(RibPrefix::from).collect();
        let peer_routes6: Vec<_> =
            self.full_rib6().into_keys().map(RibPrefix::from).collect();
        self.remove_bgp_prefixes(&peer_routes4, peer);
        self.remove_bgp_prefixes(&peer_routes6, peer);
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    pub fn get_tep_addr(&self) -> Result<Option<Ipv6Addr>, Error> {
        let tree = self.persistent.open_tree(SETTINGS)?;
        let result = tree.get(TEP_KEY)?;
        let value = match result {
            Some(value) => value,
            None => return Ok(None),
        };
        let octets: [u8; 16] = (*value).try_into().map_err(|_| {
            Error::DbValue(format!(
                "rdb: tep length error exepcted 16 bytes found {}",
                value.len(),
            ))
        })?;

        Ok(Some(Ipv6Addr::from(octets)))
    }

    pub fn set_tep_addr(&self, addr: Ipv6Addr) -> Result<(), Error> {
        let tree = self.persistent.open_tree(SETTINGS)?;
        let key = addr.octets();
        tree.insert(TEP_KEY, &key)?;
        tree.flush()?;
        Ok(())
    }

    /// Get the configured bestpath fanout.
    pub fn get_bestpath_fanout(&self) -> NonZeroU8 {
        *lock!(self.fanout)
    }

    /// Persist `fanout` and rerun bestpath for both IP address families.
    ///
    /// # Errors
    ///
    /// Returns an error if the sled insert or flush fails. The RIBs keep the
    /// previous fanout in that case, though a failed flush can still leave the
    /// new value in sled to be loaded for the next start.
    pub fn set_bestpath_fanout(&self, fanout: NonZeroU8) -> Result<(), Error> {
        let mut current = lock!(self.fanout);
        let tree = self.persistent.open_tree(SETTINGS)?;
        tree.insert(BESTPATH_FANOUT, &[fanout.get()])?;
        tree.flush()?;
        *current = fanout;
        let changed4 = self.rib4.recompute(fanout);
        let changed6 = self.rib6.recompute(fanout);
        drop(current);

        let mut pcn = PrefixChangeNotification::default();
        pcn.changed
            .extend(changed4.into_iter().map(RibPrefix::from));
        pcn.changed
            .extend(changed6.into_iter().map(RibPrefix::from));
        if !pcn.changed.is_empty() {
            self.notify(pcn);
        }
        Ok(())
    }

    pub fn mark_bgp_peer_stale4(&self, peer: PeerId) {
        self.rib4.mark_bgp_peer_stale(peer);
    }

    pub fn mark_bgp_peer_stale6(&self, peer: PeerId) {
        self.rib6.mark_bgp_peer_stale(peer);
    }

    pub fn slot(&self) -> Option<u16> {
        match self.slot.read() {
            Ok(v) => *v,
            Err(e) => {
                error!(self.log, "unable to read switch slot"; "error" => %e);
                None
            }
        }
    }

    pub fn set_slot(&mut self, slot: Option<u16>) {
        let mut value = self.slot.write().unwrap();
        *value = slot;
    }

    fn notify_mrib(&self, changed: BTreeSet<MulticastRouteKey>) {
        if !changed.is_empty() {
            self.mrib.notify(MribChangeNotification { changed });
        }
    }

    /// Add or update multicast routes in the MRIB.
    ///
    /// If multiple routes share a key then only the last one is used.
    pub fn add_mcast_routes(
        &self,
        routes: impl IntoIterator<Item = MulticastRoute>,
    ) {
        let routes: BTreeMap<_, _> = routes
            .into_iter()
            .map(|route| {
                // This exhaustive pattern ensures that adding a variant to
                // `MulticastSourceProtocol` causes a compile error.
                //
                // TODO: Handle dynamically learned origins (IGMP, MLD) here.
                let MulticastSourceProtocol::Static { .. } =
                    route.source_protocol;
                (route.key, route)
            })
            .collect();
        self.notify_mrib(self.mrib.add_routes(routes.into_values()));
    }

    /// Remove multicast routes added under `group_id`.
    pub fn remove_group_mcast_routes(
        &self,
        group_id: uuid::Uuid,
        keys: &[MulticastRouteKey],
    ) {
        self.notify_mrib(self.mrib.remove_group_routes(group_id, keys));
    }

    /// Remove every route of each group added under its group ID.
    pub fn remove_mcast_groups(&self, groups: &[StaticMulticastGroupKey]) {
        self.notify_mrib(self.mrib.remove_groups(groups));
    }

    /// Get all static multicast routes from the MRIB.
    pub fn get_static_mcast_routes(&self) -> Vec<MulticastRoute> {
        self.mrib
            .get_routes(None)
            .into_values()
            .filter(|route| {
                matches!(
                    route.source_protocol,
                    MulticastSourceProtocol::Static { .. }
                )
            })
            .collect()
    }

    /// Get a multicast route from the MRIB.
    pub fn get_mcast_route(
        &self,
        key: &MulticastRouteKey,
    ) -> Option<MulticastRoute> {
        self.mrib.get_route(key)
    }

    /// Get the MRIB route table, optionally filtered by address family.
    ///
    /// `None` includes both address families.
    pub fn get_mcast_routes(&self, af: Option<AddressFamily>) -> MribTable {
        self.mrib.get_routes(af)
    }

    /// Register a watcher for MRIB changes.
    pub fn watch_mrib(
        &self,
        tag: String,
        sender: Sender<MribChangeNotification>,
    ) {
        self.mrib.watch(tag, sender);
    }

    pub fn mark_bgp_peer_stale(&self, peer: PeerId, af: AddressFamily) {
        match af {
            AddressFamily::Ipv4 => self.mark_bgp_peer_stale4(peer.clone()),
            AddressFamily::Ipv6 => self.mark_bgp_peer_stale6(peer),
        }
    }
}

// TODO: Ever since the rib4/rib6 split in #533, the reaper scans a table that
// doesn't receive writes. Paths marked stale on route refresh are never
// reaped (the markers also only exist in the loc tables of `rib4`/`rib6`, where
// bestpath can't see/use them). Rewiring it in means reaping from their
// `rib_in` tables, rerunning bestpath, and notifying watchers. The outcome
// of reaping just the loc-RIBs gets undone by the next `update_prefix`.
struct Reaper {
    interval: Mutex<std::time::Duration>,
    stale_max: Mutex<chrono::Duration>,
    rib: Arc<Mutex<Rib>>,
}

impl Reaper {
    fn new(rib: Arc<Mutex<Rib>>) -> Arc<Self> {
        Arc::new(Self {
            interval: Mutex::new(std::time::Duration::from_millis(100)),
            stale_max: Mutex::new(chrono::Duration::new(1, 0).unwrap()),
            rib,
        })
    }

    fn run(self: &Arc<Self>) {
        let s = self.clone();
        spawn(move || {
            loop {
                s.reap();
                sleep(*lock!(s.interval));
            }
        });
    }

    fn reap(self: &Arc<Self>) {
        self.rib
            .lock()
            .unwrap()
            .iter_mut()
            .for_each(|(_prefix, paths)| {
                paths.retain(|p| {
                    p.bgp
                        .as_ref()
                        .map(|b| {
                            b.stale
                                .map(|s| {
                                    Utc::now().signed_duration_since(s)
                                        < *lock!(self.stale_max)
                                })
                                .unwrap_or(true)
                        })
                        .unwrap_or(true)
                })
            });
    }
}

mod unicast {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::IpAddr;
    use std::num::NonZeroU8;
    use std::sync::{Arc, Mutex};

    use mg_api_types::bgp::peer::PeerId;
    use mg_api_types::rdb::path::Path;
    use mg_common::lock;

    use crate::bestpath::bestpaths;
    use crate::rib::{RibKey, Table};

    /// A unicast RIB for one IP address family, using a shared lock for
    /// `rib_in`, `loc` and the fanout.
    #[derive(Clone)]
    pub(super) struct UnicastRib<P> {
        state: Arc<Mutex<UnicastState<P>>>,
    }

    /// Every `loc` entry is the bestpath result for the matching `rib_in`
    /// entry at `fanout`, apart from stale markers, which
    /// `mark_bgp_peer_stale` sets in `loc` only (see the TODO above `Reaper`).
    struct UnicastState<P> {
        rib_in: Table<P>,
        loc: Table<P>,
        fanout: NonZeroU8,
    }

    pub(super) enum PathRemoval<'a> {
        Exact(&'a Path),
        BgpPeer(&'a PeerId),
    }

    impl PathRemoval<'_> {
        fn matches(&self, path: &Path) -> bool {
            match self {
                Self::Exact(target) => path.cmp(target).is_eq(),
                Self::BgpPeer(peer) => {
                    path.bgp.as_ref().is_some_and(|bgp| &bgp.peer == *peer)
                }
            }
        }
    }

    impl<P: RibKey> UnicastRib<P> {
        pub(super) fn new(fanout: NonZeroU8) -> Self {
            Self {
                state: Arc::new(Mutex::new(UnicastState {
                    rib_in: BTreeMap::new(),
                    loc: BTreeMap::new(),
                    fanout,
                })),
            }
        }

        pub(super) fn in_snapshot(&self) -> Table<P> {
            lock!(self.state).rib_in.clone()
        }

        pub(super) fn loc_snapshot(&self) -> Table<P> {
            lock!(self.state).loc.clone()
        }

        pub(super) fn in_paths(&self, prefix: P) -> Vec<Path> {
            Self::paths(&lock!(self.state).rib_in, prefix)
        }

        pub(super) fn loc_paths(&self, prefix: P) -> Vec<Path> {
            Self::paths(&lock!(self.state).loc, prefix)
        }

        fn paths(table: &Table<P>, prefix: P) -> Vec<Path> {
            table.get(&prefix).into_iter().flatten().cloned().collect()
        }

        pub(super) fn add_path(&self, prefix: P, path: &Path) {
            let mut state = lock!(self.state);
            let UnicastState {
                rib_in,
                loc,
                fanout,
            } = &mut *state;
            let paths = rib_in.entry(prefix).or_default();
            paths.replace(path.clone());

            Self::update_prefix(&prefix, Some(paths), loc, *fanout);
        }

        pub(super) fn remove_paths(
            &self,
            prefixes: &[P],
            removal: PathRemoval<'_>,
        ) -> Vec<P> {
            let mut state = lock!(self.state);
            let UnicastState {
                rib_in,
                loc,
                fanout,
            } = &mut *state;
            let mut changed = Vec::new();

            for prefix in prefixes {
                let Some(paths) = rib_in.get_mut(prefix) else {
                    continue;
                };
                let before_paths = paths.len();
                paths.retain(|path| !removal.matches(path));
                if paths.len() == before_paths {
                    continue;
                }
                if paths.is_empty() {
                    rib_in.remove(prefix);
                }

                Self::update_prefix(prefix, rib_in.get(prefix), loc, *fanout);
                changed.push(*prefix);
            }

            changed
        }

        fn update_prefix(
            prefix: &P,
            paths: Option<&BTreeSet<Path>>,
            rib_loc: &mut Table<P>,
            fanout: NonZeroU8,
        ) -> Option<BTreeSet<Path>> {
            match paths
                .and_then(|paths| bestpaths(paths, fanout.get().into()))
                .filter(|paths| !paths.is_empty())
            {
                Some(paths) => rib_loc.insert(*prefix, paths),
                None => rib_loc.remove(prefix),
            }
        }

        /// Set the fanout and rerun bestpath for every prefix under the
        /// one state lock.
        pub(super) fn recompute(&self, fanout: NonZeroU8) -> Vec<P> {
            let mut state = lock!(self.state);
            let UnicastState {
                rib_in,
                loc,
                fanout: current,
            } = &mut *state;
            *current = fanout;
            let mut changed = Vec::new();
            for (prefix, paths) in rib_in.iter() {
                let before =
                    Self::update_prefix(prefix, Some(paths), loc, fanout);
                if loc.get(prefix) != before.as_ref() {
                    changed.push(*prefix);
                }
            }
            changed
        }

        /// Set shutdown on paths through `nexthop` and return the changed
        /// prefixes.
        pub(super) fn set_nexthop_shutdown(
            &self,
            nexthop: IpAddr,
            shutdown: bool,
        ) -> Vec<P> {
            let mut state = lock!(self.state);
            let UnicastState {
                rib_in,
                loc,
                fanout,
            } = &mut *state;
            let mut changed = Vec::new();

            for (prefix, paths) in rib_in.iter_mut() {
                let mut updated = false;
                for mut path in paths.clone() {
                    if path.nexthop == nexthop && path.shutdown != shutdown {
                        path.shutdown = shutdown;
                        paths.replace(path);
                        updated = true;
                    }
                }
                if updated {
                    Self::update_prefix(prefix, Some(paths), loc, *fanout);
                    changed.push(*prefix);
                }
            }

            changed
        }

        /// Mark the peer's selected BGP paths stale.
        pub(super) fn mark_bgp_peer_stale(&self, peer: PeerId) {
            let mut state = lock!(self.state);
            for paths in state.loc.values_mut() {
                let targets: Vec<Path> = paths
                    .iter()
                    .filter_map(|p| {
                        if let Some(bgp) = p.bgp.as_ref()
                            && bgp.peer == peer
                        {
                            let mut marked = p.clone();
                            marked.bgp = Some(bgp.as_stale());
                            return Some(marked);
                        }
                        None
                    })
                    .collect();
                for target in targets {
                    paths.replace(target);
                }
            }
        }
    }
}

fn read_bestpath_fanout(persistent: &sled::Db) -> Result<NonZeroU8, Error> {
    let tree = persistent.open_tree(SETTINGS)?;
    let Some(value) = tree.get(BESTPATH_FANOUT)? else {
        return Ok(DEFAULT_BESTPATH_FANOUT);
    };
    let invalid = || {
        Error::DbValue(format!(
            "invalid bestpath_fanout value in db: {:?}",
            value.as_ref()
        ))
    };
    let fanout: [u8; 1] = (*value).try_into().map_err(|_| invalid())?;
    NonZeroU8::new(fanout[0]).ok_or_else(invalid)
}

#[cfg(test)]
mod test {
    use crate::{
        StaticRouteKey,
        db::{Db, STATIC4_ROUTES, STATIC6_ROUTES},
        rib::RibPrefix,
        test::{TEST_GROUP_ID, TestDb, grouped_route, underlay_group},
        types::{
            Asn, ExternalMulticastIp, ExternalMulticastIpv4,
            ExternalMulticastIpv6, MulticastRoute, MulticastRouteKey,
            MulticastSourceProtocol, PrefixDbKey, StaticMulticastGroupKey,
            UnderlayMulticastIpv6, UnicastAddrV4, UnicastAddrV6,
            test_helpers::path_vecs_equal,
        },
    };
    use client_common::eprintln_nopipe;
    use mg_api_types::rdb::DEFAULT_RIB_PRIORITY_STATIC;
    use mg_api_types::rdb::path::Path;
    use mg_api_types::rdb::rib::AddressFamily;
    use mg_api_types_versions::v11::static_routes::{
        StaticRoute4, StaticRoute6,
    };
    use mg_common::log::*;
    use oxnet::{IpNet, Ipv4Net, Ipv6Net};
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;
    use std::sync::{Barrier, mpsc};

    fn get_test_db() -> TestDb {
        let log = init_file_logger("rib.log");
        crate::test::get_test_db("rib_test", log).expect("create db")
    }

    pub fn check_prefix_path(
        db: &Db,
        prefix: &RibPrefix,
        rib_in_paths: Vec<Path>,
        loc_rib_paths: Vec<Path>,
    ) -> bool {
        let curr_rib_in_paths = db.get_prefix_paths(prefix);
        if !path_vecs_equal(&curr_rib_in_paths, &rib_in_paths) {
            eprintln_nopipe!("curr_rib_in_paths: {:?}", curr_rib_in_paths);
            eprintln_nopipe!("rib_in_paths: {:?}", rib_in_paths);
            return false;
        }

        let curr_loc_rib_paths = db.get_selected_prefix_paths(prefix);
        if !path_vecs_equal(&curr_loc_rib_paths, &loc_rib_paths) {
            eprintln_nopipe!("curr_loc_rib_paths: {:?}", curr_loc_rib_paths);
            eprintln_nopipe!("loc_rib_paths: {:?}", loc_rib_paths);
            return false;
        }
        true
    }

    #[test]
    fn test_rib() {
        use crate::StaticRouteKey;
        use crate::db::Db;
        use mg_api_types::bgp::peer::PeerId;
        use mg_api_types::rdb::path::{BgpPathProperties, Path};
        use mg_api_types::rdb::{
            DEFAULT_RIB_PRIORITY_BGP, DEFAULT_RIB_PRIORITY_STATIC,
        };
        // init test vars
        let p0 = rib_prefix("192.168.0.0/24");
        let p1 = rib_prefix("192.168.1.0/24");
        let p2 = rib_prefix("192.168.2.0/24");
        let remote_ip0 = IpAddr::from_str("203.0.113.0").unwrap();
        let remote_ip1 = IpAddr::from_str("203.0.113.1").unwrap();
        let remote_ip2 = IpAddr::from_str("203.0.113.2").unwrap();

        let bgp_path0 = Path {
            nexthop: remote_ip0,
            nexthop_interface: None,
            rib_priority: DEFAULT_RIB_PRIORITY_BGP,
            shutdown: false,
            bgp: Some(BgpPathProperties {
                origin_as: 1111,
                peer: PeerId::Ip(remote_ip0),
                id: 1111,
                med: Some(1111),
                local_pref: Some(1111),
                as_path: vec![1111, 1111, 1111],
                stale: None,
            }),
            vlan_id: None,
        };
        let bgp_path1 = Path {
            nexthop: remote_ip1,
            nexthop_interface: None,
            rib_priority: DEFAULT_RIB_PRIORITY_BGP,
            shutdown: false,
            bgp: Some(BgpPathProperties {
                origin_as: 2222,
                peer: PeerId::Ip(remote_ip1),
                id: 2222,
                med: Some(2222),
                local_pref: Some(2222),
                as_path: vec![2222, 2222, 2222],
                stale: None,
            }),
            vlan_id: None,
        };
        // bgp_path2 has all the same BgpPathProperties as bgp_path1,
        // except it has a different connection and a higher local_pref.
        // This is to simulate multiple connections to the same BGP peer.
        // TODO: set local_pref to Some(2222) to test ECMP when
        // BESTPATH_FANOUT is increased to test ECMP.
        let bgp_path2 = Path {
            nexthop: remote_ip2,
            nexthop_interface: None,
            rib_priority: DEFAULT_RIB_PRIORITY_BGP,
            shutdown: false,
            bgp: Some(BgpPathProperties {
                origin_as: 2222,
                peer: PeerId::Ip(remote_ip2),
                id: 2222,
                med: Some(2222),
                local_pref: Some(4444),
                as_path: vec![2222, 2222, 2222],
                stale: None,
            }),
            vlan_id: None,
        };
        // Static routes for testing replacement semantics:
        // static_key0 and static_key0_updated have the SAME identity (nexthop, vlan_id)
        // but different rib_priority. Adding both should result in replacement.
        let static_key0 = StaticRouteKey {
            prefix: p0,
            nexthop: remote_ip0,
            vlan_id: None,
            rib_priority: DEFAULT_RIB_PRIORITY_STATIC,
        };
        let static_path0 = Path::from(static_key0);
        let static_key0_updated = StaticRouteKey {
            prefix: p0,
            nexthop: remote_ip0,
            vlan_id: None,
            rib_priority: DEFAULT_RIB_PRIORITY_STATIC + 10,
        };
        let static_path0_updated = Path::from(static_key0_updated);

        // Static route for testing ECMP:
        // static_key1 has a DIFFERENT identity (different nexthop) than static_key0,
        // so both should coexist in the RIB.
        let static_key1 = StaticRouteKey {
            prefix: p0,
            nexthop: remote_ip1,
            vlan_id: None,
            rib_priority: DEFAULT_RIB_PRIORITY_STATIC,
        };
        let static_path1 = Path::from(static_key1);

        // setup
        std::fs::create_dir_all("/tmp").expect("create tmp dir");
        let log = init_file_logger("rib.log");
        let db_path = "/tmp/rib.db".to_string();
        let _ = std::fs::remove_dir_all(&db_path);
        let db = Db::new(&db_path, log.clone()).expect("create db");

        // Start test cases

        // start from empty rib
        assert!(db.full_rib(None).is_empty());
        assert!(db.loc_rib(None).is_empty());

        // =====================================================================
        // Test 1: Replacement semantics
        // Adding two static routes with the same identity (nexthop, vlan_id)
        // should result in the second replacing the first.
        // =====================================================================
        db.add_static_routes(&[static_key0])
            .expect("add static_key0");

        // Verify static_path0 is installed
        let rib_in_paths = vec![static_path0.clone()];
        let loc_rib_paths = vec![static_path0.clone()];
        assert!(check_prefix_path(&db, &p0, rib_in_paths, loc_rib_paths));

        // Add static_key0_updated (same identity, different rib_priority)
        // This should REPLACE static_path0, not add a second path
        db.add_static_routes(&[static_key0_updated])
            .expect("add static_key0_updated");

        // Verify only static_path0_updated exists (replacement occurred)
        let rib_in_paths = vec![static_path0_updated.clone()];
        let loc_rib_paths = vec![static_path0_updated.clone()];
        assert!(check_prefix_path(&db, &p0, rib_in_paths, loc_rib_paths));

        // =====================================================================
        // Test 2: ECMP - multiple static routes with different identities
        // Adding a static route with a different nexthop should coexist.
        // =====================================================================
        db.add_static_routes(&[static_key1])
            .expect("add static_key1");

        // Verify both paths coexist (ECMP)
        // static_path0_updated (nexthop=remote_ip0) and static_path1 (nexthop=remote_ip1)
        let rib_in_paths =
            vec![static_path0_updated.clone(), static_path1.clone()];
        // loc_rib should have static_path0 or static_path1 based on bestpath
        // Both have the same rib_priority (static_path0_updated has +10, static_path1 has base)
        // so static_path1 wins (lower rib_priority is better)
        let loc_rib_paths = vec![static_path1.clone()];
        assert!(check_prefix_path(&db, &p0, rib_in_paths, loc_rib_paths));

        // =====================================================================
        // Test 3: Removal by identity
        // Removing static_key0 should only remove static_path0_updated,
        // leaving static_path1 intact (different identity).
        // =====================================================================
        db.remove_static_routes(&[static_key0])
            .expect("remove static_key0");

        // Verify static_path1 still exists
        let rib_in_paths = vec![static_path1.clone()];
        let loc_rib_paths = vec![static_path1.clone()];
        assert!(check_prefix_path(&db, &p0, rib_in_paths, loc_rib_paths));

        // install bgp routes
        db.add_bgp_prefixes(&[p0, p1], bgp_path0.clone());
        db.add_bgp_prefixes(&[p1, p2], bgp_path1.clone());
        db.add_bgp_prefixes(&[p1, p2], bgp_path2.clone());

        // expected current state
        // rib_in:
        // - p0 via static_path1, bgp_path0 (static before BGP)
        // - p1 via bgp_path{0,1,2}
        // - p2 via bgp_path{1,2}
        // loc_rib:
        // - p0 via static_path1 (win by rib_priority/protocol)
        // - p1 via bgp_path2    (win by local pref)
        // - p2 via bgp_path2    (win by local pref)
        let rib_in_paths = vec![static_path1.clone(), bgp_path0.clone()];
        let loc_rib_paths = vec![static_path1.clone()];
        assert!(check_prefix_path(&db, &p0, rib_in_paths, loc_rib_paths));
        let rib_in_paths =
            vec![bgp_path0.clone(), bgp_path1.clone(), bgp_path2.clone()];
        let loc_rib_paths = vec![bgp_path2.clone()];
        assert!(check_prefix_path(&db, &p1, rib_in_paths, loc_rib_paths));
        let rib_in_paths = vec![bgp_path1.clone(), bgp_path2.clone()];
        let loc_rib_paths = vec![bgp_path2.clone()];
        assert!(check_prefix_path(&db, &p2, rib_in_paths, loc_rib_paths));

        // withdrawal of p2 via bgp_path1
        db.remove_bgp_prefixes(&[p2], &bgp_path1.clone().bgp.unwrap().peer);
        // expected current state
        // rib_in:
        // - p0 via static_path1, bgp_path0 (static before BGP)
        // - p1 via bgp_path{0,1,2}
        // - p2 via bgp_path2
        // loc_rib:
        // - p0 via static_path1 (win by rib_priority/protocol)
        // - p1 via bgp_path2    (win by local pref)
        // - p2 via bgp_path2    (win by local pref)
        let rib_in_paths = vec![static_path1.clone(), bgp_path0.clone()];
        let loc_rib_paths = vec![static_path1.clone()];
        assert!(check_prefix_path(&db, &p0, rib_in_paths, loc_rib_paths));
        let rib_in_paths =
            vec![bgp_path0.clone(), bgp_path1.clone(), bgp_path2.clone()];
        let loc_rib_paths = vec![bgp_path2.clone()];
        assert!(check_prefix_path(&db, &p1, rib_in_paths, loc_rib_paths));
        let rib_in_paths = vec![bgp_path2.clone()];
        let loc_rib_paths = vec![bgp_path2.clone()];
        assert!(check_prefix_path(&db, &p2, rib_in_paths, loc_rib_paths));

        // yank all routes from bgp_path0, simulating peer shutdown
        db.remove_bgp_prefixes_from_peer(&bgp_path0.bgp.unwrap().peer);
        // expected current state
        // rib_in:
        // - p0 via static_path1
        // - p1 via bgp_path{1,2}
        // - p2 via bgp_path2
        // loc_rib:
        // - p0 via static_path1 (only path)
        // - p1 via bgp_path2    (local pref)
        // - p2 via bgp_path2    (only path)
        let rib_in_paths = vec![static_path1.clone()];
        let loc_rib_paths = vec![static_path1.clone()];
        assert!(check_prefix_path(&db, &p0, rib_in_paths, loc_rib_paths));
        let rib_in_paths = vec![bgp_path1.clone(), bgp_path2.clone()];
        let loc_rib_paths = vec![bgp_path2.clone()];
        assert!(check_prefix_path(&db, &p1, rib_in_paths, loc_rib_paths));
        let rib_in_paths = vec![bgp_path2.clone()];
        let loc_rib_paths = vec![bgp_path2.clone()];
        assert!(check_prefix_path(&db, &p2, rib_in_paths, loc_rib_paths));

        // yank all routes from bgp_path2, simulating peer shutdown
        // bgp_path2 should be unaffected, despite also having the same RID
        db.remove_bgp_prefixes_from_peer(&bgp_path2.clone().bgp.unwrap().peer);
        // expected current state
        // rib_in:
        // - p0 via static_path1
        // - p1 via bgp_path1
        // loc_rib:
        // - p0 via static_path1  (only path)
        // - p1 via bgp_path1     (only path)
        let rib_in_paths = vec![static_path1.clone()];
        let loc_rib_paths = vec![static_path1.clone()];
        assert!(check_prefix_path(&db, &p0, rib_in_paths, loc_rib_paths));
        let rib_in_paths = vec![bgp_path1.clone()];
        let loc_rib_paths = vec![bgp_path1.clone()];
        assert!(check_prefix_path(&db, &p1, rib_in_paths, loc_rib_paths));
        let rib_in_paths = vec![];
        let loc_rib_paths = vec![];
        assert!(check_prefix_path(&db, &p2, rib_in_paths, loc_rib_paths));

        // yank all routes from bgp_path1, simulating peer shutdown
        // p0 should be unaffected, still retaining the static path
        db.remove_bgp_prefixes_from_peer(&bgp_path1.clone().bgp.unwrap().peer);
        // expected current state
        // rib_in:
        // - p0 via static_path1
        // loc_rib:
        // - p0 via static_path1 (only path)
        let rib_in_paths = vec![static_path1.clone()];
        let loc_rib_paths = vec![static_path1.clone()];
        assert!(check_prefix_path(&db, &p0, rib_in_paths, loc_rib_paths));
        let rib_in_paths = vec![];
        let loc_rib_paths = vec![];
        assert!(check_prefix_path(&db, &p1, rib_in_paths, loc_rib_paths));
        let rib_in_paths = vec![];
        let loc_rib_paths = vec![];
        assert!(check_prefix_path(&db, &p2, rib_in_paths, loc_rib_paths));

        // removal of final static route (from static_key1) should result
        // in the prefix being completely deleted
        db.remove_static_routes(&[static_key1])
            .expect("remove_static_routes_failed for {static_key1}");
        // expected current state
        // rib_in: (empty)
        // loc_rib: (empty)
        let rib_in_paths = vec![];
        let loc_rib_paths = vec![];
        assert!(check_prefix_path(&db, &p0, rib_in_paths, loc_rib_paths));
        let rib_in_paths = vec![];
        let loc_rib_paths = vec![];
        assert!(check_prefix_path(&db, &p1, rib_in_paths, loc_rib_paths));
        let rib_in_paths = vec![];
        let loc_rib_paths = vec![];
        assert!(check_prefix_path(&db, &p2, rib_in_paths, loc_rib_paths));

        // rib should be empty again
        assert!(db.full_rib(None).is_empty());
        assert!(db.loc_rib(None).is_empty());
    }

    #[test]
    fn test_mrib_ignores_unicast_changes() {
        let log = init_file_logger("mrib_unicast.log");
        let db =
            crate::test::get_test_db("mrib_unicast", log).expect("create db");

        let source = UnicastAddrV4::new(Ipv4Addr::new(203, 0, 113, 9))
            .expect("valid unicast");
        let group = ExternalMulticastIpv4::new(Ipv4Addr::new(232, 9, 9, 9))
            .expect("valid mcast");
        let key = MulticastRouteKey::source_specific_v4(source, group);
        db.add_mcast_routes([grouped_route(key)]);
        assert!(
            db.get_mcast_routes(None).contains_key(&key),
            "(S,G) without a unicast route to its source is added"
        );

        let (tx, rx) = mpsc::channel();
        db.watch_mrib("test".to_string(), tx);

        let covering = StaticRouteKey {
            prefix: RibPrefix::with_host_cleared(
                "203.0.113.0/24".parse::<Ipv4Net>().unwrap().into(),
            ),
            nexthop: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            vlan_id: None,
            rib_priority: DEFAULT_RIB_PRIORITY_STATIC,
        };
        db.add_static_routes(&[covering]).unwrap();
        db.set_bestpath_fanout(std::num::NonZeroU8::new(2).unwrap())
            .unwrap();
        db.remove_static_routes(&[covering]).unwrap();

        assert!(rx.try_recv().is_err(), "unicast changes notified the MRIB");
        assert!(db.get_mcast_routes(None).contains_key(&key));

        db.remove_group_mcast_routes(TEST_GROUP_ID, &[key]);
        let n = rx.try_recv().expect("removing a route notifies");
        assert!(n.changed.contains(&key));
        assert!(db.get_mcast_routes(None).is_empty());
    }

    /// Replaying an unchanged static route leaves the MRIB as is, without
    /// notifying watchers.
    #[test]
    fn test_mrib_static_replay_is_unchanged() {
        let log = init_file_logger("mrib_replay.log");
        let db =
            crate::test::get_test_db("mrib_replay", log).expect("create db");

        let key = MulticastRouteKey::new(
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            ExternalMulticastIp::new("225.1.1.2".parse().unwrap())
                .expect("valid mcast"),
        )
        .expect("valid unicast source in the group's address family");

        let route = MulticastRoute::new(
            key,
            underlay_group(),
            MulticastSourceProtocol::Static {
                group_id: TEST_GROUP_ID,
            },
        );
        db.add_mcast_routes([route]);

        assert!(
            db.get_mcast_routes(None).contains_key(&key),
            "(S,G) was not added"
        );

        let before = db.get_mcast_route(&key).expect("route in the MRIB");

        let (tx, rx) = mpsc::channel();
        db.watch_mrib("test".to_string(), tx);

        let replay = MulticastRoute::new(
            key,
            underlay_group(),
            MulticastSourceProtocol::Static {
                group_id: TEST_GROUP_ID,
            },
        );
        db.add_mcast_routes([replay.clone()]);
        assert!(
            rx.try_recv().is_err(),
            "unchanged replay notified a watcher"
        );

        let replacement = MulticastRoute {
            underlay_group: UnderlayMulticastIpv6::new(
                "ff04::2".parse().unwrap(),
            )
            .unwrap(),
            ..replay.clone()
        };
        db.add_mcast_routes([replacement, replay]);
        assert!(
            rx.try_recv().is_err(),
            "unchanged replay with a duplicate key notified a watcher"
        );

        let after = db.get_mcast_route(&key).expect("route in the MRIB");
        assert_eq!(after, before, "unchanged replay changed the MRIB");
    }

    #[test]
    fn test_mrib_static_update_refreshes_route() {
        let log = init_file_logger("mrib_update.log");
        let db =
            crate::test::get_test_db("mrib_update", log).expect("create db");

        let key = MulticastRouteKey::new(
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            ExternalMulticastIp::new("225.1.1.2".parse().unwrap())
                .expect("valid mcast"),
        )
        .expect("valid unicast source in the group address family");
        let route = MulticastRoute::new(
            key,
            underlay_group(),
            MulticastSourceProtocol::Static {
                group_id: TEST_GROUP_ID,
            },
        );
        db.add_mcast_routes([route.clone()]);
        assert_eq!(db.get_mcast_route(&key), Some(route.clone()));

        let (tx, rx) = mpsc::channel();
        db.watch_mrib("test".to_string(), tx);

        let replacement = MulticastRoute {
            underlay_group: UnderlayMulticastIpv6::new(Ipv6Addr::new(
                0xff04, 0, 0, 0, 0, 0, 0, 2,
            ))
            .expect("valid underlay group"),
            ..route.clone()
        };
        db.add_mcast_routes([replacement.clone()]);

        let after = db.get_mcast_route(&key).expect("route in the MRIB");
        assert_eq!(after, replacement);
        assert_eq!(
            db.get_mcast_routes(None).into_values().collect::<Vec<_>>(),
            vec![after]
        );

        let n = rx.try_recv().expect("update notifies");
        assert_eq!(n.changed, [key].into_iter().collect());
        assert!(rx.try_recv().is_err(), "one notification per update");
    }

    #[test]
    fn test_mrib_any_source_vs_source_specific() {
        let log = init_file_logger("mrib_asm_ssm.log");
        let db =
            crate::test::get_test_db("mrib_asm_ssm", log).expect("create db");

        let asm_group = ExternalMulticastIp::new("225.5.5.5".parse().unwrap())
            .expect("valid mcast");
        let star_g_key =
            MulticastRouteKey::any_source(asm_group).expect("ASM group");
        let star_g_route = MulticastRoute::new(
            star_g_key,
            underlay_group(),
            MulticastSourceProtocol::Static {
                group_id: TEST_GROUP_ID,
            },
        );

        db.add_mcast_routes([star_g_route]);

        assert!(
            db.get_mcast_route(&star_g_key).is_some(),
            "(*,G) should be in the MRIB"
        );

        let ssm_group = ExternalMulticastIpv4::new(Ipv4Addr::new(232, 1, 1, 1))
            .expect("valid mcast");
        let source = UnicastAddrV4::new(Ipv4Addr::new(10, 0, 0, 100))
            .expect("valid unicast");
        let sg_key = MulticastRouteKey::source_specific_v4(source, ssm_group);
        let sg_route = MulticastRoute::new(
            sg_key,
            underlay_group(),
            MulticastSourceProtocol::Static {
                group_id: TEST_GROUP_ID,
            },
        );

        db.add_mcast_routes([sg_route]);

        assert!(
            db.get_mcast_route(&sg_key).is_some(),
            "(S,G) should be in the MRIB"
        );

        let v6_group = ExternalMulticastIp::new("ff0e::5555".parse().unwrap())
            .expect("valid mcast");
        let v6_star_g_key =
            MulticastRouteKey::any_source(v6_group).expect("ASM group");
        let v6_star_g_route = MulticastRoute::new(
            v6_star_g_key,
            underlay_group(),
            MulticastSourceProtocol::Static {
                group_id: TEST_GROUP_ID,
            },
        );

        db.add_mcast_routes([v6_star_g_route]);

        assert!(
            db.get_mcast_route(&v6_star_g_key).is_some(),
            "IPv6 (*,G) should be in the MRIB"
        );

        let v6_ssm_group = ExternalMulticastIpv6::new(Ipv6Addr::new(
            0xff3e, 0, 0, 0, 0, 0, 0x8000, 0x1234,
        ))
        .expect("valid mcast");
        let v6_source = UnicastAddrV6::new(Ipv6Addr::new(
            0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x100,
        ))
        .expect("valid unicast");
        let v6_sg_key =
            MulticastRouteKey::source_specific_v6(v6_source, v6_ssm_group);
        let v6_sg_route = MulticastRoute::new(
            v6_sg_key,
            underlay_group(),
            MulticastSourceProtocol::Static {
                group_id: TEST_GROUP_ID,
            },
        );

        db.add_mcast_routes([v6_sg_route]);

        assert!(
            db.get_mcast_route(&v6_sg_key).is_some(),
            "IPv6 (S,G) should be in the MRIB"
        );
    }

    #[test]
    fn test_mrib_remove_static_groups() {
        let log = init_file_logger("mrib_remove_groups.log");
        let db = crate::test::get_test_db("mrib_remove_groups", log)
            .expect("create db");

        let group = ExternalMulticastIpv4::new(Ipv4Addr::new(232, 1, 1, 1))
            .expect("valid mcast");
        let other_group =
            ExternalMulticastIpv4::new(Ipv4Addr::new(232, 1, 1, 2))
                .expect("valid mcast");
        let source = |last| {
            UnicastAddrV4::new(Ipv4Addr::new(10, 0, 0, last))
                .expect("valid unicast")
        };
        let asm_group = ExternalMulticastIp::new("225.6.6.6".parse().unwrap())
            .expect("valid mcast");
        let asm_key =
            MulticastRouteKey::any_source(asm_group).expect("ASM group");
        let removed = [
            MulticastRouteKey::source_specific_v4(source(1), group),
            MulticastRouteKey::source_specific_v4(source(2), group),
            asm_key,
        ];
        let kept = [
            MulticastRouteKey::source_specific_v4(source(1), other_group),
            MulticastRouteKey::source_specific_v4(source(3), group),
            MulticastRouteKey::source_specific_v4(source(4), group),
            MulticastRouteKey::any_source(
                ExternalMulticastIp::new("225.5.5.5".parse().unwrap())
                    .expect("valid mcast"),
            )
            .expect("ASM group"),
        ];
        let ssm_id = "00000000-0000-0000-0000-000000000001".parse().unwrap();
        let asm_id = "00000000-0000-0000-0000-000000000002".parse().unwrap();
        let replacement_id =
            "00000000-0000-0000-0000-000000000003".parse().unwrap();
        let other_id = "00000000-0000-0000-0000-000000000004".parse().unwrap();
        let routes: Vec<_> = removed
            .into_iter()
            .zip([ssm_id, ssm_id, asm_id])
            .chain(kept.into_iter().zip([
                ssm_id,
                replacement_id,
                other_id,
                other_id,
            ]))
            .map(|(key, group_id)| {
                MulticastRoute::new(
                    key,
                    underlay_group(),
                    MulticastSourceProtocol::Static { group_id },
                )
            })
            .collect();
        db.add_mcast_routes(routes);
        assert!(db.get_mcast_route(&asm_key).is_some());

        let (tx, rx) = mpsc::channel();
        db.watch_mrib("test".to_string(), tx);
        let groups = [
            StaticMulticastGroupKey {
                group: removed[0].group(),
                group_id: ssm_id,
            },
            StaticMulticastGroupKey {
                group: asm_key.group(),
                group_id: asm_id,
            },
        ];
        db.remove_mcast_groups(&groups);

        assert_eq!(
            rx.try_recv().expect("notification").changed,
            removed.iter().copied().collect(),
        );
        assert!(rx.try_recv().is_err());
        assert!(db.get_mcast_route(&asm_key).is_none());
        for key in &removed {
            assert!(db.get_mcast_route(key).is_none(), "{key} not removed");
        }
        for key in &kept {
            assert!(db.get_mcast_route(key).is_some(), "{key} removed");
        }

        db.remove_mcast_groups(&groups);
        assert!(rx.try_recv().is_err());
        assert_eq!(db.get_static_mcast_routes().len(), kept.len());
    }

    #[test]
    fn test_mrib_remove_group_static_routes() {
        let log = init_file_logger("mrib_remove_group_routes.log");
        let db = crate::test::get_test_db("mrib_remove_group_routes", log)
            .expect("create db");
        let key = MulticastRouteKey::any_source(
            ExternalMulticastIp::new("225.7.7.7".parse().unwrap())
                .expect("valid mcast"),
        )
        .expect("ASM group");
        let group_id = uuid::Uuid::new_v4();
        db.add_mcast_routes([MulticastRoute::new(
            key,
            underlay_group(),
            MulticastSourceProtocol::Static { group_id },
        )]);

        db.remove_group_mcast_routes(uuid::Uuid::new_v4(), &[key]);
        assert!(db.get_mcast_route(&key).is_some());

        db.remove_group_mcast_routes(group_id, &[key]);
        assert!(db.get_mcast_route(&key).is_none());
    }

    #[test]
    fn test_mrib_stale_group_remove_keeps_route() {
        let log = init_file_logger("mrib_stale_remove.log");
        let db = crate::test::get_test_db("mrib_stale_remove", log)
            .expect("create db");
        let group = ExternalMulticastIp::new("239.3.3.3".parse().unwrap())
            .expect("valid mcast");
        let key = MulticastRouteKey::any_source(group).expect("ASM group");
        let route = |group_id| {
            MulticastRoute::new(
                key,
                underlay_group(),
                MulticastSourceProtocol::Static { group_id },
            )
        };
        let stale_id = uuid::Uuid::from_u128(1);
        let current_id = uuid::Uuid::from_u128(2);

        db.add_mcast_routes([route(stale_id)]);
        db.add_mcast_routes([route(current_id)]);

        let (tx, rx) = mpsc::channel();
        db.watch_mrib("test".to_string(), tx);
        db.remove_group_mcast_routes(stale_id, &[key]);
        db.remove_mcast_groups(&[StaticMulticastGroupKey {
            group,
            group_id: stale_id,
        }]);

        assert!(rx.try_recv().is_err(), "stale removes notified");
        assert_eq!(db.get_mcast_route(&key), Some(route(current_id)));
    }

    #[test]
    fn test_mrib_concurrent_add_remove_batches() {
        let log = init_file_logger("mrib_add_remove_race.log");
        let db = crate::test::get_test_db("mrib_add_remove_race", log)
            .expect("create db");

        let star_g = MulticastRouteKey::any_source(
            ExternalMulticastIp::new("225.9.9.9".parse().unwrap())
                .expect("valid mcast"),
        )
        .expect("ASM group");
        let sg = MulticastRouteKey::source_specific_v4(
            UnicastAddrV4::new(Ipv4Addr::new(10, 9, 9, 9))
                .expect("valid unicast"),
            ExternalMulticastIpv4::new(Ipv4Addr::new(232, 9, 9, 10))
                .expect("valid mcast"),
        );
        let keys = [star_g, sg];
        let routes = keys.map(grouped_route);

        for _ in 0..1000 {
            let start = Barrier::new(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    start.wait();
                    db.add_mcast_routes(routes.clone());
                });
                scope.spawn(|| {
                    start.wait();
                    db.remove_group_mcast_routes(TEST_GROUP_ID, &keys);
                });
            });

            let configured: Vec<bool> = keys
                .iter()
                .map(|key| db.get_mcast_route(key).is_some())
                .collect();
            assert!(
                configured.iter().all(|&c| c) || configured.iter().all(|&c| !c),
                "batches interleaved in the MRIB: {configured:?}"
            );

            db.remove_group_mcast_routes(TEST_GROUP_ID, &keys);
        }
    }

    #[test]
    fn test_mrib_static_batch_notifies_once() {
        let log = init_file_logger("mrib_batch_notify.log");
        let db = crate::test::get_test_db("mrib_batch_notify", log)
            .expect("create db");

        let (tx, rx) = mpsc::channel();
        db.watch_mrib("test".to_string(), tx);

        let any_source = MulticastRouteKey::any_source(
            ExternalMulticastIp::new("225.9.9.9".parse().unwrap())
                .expect("valid mcast"),
        )
        .expect("ASM group");
        let source_specific = [(1u8, 1u8), (1, 2), (2, 3)].map(|(host, g)| {
            let source = UnicastAddrV4::new(Ipv4Addr::new(10, 9, 0, host))
                .expect("valid unicast");
            let group = ExternalMulticastIpv4::new(Ipv4Addr::new(232, 9, 9, g))
                .expect("valid mcast");
            MulticastRouteKey::source_specific_v4(source, group)
        });
        let keys: Vec<MulticastRouteKey> =
            std::iter::once(any_source).chain(source_specific).collect();

        let routes: Vec<MulticastRoute> =
            keys.iter().copied().map(grouped_route).collect();

        db.add_mcast_routes(routes);
        let n = rx.try_recv().expect("add notifies");
        assert_eq!(n.changed, keys.iter().copied().collect());
        assert!(rx.try_recv().is_err(), "one notification per add");
        assert_eq!(db.get_mcast_routes(None).len(), keys.len());

        db.remove_group_mcast_routes(TEST_GROUP_ID, &keys);
        let n = rx.try_recv().expect("remove notifies");
        assert_eq!(n.changed, keys.iter().copied().collect());
        assert!(rx.try_recv().is_err(), "one notification per remove");
    }

    #[test]
    fn test_static_routing_ipv4_basic() {
        let db = get_test_db();
        let nexthop = IpAddr::V4(Ipv4Addr::from_str("10.0.0.1").unwrap());

        // Test adding IPv4 static routes
        let prefix4 = Ipv4Net::new_unchecked(
            Ipv4Addr::from_str("192.168.1.0").unwrap(),
            24,
        );
        let static_route = StaticRouteKey {
            prefix: RibPrefix::with_host_cleared(prefix4.into()),
            nexthop,
            vlan_id: Some(100),
            rib_priority: DEFAULT_RIB_PRIORITY_STATIC,
        };

        // Add the route
        db.add_static_routes(&[static_route]).unwrap();

        // Verify route was added
        let routes = db.get_static(Some(AddressFamily::Ipv4)).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0], static_route);

        // Check that it appears in RIB
        let rib_routes = db.full_rib(Some(AddressFamily::Ipv4));
        assert_eq!(rib_routes.len(), 1);
        assert!(
            rib_routes
                .contains_key(&RibPrefix::with_host_cleared(prefix4.into()))
        );

        // Remove the route
        db.remove_static_routes(&[static_route]).unwrap();

        // Verify route was removed
        let routes = db.get_static(Some(AddressFamily::Ipv4)).unwrap();
        assert!(routes.is_empty());

        // Check that RIB is empty
        let rib_routes = db.full_rib(Some(AddressFamily::Ipv4));
        assert!(rib_routes.is_empty());
    }

    #[test]
    fn test_static_routing_ipv6_basic() {
        let db = get_test_db();
        let nexthop = IpAddr::V6(Ipv6Addr::from_str("fe80::1").unwrap());

        // Test adding IPv6 static routes
        let prefix6 = Ipv6Net::new_unchecked(
            Ipv6Addr::from_str("2001:db8::").unwrap(),
            64,
        );
        let static_route = StaticRouteKey {
            prefix: RibPrefix::with_host_cleared(prefix6.into()),
            nexthop,
            vlan_id: Some(200),
            rib_priority: DEFAULT_RIB_PRIORITY_STATIC,
        };

        // Add the route
        db.add_static_routes(&[static_route]).unwrap();

        // Verify route was added
        let routes = db.get_static(Some(AddressFamily::Ipv6)).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0], static_route);

        // Check that it appears in RIB
        let rib_routes = db.full_rib(Some(AddressFamily::Ipv6));
        assert_eq!(rib_routes.len(), 1);
        assert!(
            rib_routes
                .contains_key(&RibPrefix::with_host_cleared(prefix6.into()))
        );

        // Remove the route
        db.remove_static_routes(&[static_route]).unwrap();

        // Verify route was removed
        let routes = db.get_static(Some(AddressFamily::Ipv6)).unwrap();
        assert!(routes.is_empty());

        // Check that RIB is empty
        let rib_routes = db.full_rib(Some(AddressFamily::Ipv6));
        assert!(rib_routes.is_empty());
    }

    #[test]
    fn test_static_routing_ipv6_vlan_id_handling() {
        let db = get_test_db();
        let prefix6 = Ipv6Net::new_unchecked(
            Ipv6Addr::from_str("2001:db8:1::").unwrap(),
            48,
        );

        // Test route without VLAN ID
        let route_no_vlan = StaticRouteKey {
            prefix: RibPrefix::with_host_cleared(prefix6.into()),
            nexthop: IpAddr::V6(Ipv6Addr::from_str("fe80::1").unwrap()),
            vlan_id: None,
            rib_priority: DEFAULT_RIB_PRIORITY_STATIC,
        };

        // Test route with VLAN ID
        let route_with_vlan = StaticRouteKey {
            prefix: RibPrefix::with_host_cleared(prefix6.into()),
            nexthop: IpAddr::V6(Ipv6Addr::from_str("fe80::2").unwrap()),
            vlan_id: Some(4094), // Maximum VLAN ID
            rib_priority: DEFAULT_RIB_PRIORITY_STATIC,
        };

        // Add both routes
        db.add_static_routes(&[route_no_vlan, route_with_vlan])
            .unwrap();

        // Verify both routes were added correctly
        let routes = db.get_static(Some(AddressFamily::Ipv6)).unwrap();
        assert_eq!(routes.len(), 2);

        let no_vlan_route =
            routes.iter().find(|r| r.vlan_id.is_none()).unwrap();
        assert_eq!(no_vlan_route.vlan_id, None);

        let vlan_route = routes.iter().find(|r| r.vlan_id.is_some()).unwrap();
        assert_eq!(vlan_route.vlan_id, Some(4094));

        // Clean up
        db.remove_static_routes(&[route_no_vlan, route_with_vlan])
            .unwrap();
    }

    #[test]
    fn test_static_routing_mixed_address_families() {
        let db = get_test_db();

        // Create IPv4 and IPv6 routes
        let prefix4 =
            Ipv4Net::new_unchecked(Ipv4Addr::from_str("10.0.0.0").unwrap(), 8);
        let prefix6 =
            Ipv6Net::new_unchecked(Ipv6Addr::from_str("fd00::").unwrap(), 8);

        let route4 = StaticRouteKey {
            prefix: RibPrefix::with_host_cleared(prefix4.into()),
            nexthop: IpAddr::V4(Ipv4Addr::from_str("192.168.1.1").unwrap()),
            vlan_id: None,
            rib_priority: DEFAULT_RIB_PRIORITY_STATIC,
        };

        let route6 = StaticRouteKey {
            prefix: RibPrefix::with_host_cleared(prefix6.into()),
            nexthop: IpAddr::V6(Ipv6Addr::from_str("fe80::1").unwrap()),
            vlan_id: Some(300),
            rib_priority: DEFAULT_RIB_PRIORITY_STATIC,
        };

        // Add both routes
        db.add_static_routes(&[route4, route6]).unwrap();

        // Test IPv4-only retrieval
        let ipv4_routes = db.get_static(Some(AddressFamily::Ipv4)).unwrap();
        assert_eq!(ipv4_routes.len(), 1);
        assert_eq!(ipv4_routes[0], route4);

        // Test IPv6-only retrieval
        let ipv6_routes = db.get_static(Some(AddressFamily::Ipv6)).unwrap();
        assert_eq!(ipv6_routes.len(), 1);
        assert_eq!(ipv6_routes[0], route6);

        // Test all address families retrieval
        let all_routes = db.get_static(None).unwrap();
        assert_eq!(all_routes.len(), 2);
        assert!(all_routes.contains(&route4));
        assert!(all_routes.contains(&route6));

        // Test counts
        assert_eq!(db.get_static4_count().unwrap(), 1);
        assert_eq!(db.get_static6_count().unwrap(), 1);

        // Remove routes and verify cleanup
        db.remove_static_routes(&[route4, route6]).unwrap();
        assert_eq!(db.get_static4_count().unwrap(), 0);
        assert_eq!(db.get_static6_count().unwrap(), 0);
    }

    #[test]
    fn test_static_routing_multiple_routes_same_prefix() {
        let db = get_test_db();
        let prefix4 = Ipv4Net::new_unchecked(
            Ipv4Addr::from_str("172.16.0.0").unwrap(),
            16,
        );

        // Create multiple routes to the same prefix with different next-hops and priorities
        let route1 = StaticRouteKey {
            prefix: RibPrefix::with_host_cleared(prefix4.into()),
            nexthop: IpAddr::V4(Ipv4Addr::from_str("10.0.0.1").unwrap()),
            vlan_id: None,
            rib_priority: 100,
        };

        let route2 = StaticRouteKey {
            prefix: RibPrefix::with_host_cleared(prefix4.into()),
            nexthop: IpAddr::V4(Ipv4Addr::from_str("10.0.0.2").unwrap()),
            vlan_id: Some(100),
            rib_priority: 200,
        };

        // Add both routes
        db.add_static_routes(&[route1, route2]).unwrap();

        // Verify both routes were added
        let routes = db.get_static(Some(AddressFamily::Ipv4)).unwrap();
        assert_eq!(routes.len(), 2);
        assert!(routes.contains(&route1));
        assert!(routes.contains(&route2));

        // Remove one route, other should remain
        db.remove_static_routes(&[route1]).unwrap();
        let routes = db.get_static(Some(AddressFamily::Ipv4)).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0], route2);

        // Remove final route
        db.remove_static_routes(&[route2]).unwrap();
        let routes = db.get_static(Some(AddressFamily::Ipv4)).unwrap();
        assert!(routes.is_empty());
    }

    #[test]
    fn test_static_routing_vlan_id_handling() {
        let db = get_test_db();
        let prefix4 = Ipv4Net::new_unchecked(
            Ipv4Addr::from_str("203.0.113.0").unwrap(),
            24,
        );

        // Test route without VLAN ID
        let route_no_vlan = StaticRouteKey {
            prefix: RibPrefix::with_host_cleared(prefix4.into()),
            nexthop: IpAddr::V4(Ipv4Addr::from_str("198.51.100.1").unwrap()),
            vlan_id: None,
            rib_priority: DEFAULT_RIB_PRIORITY_STATIC,
        };

        // Test route with VLAN ID
        let route_with_vlan = StaticRouteKey {
            prefix: RibPrefix::with_host_cleared(prefix4.into()),
            nexthop: IpAddr::V4(Ipv4Addr::from_str("198.51.100.2").unwrap()),
            vlan_id: Some(4094), // Maximum VLAN ID
            rib_priority: DEFAULT_RIB_PRIORITY_STATIC,
        };

        // Add both routes
        db.add_static_routes(&[route_no_vlan, route_with_vlan])
            .unwrap();

        // Verify both routes were added correctly
        let routes = db.get_static(Some(AddressFamily::Ipv4)).unwrap();
        assert_eq!(routes.len(), 2);

        let no_vlan_route =
            routes.iter().find(|r| r.vlan_id.is_none()).unwrap();
        assert_eq!(no_vlan_route.vlan_id, None);

        let vlan_route = routes.iter().find(|r| r.vlan_id.is_some()).unwrap();
        assert_eq!(vlan_route.vlan_id, Some(4094));

        // Clean up
        db.remove_static_routes(&[route_no_vlan, route_with_vlan])
            .unwrap();
    }

    #[test]
    fn test_ipv4_origin_crud() {
        let db = get_test_db();

        // Test creating IPv4 origins
        let prefixes = vec![
            Ipv4Net::new_unchecked(Ipv4Addr::new(192, 168, 1, 0), 24),
            Ipv4Net::new_unchecked(Ipv4Addr::new(10, 0, 0, 0), 8),
        ];

        const ASN: Asn = Asn::FourOctet(65001);

        // Create origin4 - should succeed
        db.create_origin4(ASN, &prefixes).expect("create origin4");

        // Get origin4 - should return created prefixes
        let retrieved = db.get_origin4(ASN).expect("get origin4");
        assert_eq!(retrieved.len(), 2);
        assert!(retrieved.contains(&prefixes[0]));
        assert!(retrieved.contains(&prefixes[1]));

        // Try to create again - should fail with conflict
        assert!(db.create_origin4(ASN, &prefixes).is_err());

        // A different ASN must not see the first ASN's origins, and may
        // create its own without conflicting.
        const OTHER_ASN: Asn = Asn::FourOctet(65002);
        assert!(
            db.get_origin4(OTHER_ASN)
                .expect("get other origin4")
                .is_empty()
        );
        let other_prefixes =
            vec![Ipv4Net::new_unchecked(Ipv4Addr::new(203, 0, 113, 0), 24)];
        db.create_origin4(OTHER_ASN, &other_prefixes)
            .expect("create other origin4");
        assert_eq!(db.get_origin4(ASN).expect("get origin4").len(), 2);

        // Update origin4 with different prefixes
        let new_prefixes =
            vec![Ipv4Net::new_unchecked(Ipv4Addr::new(172, 16, 0, 0), 12)];
        db.set_origin4(ASN, &new_prefixes).expect("set origin4");

        let updated = db.get_origin4(ASN).expect("get updated origin4");
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0], new_prefixes[0]);

        // Clear origin4 - must only clear this ASN's entries
        db.clear_origin4(ASN).expect("clear origin4");
        let empty = db.get_origin4(ASN).expect("get empty origin4");
        assert!(empty.is_empty());
        assert_eq!(
            db.get_origin4(OTHER_ASN).expect("get other origin4").len(),
            1
        );

        // Create again after clear - should succeed
        db.create_origin4(ASN, &prefixes)
            .expect("create after clear");
        let final_result = db.get_origin4(ASN).expect("get final origin4");
        assert_eq!(final_result.len(), 2);
    }

    #[test]
    fn test_ipv6_origin_crud() {
        let db = get_test_db();

        // Test creating IPv6 origins
        let prefixes = vec![
            Ipv6Net::new_unchecked(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
                32,
            ),
            Ipv6Net::new_unchecked(
                Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0),
                8,
            ),
        ];

        const ASN: Asn = Asn::FourOctet(65001);

        // Create origin6 - should succeed
        db.create_origin6(ASN, &prefixes).expect("create origin6");

        // Get origin6 - should return created prefixes
        let retrieved = db.get_origin6(ASN).expect("get origin6");
        assert_eq!(retrieved.len(), 2);
        assert!(retrieved.contains(&prefixes[0]));
        assert!(retrieved.contains(&prefixes[1]));

        // Try to create again - should fail with conflict
        assert!(db.create_origin6(ASN, &prefixes).is_err());

        // A different ASN must not see the first ASN's origins.
        const OTHER_ASN: Asn = Asn::FourOctet(65002);
        assert!(
            db.get_origin6(OTHER_ASN)
                .expect("get other origin6")
                .is_empty()
        );

        // Update origin6 with different prefixes
        let new_prefixes = vec![Ipv6Net::new_unchecked(
            Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0),
            48,
        )];
        db.set_origin6(ASN, &new_prefixes).expect("set origin6");

        let updated = db.get_origin6(ASN).expect("get updated origin6");
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0], new_prefixes[0]);

        // Clear origin6
        db.clear_origin6(ASN).expect("clear origin6");
        let empty = db.get_origin6(ASN).expect("get empty origin6");
        assert!(empty.is_empty());

        // Create again after clear - should succeed
        db.create_origin6(ASN, &prefixes)
            .expect("create after clear");
        let final_result = db.get_origin6(ASN).expect("get final origin6");
        assert_eq!(final_result.len(), 2);
    }

    #[test]
    fn test_prefix4_db_key_serialization() {
        let prefix =
            Ipv4Net::new_unchecked(Ipv4Addr::new(192, 168, 100, 0), 24);
        let key = prefix.db_key();

        // IPv4 address should be 4 bytes + 1 byte for length
        assert_eq!(key.len(), 5);
        assert_eq!(key[4], 24); // length byte

        // Test round-trip serialization
        let recovered =
            Ipv4Net::from_db_key(&key).expect("recover from db key");
        assert_eq!(recovered, prefix);
    }

    #[test]
    fn test_prefix6_db_key_serialization() {
        let prefix = Ipv6Net::new_unchecked(
            Ipv6Addr::new(0x2001, 0xdb8, 0xdead, 0xbeef, 0, 0, 0, 0),
            64,
        );
        let key = prefix.db_key();

        // IPv6 address should be 16 bytes + 1 byte for length
        assert_eq!(key.len(), 17);
        assert_eq!(key[16], 64); // length byte

        // Test round-trip serialization
        let recovered =
            Ipv6Net::from_db_key(&key).expect("recover from db key");
        assert_eq!(recovered, prefix);
    }

    #[test]
    fn test_prefix4_from_str() {
        let prefix_str = "192.168.1.0/24";
        let prefix: Ipv4Net = prefix_str.parse().expect("parse IPv4 prefix");
        assert_eq!(prefix.addr(), Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(prefix.width(), 24);

        // Test invalid format
        assert!("invalid".parse::<Ipv4Net>().is_err());
        assert!("192.168.1".parse::<Ipv4Net>().is_err());
        assert!("192.168.1.0/abc".parse::<Ipv4Net>().is_err());
    }

    /// Regression test for oxidecomputer/maghemite#651.
    ///
    /// `set_nexthop_shutdown` must actually update the `shutdown` field on
    /// existing paths. Before the fix, `BTreeSet::insert` was used instead
    /// of `BTreeSet::replace`, which silently dropped the update because
    /// `shutdown` is not part of `Path::Ord` identity.
    #[test]
    fn test_set_nexthop_shutdown_replaces_path() {
        use crate::StaticRouteKey;
        use mg_api_types::bgp::peer::PeerId;
        use mg_api_types::rdb::path::{BgpPathProperties, Path};
        use mg_api_types::rdb::{
            DEFAULT_RIB_PRIORITY_BGP, DEFAULT_RIB_PRIORITY_STATIC,
        };
        use oxnet::{Ipv4Net, Ipv6Net};

        let db = get_test_db();

        // --- IPv4 static path ---
        let nexthop4 = IpAddr::V4(Ipv4Addr::from_str("198.51.100.1").unwrap());
        let prefix4 =
            Ipv4Net::new_unchecked(Ipv4Addr::from_str("10.0.0.0").unwrap(), 24);
        let static_key4 = StaticRouteKey {
            prefix: RibPrefix::with_host_cleared(prefix4.into()),
            nexthop: nexthop4,
            vlan_id: None,
            rib_priority: DEFAULT_RIB_PRIORITY_STATIC,
        };
        db.add_static_routes(&[static_key4]).unwrap();

        // Verify path starts not-shutdown.
        let paths =
            db.get_prefix_paths(&RibPrefix::with_host_cleared(prefix4.into()));
        assert_eq!(paths.len(), 1);
        assert!(!paths[0].shutdown, "static v4 path should start active");

        // Shut it down.
        db.set_nexthop_shutdown(nexthop4, true);
        let paths =
            db.get_prefix_paths(&RibPrefix::with_host_cleared(prefix4.into()));
        assert_eq!(paths.len(), 1);
        assert!(paths[0].shutdown, "static v4 path should be shutdown");

        // Bring it back up.
        db.set_nexthop_shutdown(nexthop4, false);
        let paths =
            db.get_prefix_paths(&RibPrefix::with_host_cleared(prefix4.into()));
        assert_eq!(paths.len(), 1);
        assert!(!paths[0].shutdown, "static v4 path should be active again");

        // --- IPv6 static path ---
        let nexthop6 = IpAddr::V6(Ipv6Addr::from_str("fe80::1").unwrap());
        let prefix6 = Ipv6Net::new_unchecked(
            Ipv6Addr::from_str("2001:db8::").unwrap(),
            48,
        );
        let static_key6 = StaticRouteKey {
            prefix: RibPrefix::with_host_cleared(prefix6.into()),
            nexthop: nexthop6,
            vlan_id: None,
            rib_priority: DEFAULT_RIB_PRIORITY_STATIC,
        };
        db.add_static_routes(&[static_key6]).unwrap();

        db.set_nexthop_shutdown(nexthop6, true);
        let paths =
            db.get_prefix_paths(&RibPrefix::with_host_cleared(prefix6.into()));
        assert_eq!(paths.len(), 1);
        assert!(paths[0].shutdown, "static v6 path should be shutdown");

        db.set_nexthop_shutdown(nexthop6, false);
        let paths =
            db.get_prefix_paths(&RibPrefix::with_host_cleared(prefix6.into()));
        assert_eq!(paths.len(), 1);
        assert!(!paths[0].shutdown, "static v6 path should be active again");

        // --- IPv4 BGP path ---
        let bgp_nexthop =
            IpAddr::V4(Ipv4Addr::from_str("203.0.113.1").unwrap());
        let bgp_prefix = RibPrefix::with_host_cleared(
            Ipv4Net::new_unchecked(
                Ipv4Addr::from_str("172.16.0.0").unwrap(),
                16,
            )
            .into(),
        );
        let bgp_path = Path {
            nexthop: bgp_nexthop,
            nexthop_interface: None,
            rib_priority: DEFAULT_RIB_PRIORITY_BGP,
            shutdown: false,
            bgp: Some(BgpPathProperties {
                origin_as: 65001,
                peer: PeerId::Ip(bgp_nexthop),
                id: 1,
                med: None,
                local_pref: Some(100),
                as_path: vec![65001],
                stale: None,
            }),
            vlan_id: None,
        };
        db.add_bgp_prefixes(&[bgp_prefix], bgp_path.clone());

        // Verify path starts not-shutdown.
        let paths = db.get_prefix_paths(&bgp_prefix);
        assert_eq!(paths.len(), 1);
        assert!(!paths[0].shutdown, "bgp path should start active");

        // Shut it down.
        db.set_nexthop_shutdown(bgp_nexthop, true);
        let paths = db.get_prefix_paths(&bgp_prefix);
        assert_eq!(paths.len(), 1);
        assert!(paths[0].shutdown, "bgp path should be shutdown");

        // Bring it back up.
        db.set_nexthop_shutdown(bgp_nexthop, false);
        let paths = db.get_prefix_paths(&bgp_prefix);
        assert_eq!(paths.len(), 1);
        assert!(!paths[0].shutdown, "bgp path should be active again");
    }

    #[test]
    fn test_prefix6_from_str() {
        let prefix_str = "2001:db8::/32";
        let prefix: Ipv6Net = prefix_str.parse().expect("parse IPv6 prefix");
        assert_eq!(
            prefix.addr(),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)
        );
        assert_eq!(prefix.width(), 32);

        // Test invalid format
        assert!("invalid".parse::<Ipv6Net>().is_err());
        assert!("2001:db8:".parse::<Ipv6Net>().is_err());
        assert!("2001:db8::/abc".parse::<Ipv6Net>().is_err());
    }

    #[test]
    fn test_bfd_neighbor_storage_uses_v12_shape() {
        use mg_api_types::bfd::{BfdPeerConfig, SessionMode};
        use std::num::NonZeroU8;

        let db = get_test_db();
        let cfg = BfdPeerConfig {
            peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            listen: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            required_rx: 1_000_000,
            detection_threshold: NonZeroU8::new(3).expect("3 is nonzero"),
            mode: SessionMode::MultiHop,
        };
        db.add_bfd_neighbor(cfg).expect("added bfd neighbor");

        let tree = db
            .persistent
            .open_tree(super::BFD_NEIGHBOR)
            .expect("opened bfd tree");
        let raw = tree
            .get(cfg.peer.to_string())
            .expect("read bfd entry")
            .expect("bfd entry exists");
        let raw: serde_json::Value =
            serde_json::from_slice(&raw).expect("bfd entry is valid JSON");
        assert_eq!(
            raw,
            serde_json::json!({
                "peer": "192.0.2.1",
                "listen": "192.0.2.2",
                "required_rx": 1_000_000,
                "detection_threshold": 3,
                "mode": "MultiHop",
            }),
        );

        let stored = db.get_bfd_neighbors().expect("listed bfd neighbors");
        assert_eq!(stored.len(), 1);
        let BfdPeerConfig {
            peer,
            listen,
            required_rx,
            detection_threshold,
            mode,
        } = stored[0];
        assert_eq!(peer, cfg.peer);
        assert_eq!(listen, cfg.listen);
        assert_eq!(required_rx, cfg.required_rx);
        assert_eq!(detection_threshold, cfg.detection_threshold);
        match mode {
            SessionMode::MultiHop => {}
            SessionMode::SingleHop => panic!("expected MultiHop, got {mode:?}"),
        }
    }

    fn static_key(prefix: &str, nexthop: &str) -> StaticRouteKey {
        StaticRouteKey {
            prefix: RibPrefix::with_host_cleared(prefix.parse().unwrap()),
            nexthop: nexthop.parse().unwrap(),
            vlan_id: None,
            rib_priority: 0,
        }
    }

    fn static_json(prefix: &str, nexthop: &str) -> String {
        format!(
            r#"{{"prefix":"{prefix}","nexthop":"{nexthop}","vlan_id":null,"rib_priority":0}}"#
        )
    }

    fn seed_raw_static_routes(persistent: &sled::Db, routes: &[(&str, &str)]) {
        for (prefix, nexthop) in routes {
            let tree = match prefix.parse::<IpNet>().unwrap() {
                IpNet::V4(_) => STATIC4_ROUTES,
                IpNet::V6(_) => STATIC6_ROUTES,
            };
            persistent
                .open_tree(tree)
                .unwrap()
                .insert(static_json(prefix, nexthop), "")
                .unwrap();
        }
    }

    fn raw_static_keys(persistent: &sled::Db) -> Vec<String> {
        let mut keys = Vec::new();
        for tree in [STATIC4_ROUTES, STATIC6_ROUTES] {
            for item in persistent.open_tree(tree).unwrap().iter() {
                let (key, _) = item.unwrap();
                keys.push(String::from_utf8(key.to_vec()).unwrap());
            }
        }
        keys.sort();
        keys
    }

    fn nexthops(paths: Vec<Path>) -> BTreeSet<IpAddr> {
        paths.into_iter().map(|path| path.nexthop).collect()
    }

    fn rib_prefix(net: &str) -> RibPrefix {
        RibPrefix::with_host_cleared(net.parse().unwrap())
    }

    #[test]
    fn test_bestpath_fanout_change_notifies() {
        use mg_api_types::bgp::peer::PeerId;
        use mg_api_types::rdb::DEFAULT_RIB_PRIORITY_BGP;
        use mg_api_types::rdb::path::BgpPathProperties;

        let db = get_test_db();
        let bgp_path = |nexthop: &str| {
            let nexthop: IpAddr = nexthop.parse().unwrap();
            Path {
                nexthop,
                nexthop_interface: None,
                rib_priority: DEFAULT_RIB_PRIORITY_BGP,
                shutdown: false,
                bgp: Some(BgpPathProperties {
                    origin_as: 65001,
                    peer: PeerId::Ip(nexthop),
                    id: 1,
                    med: None,
                    local_pref: Some(100),
                    as_path: vec![65001],
                    stale: None,
                }),
                vlan_id: None,
            }
        };
        let prefix4 = rib_prefix("10.2.0.0/16");
        let prefix6 = rib_prefix("2001:db8:2::/64");
        let prefixes = [prefix4, prefix6];
        db.add_bgp_prefixes(&[prefix4], bgp_path("203.0.113.1"));
        db.add_bgp_prefixes(&[prefix4], bgp_path("203.0.113.2"));
        db.add_bgp_prefixes(&[prefix6], bgp_path("2001:db8::1"));
        db.add_bgp_prefixes(&[prefix6], bgp_path("2001:db8::2"));
        for prefix in prefixes {
            assert_eq!(db.get_selected_prefix_paths(&prefix).len(), 1);
        }

        let (tx, rx) = mpsc::channel();
        db.watch("test".to_string(), tx);

        let two = std::num::NonZeroU8::new(2).unwrap();
        db.set_bestpath_fanout(two).unwrap();
        for prefix in prefixes {
            assert_eq!(db.get_selected_prefix_paths(&prefix).len(), 2);
        }
        let n = rx.try_recv().expect("fanout change notifies");
        assert_eq!(n.changed, BTreeSet::from(prefixes));
        assert!(rx.try_recv().is_err());

        db.set_bestpath_fanout(two).unwrap();
        assert!(
            rx.try_recv().is_err(),
            "an unchanged fanout does not notify"
        );
    }

    #[test]
    fn test_bestpath_fanout_restart() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().to_str().unwrap();
        let fanout = std::num::NonZeroU8::new(3).unwrap();

        // Drop the first `Db` instance to release the sled's lock, then reopen
        // the same directory to check that startup reads the persisted fanout.
        {
            let db = Db::new(path, init_file_logger("rib.log")).unwrap();
            assert_eq!(
                db.get_bestpath_fanout(),
                super::DEFAULT_BESTPATH_FANOUT
            );
            db.set_bestpath_fanout(fanout).unwrap();
            assert_eq!(db.get_bestpath_fanout(), fanout);
        }

        let db = Db::new(path, init_file_logger("rib.log")).unwrap();
        assert_eq!(db.get_bestpath_fanout(), fanout);
        db.persistent
            .open_tree(super::SETTINGS)
            .unwrap()
            .insert(super::BESTPATH_FANOUT, &[0u8])
            .unwrap();
        db.persistent.flush().unwrap();
        drop(db);

        let db = Db::new(path, init_file_logger("rib.log")).unwrap();
        assert_eq!(db.get_bestpath_fanout(), super::DEFAULT_BESTPATH_FANOUT);
    }

    #[test]
    fn test_static_replay_order() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().to_str().unwrap();
        let route = |rib_priority| StaticRouteKey {
            rib_priority,
            ..static_key("192.0.2.0/24", "198.51.100.1")
        };
        {
            let db = Db::new(path, init_file_logger("rib.log")).unwrap();
            db.add_static_routes(&[route(2)]).unwrap();
            db.add_static_routes(&[route(10)]).unwrap();
        }

        let db = Db::new(path, init_file_logger("rib.log")).unwrap();
        let paths = db.get_prefix_paths(&rib_prefix("192.0.2.0/24"));
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].rib_priority, 10);
    }

    #[test]
    fn test_load_static_routes() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().to_str().unwrap();
        {
            let persistent = sled::open(path).unwrap();
            seed_raw_static_routes(
                &persistent,
                &[
                    ("10.0.0.0/24", "192.168.1.1"),
                    ("10.0.0.0/24", "192.168.1.2"),
                    ("2001:db8::/64", "fe80::1"),
                ],
            );
            persistent.flush().unwrap();
        }

        let db = Db::new(path, init_file_logger("rib.log")).unwrap();

        let mut expected = vec![
            static_json("10.0.0.0/24", "192.168.1.1"),
            static_json("10.0.0.0/24", "192.168.1.2"),
            static_json("2001:db8::/64", "fe80::1"),
        ];
        expected.sort();
        assert_eq!(raw_static_keys(&db.persistent), expected);

        let persisted: BTreeSet<_> =
            db.get_static(None).unwrap().into_iter().collect();
        assert_eq!(
            persisted,
            BTreeSet::from([
                static_key("10.0.0.0/24", "192.168.1.1"),
                static_key("10.0.0.0/24", "192.168.1.2"),
                static_key("2001:db8::/64", "fe80::1"),
            ])
        );
        assert_eq!(
            nexthops(db.get_prefix_paths(&rib_prefix("10.0.0.0/24"))),
            BTreeSet::from([
                "192.168.1.1".parse().unwrap(),
                "192.168.1.2".parse().unwrap(),
            ])
        );
        assert_eq!(
            nexthops(db.get_prefix_paths(&rib_prefix("2001:db8::/64"))),
            BTreeSet::from(["fe80::1".parse().unwrap()])
        );

        db.remove_static_routes(&[static_key("10.0.0.0/24", "192.168.1.1")])
            .unwrap();
        expected.retain(|k| *k != static_json("10.0.0.0/24", "192.168.1.1"));
        assert_eq!(raw_static_keys(&db.persistent), expected);
        assert_eq!(
            nexthops(db.get_prefix_paths(&rib_prefix("10.0.0.0/24"))),
            BTreeSet::from(["192.168.1.2".parse().unwrap()])
        );

        drop(db);
        let db = Db::new(path, init_file_logger("rib.log")).unwrap();
        assert_eq!(raw_static_keys(&db.persistent), expected);
        assert_eq!(
            nexthops(db.get_prefix_paths(&rib_prefix("10.0.0.0/24"))),
            BTreeSet::from(["192.168.1.2".parse().unwrap()])
        );
    }

    #[test]
    fn test_static_route_key_json_compat() {
        let legacy_v4 = r#"{"prefix":"10.0.0.0/24","nexthop":"192.168.1.1","vlan_id":100,"rib_priority":1}"#;
        let legacy_v6 = r#"{"prefix":"2001:db8::/64","nexthop":"fe80::1","vlan_id":null,"rib_priority":0}"#;

        let key4 = StaticRouteKey::with_host_cleared(
            serde_json::from_str::<StaticRoute4>(legacy_v4).unwrap(),
        );
        assert_eq!(key4.sled_key().unwrap(), legacy_v4);
        let key6 = StaticRouteKey::with_host_cleared(
            serde_json::from_str::<StaticRoute6>(legacy_v6).unwrap(),
        );
        assert_eq!(key6.sled_key().unwrap(), legacy_v6);

        let key = StaticRouteKey {
            prefix: rib_prefix("10.0.0.0/24"),
            nexthop: "192.168.1.1".parse().unwrap(),
            vlan_id: Some(100),
            rib_priority: 1,
        };
        assert_eq!(key4, key);

        let host_bits = r#"{"prefix":"10.0.0.7/24","nexthop":"192.168.1.1","vlan_id":100,"rib_priority":1}"#;
        let cleared = StaticRouteKey::with_host_cleared(
            serde_json::from_str::<StaticRoute4>(host_bits).unwrap(),
        );
        assert_eq!(cleared, key);
        assert_eq!(cleared.sled_key().unwrap(), legacy_v4);

        let v4_nexthop = StaticRouteKey {
            prefix: rib_prefix("2001:db8::/64"),
            nexthop: "192.168.1.1".parse().unwrap(),
            vlan_id: None,
            rib_priority: 0,
        };
        assert!(v4_nexthop.sled_key().is_err());
    }

    #[test]
    fn test_bgp_prefixes_with_host_bits() {
        use mg_api_types::bgp::peer::PeerId;
        use mg_api_types::rdb::DEFAULT_RIB_PRIORITY_BGP;
        use mg_api_types::rdb::path::BgpPathProperties;

        let db = get_test_db();
        let (tx, rx) = mpsc::channel();
        db.watch("test".to_string(), tx);

        let nexthop: IpAddr = "203.0.113.1".parse().unwrap();
        let peer = PeerId::Ip(nexthop);
        let path = Path {
            nexthop,
            nexthop_interface: None,
            rib_priority: DEFAULT_RIB_PRIORITY_BGP,
            shutdown: false,
            bgp: Some(BgpPathProperties {
                origin_as: 65001,
                peer: peer.clone(),
                id: 1,
                med: None,
                local_pref: Some(100),
                as_path: vec![65001],
                stale: None,
            }),
            vlan_id: None,
        };

        for (added, cleared, other, removed, subnet) in [
            (
                "10.1.2.3/16",
                "10.1.0.0/16",
                "10.1.255.255/16",
                "10.1.9.9/16",
                "10.1.0.0/24",
            ),
            (
                "2001:db8:1::1/48",
                "2001:db8:1::/48",
                "2001:db8:1:ffff::/48",
                "2001:db8:1:9::9/48",
                "2001:db8:1::/64",
            ),
        ] {
            let cleared_net: IpNet = cleared.parse().unwrap();

            db.add_bgp_prefixes(&[rib_prefix(added)], path.clone());
            let notification = rx.try_recv().expect("adding a prefix notifies");
            assert_eq!(
                notification.changed,
                BTreeSet::from([rib_prefix(cleared)])
            );
            assert_eq!(
                notification
                    .changed
                    .iter()
                    .map(RibPrefix::net)
                    .collect::<Vec<_>>(),
                vec![cleared_net]
            );
            assert_eq!(
                db.full_rib(None)
                    .keys()
                    .map(RibPrefix::net)
                    .collect::<Vec<_>>(),
                vec![cleared_net]
            );

            for query in [added, cleared, other] {
                let prefix = rib_prefix(query);
                assert_eq!(
                    nexthops(db.get_prefix_paths(&prefix)),
                    BTreeSet::from([nexthop])
                );
                assert_eq!(
                    nexthops(db.get_selected_prefix_paths(&prefix)),
                    BTreeSet::from([nexthop])
                );
            }
            assert!(db.get_prefix_paths(&rib_prefix(subnet)).is_empty());

            db.remove_bgp_prefixes(&[rib_prefix(removed)], &peer);
            let notification =
                rx.try_recv().expect("removing a prefix notifies");
            assert_eq!(
                notification
                    .changed
                    .iter()
                    .map(RibPrefix::net)
                    .collect::<Vec<_>>(),
                vec![cleared_net]
            );
            assert!(db.get_prefix_paths(&rib_prefix(cleared)).is_empty());
            assert!(
                db.get_selected_prefix_paths(&rib_prefix(added)).is_empty()
            );
            assert!(db.full_rib(None).is_empty());
        }
    }

    #[test]
    fn test_bgp_withdrawal_notifies_only_on_change() {
        use mg_api_types::bgp::peer::PeerId;
        use mg_api_types::rdb::DEFAULT_RIB_PRIORITY_BGP;
        use mg_api_types::rdb::path::BgpPathProperties;

        let db = get_test_db();
        let (tx, rx) = mpsc::channel();
        db.watch("test".to_string(), tx);

        let bgp_path = |nexthop: &str, local_pref| {
            let nexthop: IpAddr = nexthop.parse().unwrap();
            Path {
                nexthop,
                nexthop_interface: None,
                rib_priority: DEFAULT_RIB_PRIORITY_BGP,
                shutdown: false,
                bgp: Some(BgpPathProperties {
                    origin_as: 65001,
                    peer: PeerId::Ip(nexthop),
                    id: 1,
                    med: None,
                    local_pref: Some(local_pref),
                    as_path: vec![65001],
                    stale: None,
                }),
                vlan_id: None,
            }
        };
        let selected = bgp_path("203.0.113.1", 200);
        let unselected = bgp_path("203.0.113.2", 100);
        let unselected_peer = unselected.bgp.clone().unwrap().peer;
        let prefix = rib_prefix("10.1.0.0/16");

        db.add_bgp_prefixes(&[prefix], selected.clone());
        db.add_bgp_prefixes(&[prefix], unselected);
        while rx.try_recv().is_ok() {}
        assert_eq!(
            nexthops(db.get_selected_prefix_paths(&prefix)),
            BTreeSet::from([selected.nexthop])
        );

        db.remove_bgp_prefixes(&[prefix], &unselected_peer);
        let n = rx
            .try_recv()
            .expect("withdrawing an unselected path notifies");
        assert_eq!(n.changed, BTreeSet::from([prefix]));
        assert!(rx.try_recv().is_err());
        assert_eq!(
            nexthops(db.get_selected_prefix_paths(&prefix)),
            BTreeSet::from([selected.nexthop])
        );

        db.remove_bgp_prefixes(&[prefix], &unselected_peer);
        assert!(
            rx.try_recv().is_err(),
            "repeating a withdrawal does not notify"
        );
    }
}
