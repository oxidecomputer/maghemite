// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! MRIB (Multicast Routing Information Base) lower-half synchronization.
//!
//! Advertises locally originated MRIB multicast groups to the DDM admin API,
//! which distributes them across the underlay to other sleds and racks. This is
//! the multicast analog of the unicast lower-half's tunnel-endpoint
//! origination.
//!
//! Origination reads from the MRIB by way of its watcher. On each change
//! notification, or once `MRIB_PERIODIC_SYNC_INTERVAL` elapses without a
//! notification, the loop reconciles the MRIB against the groups originated
//! from DDM. This works similarly to the unicast lower-half's loop (see
//! [`crate::spawn`]).
//!
//! After an `mgd` restart, the MRIB starts empty, with the sync withdrawing
//! the groups `mgd` had originated into `ddmd`. The Nexus multicast group
//! reconciler replays the configured routes. Static multicast routes are
//! kept in memory ([#957 review]).
//!
//! The inbound membership half (resolving DDM-imported routes into switch
//! replication members in `dpd`) lives in ddmd, where its input, the imported
//! set with each route's interface, is owned in-process.
//!
//! ## Data Flow
//!
//! ```text
//!   Origination (MRIB -> DDM -> underlay)
//!     MRIB (route changes)
//!         | [MribChangeNotification]
//!         v [MulticastDestination] (diff vs DDM originated)
//!     DDM admin API --[DDM exchange]--> other sleds/racks
//! ```
//!
//! See RFD 488 for the multicast architecture.
//!
//! [#957 review]: https://github.com/oxidecomputer/maghemite/pull/957#issuecomment-7053803443

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::{Builder, JoinHandle, sleep};
use std::time::Duration;

use ddm_api_types_versions::latest::net::MulticastDestination;
use rdb::Db;
use rdb::types::{MribChangeNotification, MulticastRouteKey};
use slog::{Logger, error};

use crate::ddm::{add_multicast_routes, remove_multicast_routes};
use crate::error::Error;
use crate::platform::Ddm;

pub(crate) const MG_LOWER_MRIB_TAG: &str = "mg-lower-mrib";

/// Interval between periodic MRIB full syncs.
///
/// This interval covers the case where an MRIB change notification is missed,
/// following from the unicast lower-half's 1s resync cadence (see
/// [`crate::spawn`]).
const MRIB_PERIODIC_SYNC_INTERVAL: Duration = Duration::from_secs(1);

/// The delay before retrying a failed MRIB sync.
///
/// This is independent of [`MRIB_PERIODIC_SYNC_INTERVAL`], separating
/// resync configuration from changing the retry rate.
const MRIB_SYNC_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Run the MRIB origination loop on a dedicated `mg-lower-mrib` thread.
///
/// # Errors
///
/// Returns an error if the thread cannot be spawned.
pub fn spawn(
    db: Db,
    log: Logger,
    rt: Arc<tokio::runtime::Handle>,
    ddm: impl Ddm + Send + 'static,
) -> std::io::Result<JoinHandle<()>> {
    Builder::new()
        .name(MG_LOWER_MRIB_TAG.to_string())
        .spawn(move || run(db, log, rt, &ddm))
}

/// Run the MRIB origination loop.
///
/// This function loops ad infinitum, watching for MRIB changes and advertising
/// locally originated multicast groups to DDM.
fn run(db: Db, log: Logger, rt: Arc<tokio::runtime::Handle>, ddm: &impl Ddm) {
    let mut rx = watch(&db);
    loop {
        if sync_pending(&db, ddm, &log, &rt, &rx).is_err() {
            sleep(MRIB_SYNC_RETRY_DELAY);
            continue;
        }

        match rx.recv_timeout(MRIB_PERIODIC_SYNC_INTERVAL) {
            Ok(_) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                error!(log, "MRIB watcher disconnected");
                rx = watch(&db);
            }
        }
    }
}

fn watch(db: &Db) -> Receiver<MribChangeNotification> {
    let (tx, rx) = channel();
    // Registering under the same tag replaces any watcher left over from a
    // previous registration.
    db.watch_mrib(MG_LOWER_MRIB_TAG.into(), tx);
    rx
}

/// Drain all pending notifications and reconcile the current MRIB with DDM.
///
/// # Errors
///
/// Propagates errors from `sync`.
fn sync_pending(
    db: &Db,
    ddm: &impl Ddm,
    log: &Logger,
    rt: &Arc<tokio::runtime::Handle>,
    rx: &Receiver<MribChangeNotification>,
) -> Result<(), Error> {
    rx.try_iter().for_each(std::mem::drop);
    sync(db, ddm, log, rt)
}

/// Synchronize MRIB origination to DDM.
///
/// Advertises MRIB routes missing from DDM, withdrawing what's originated in
/// DDM that isn't in the MRIB (akin to what the unicast lower half does for
/// tunnel endpoints).
///
/// # Errors
///
/// Returns an error if DDM's originated groups cannot be read or if
/// advertising or withdrawing a destination fails.
pub(crate) fn sync<D: Ddm>(
    db: &Db,
    ddm: &D,
    log: &Logger,
    rt: &Arc<tokio::runtime::Handle>,
) -> Result<(), Error> {
    let desired: HashMap<MulticastRouteKey, MulticastDestination> = db
        .get_mcast_routes(None)
        .into_values()
        .map(|route| {
            let destination = MulticastDestination {
                key: route.key,
                underlay_group: route.underlay_group,
            };
            (route.key, destination)
        })
        .collect();

    let current: HashSet<MulticastDestination> = rt
        .block_on(ddm.get_originated_multicast_groups())
        .inspect_err(|e| {
            error!(log, "get originated multicast groups error";
                "error" => format!("{e}"))
        })?
        .into_inner()
        .into_iter()
        .collect();

    let to_advertise: Vec<MulticastDestination> = desired
        .values()
        .filter(|destination| !current.contains(*destination))
        .copied()
        .collect();
    let (replaced, withdrawn): (Vec<_>, Vec<_>) = current
        .iter()
        .filter(|destination| {
            desired.get(&destination.key) != Some(*destination)
        })
        .copied()
        .partition(|destination| desired.contains_key(&destination.key));

    // Replaced destinations wait for their successors to be advertised, while
    // other withdrawals don't depend on the advertise.
    let advertised = add_multicast_routes(ddm, to_advertise, rt, log);
    remove_multicast_routes(ddm, withdrawn, rt, log)?;
    advertised?;
    remove_multicast_routes(ddm, replaced, rt, log)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::Ordering;

    use rdb::test::{TestDb, get_test_db};
    use rdb::types::{
        ExternalMulticastIp, MulticastRoute, MulticastRouteKey,
        MulticastSourceProtocol, StaticMulticastGroupKey,
        UnderlayMulticastIpv6,
    };

    use super::*;
    use crate::platform::test::{MulticastCall, TestDdm};

    const TEST_GROUP_ID: uuid::Uuid = uuid::Uuid::from_u128(1);

    struct SyncFixture {
        _rt: tokio::runtime::Runtime,
        handle: Arc<tokio::runtime::Handle>,
        log: Logger,
        db: TestDb,
        ddm: TestDdm,
    }

    impl SyncFixture {
        fn new(name: &str) -> Self {
            let rt = tokio::runtime::Runtime::new().expect("build runtime");
            let handle = Arc::new(rt.handle().clone());
            let log = Logger::root(slog::Discard, slog::o!());
            let db = get_test_db(name, log.clone()).unwrap();
            Self {
                _rt: rt,
                handle,
                log,
                db,
                ddm: TestDdm::default(),
            }
        }

        fn sync(&mut self) -> Result<(), Error> {
            sync(&self.db, &self.ddm, &self.log, &self.handle)
        }

        fn seed_ddm(&self, route: &MulticastRoute) {
            self.ddm
                .multicast_originated
                .lock()
                .unwrap()
                .push(destination(route));
        }

        fn originated(&self) -> Vec<MulticastDestination> {
            self.ddm.multicast_originated.lock().unwrap().clone()
        }

        fn take_calls(&self) -> Vec<MulticastCall> {
            std::mem::take(&mut *self.ddm.multicast_calls.lock().unwrap())
        }

        fn add(&self, routes: &[MulticastRoute]) {
            self.db.add_mcast_routes(routes.iter().cloned());
        }

        fn remove(&self, key: MulticastRouteKey) {
            self.db.remove_group_mcast_routes(TEST_GROUP_ID, &[key]);
        }
    }

    fn static_source() -> MulticastSourceProtocol {
        MulticastSourceProtocol::Static {
            group_id: TEST_GROUP_ID,
        }
    }

    fn test_underlay() -> UnderlayMulticastIpv6 {
        UnderlayMulticastIpv6::new(Ipv6Addr::new(0xff04, 0, 0, 0, 0, 0, 0, 1))
            .expect("valid underlay address")
    }

    fn destination(route: &MulticastRoute) -> MulticastDestination {
        MulticastDestination {
            key: route.key,
            underlay_group: route.underlay_group,
        }
    }

    /// Build an any-source (*,G) static route for the given IPv4 group.
    fn asm_route(a: u8, b: u8, c: u8, d: u8) -> MulticastRoute {
        let group = ExternalMulticastIp::new(Ipv4Addr::new(a, b, c, d).into())
            .expect("valid group");
        let key = MulticastRouteKey::any_source(group).unwrap();
        MulticastRoute::new(key, test_underlay(), static_source())
    }

    /// Build an any-source (*,G) static route for an IPv6 group in
    /// `ff0e::/16`, with a distinct underlay (1:1 overlay-to-underlay
    /// mapping).
    fn asm_route_v6(last: u16) -> MulticastRoute {
        let group = ExternalMulticastIp::new(
            Ipv6Addr::new(0xff0e, 0, 0, 0, 0, 0, 0, last).into(),
        )
        .expect("valid group");
        let underlay = UnderlayMulticastIpv6::new(Ipv6Addr::new(
            0xff04, 0, 0, 0, 0, 0, 0x1, last,
        ))
        .expect("valid underlay address");
        let key = MulticastRouteKey::any_source(group).unwrap();
        MulticastRoute::new(key, underlay, static_source())
    }

    fn with_underlay(route: &MulticastRoute, last: u16) -> MulticastRoute {
        let underlay = UnderlayMulticastIpv6::new(Ipv6Addr::new(
            0xff04, 0, 0, 0, 0, 0, 0x2, last,
        ))
        .expect("valid underlay address");
        MulticastRoute::new(route.key, underlay, route.source_protocol)
    }

    fn group_remove(route: &MulticastRoute) -> StaticMulticastGroupKey {
        StaticMulticastGroupKey {
            group: route.key.group(),
            group_id: uuid::Uuid::new_v4(),
        }
    }

    #[test]
    fn sync_advertises_groups_missing_from_ddm() {
        let mut f = SyncFixture::new("mrib_sync_add");
        let route = asm_route(225, 1, 1, 1);
        f.add(std::slice::from_ref(&route));

        f.sync().unwrap();

        assert_eq!(f.originated(), vec![destination(&route)]);
    }

    #[test]
    fn sync_advertises_v4_and_v6_overlay_groups() {
        let mut f = SyncFixture::new("mrib_sync_v6");
        let v4 = asm_route(225, 1, 1, 1);
        let v6 = asm_route_v6(1);
        f.add(&[v4.clone(), v6.clone()]);

        f.sync().unwrap();

        assert_eq!(
            f.originated().into_iter().collect::<HashSet<_>>(),
            HashSet::from([destination(&v4), destination(&v6)])
        );
    }

    #[test]
    fn sync_withdraws_destinations_missing_from_mrib() {
        let mut f = SyncFixture::new("mrib_sync_missing");
        let unknown = asm_route(225, 9, 9, 9);
        f.seed_ddm(&unknown);

        f.sync().unwrap();

        assert!(f.originated().is_empty());
    }

    #[test]
    fn sync_in_sync_makes_no_changes() {
        let mut f = SyncFixture::new("mrib_sync_noop");
        let route = asm_route(225, 5, 5, 5);
        f.add(std::slice::from_ref(&route));
        f.seed_ddm(&route);

        f.sync().unwrap();

        assert_eq!(f.originated(), vec![destination(&route)]);
        assert!(f.take_calls().is_empty());
    }

    #[test]
    fn sync_adds_and_withdraws_together() {
        let mut f = SyncFixture::new("mrib_sync_mixed");
        let removed = asm_route(225, 1, 1, 1);
        f.add(std::slice::from_ref(&removed));
        f.sync().unwrap();

        let added = asm_route(225, 2, 2, 2);
        f.remove(removed.key);
        f.add(std::slice::from_ref(&added));
        f.sync().unwrap();

        assert_eq!(f.originated(), vec![destination(&added)]);
    }

    #[test]
    fn sync_withdraws_removed_route() {
        let mut f = SyncFixture::new("mrib_sync_withdraw");
        let removed = asm_route(225, 1, 1, 1);
        let other = asm_route(225, 2, 2, 2);
        f.add(&[removed.clone(), other.clone()]);
        f.sync().unwrap();

        f.remove(removed.key);
        f.sync().unwrap();

        assert_eq!(
            f.originated(),
            vec![destination(&other)],
            "unrelated group must remain advertised"
        );
    }

    #[test]
    fn sync_readvertises_missing_destinations() {
        let mut f = SyncFixture::new("mrib_sync_readvertise");
        let route = asm_route(225, 1, 1, 1);
        f.add(std::slice::from_ref(&route));
        f.sync().unwrap();

        f.ddm.multicast_originated.lock().unwrap().clear();
        f.sync().expect("sync after ddmd restart");

        assert_eq!(f.originated(), vec![destination(&route)]);
    }

    #[test]
    fn sync_replaces_stale_underlay() {
        let mut f = SyncFixture::new("mrib_sync_underlay");
        let before = asm_route(225, 1, 1, 1);
        let after = with_underlay(&before, 1);
        f.add(std::slice::from_ref(&before));
        f.sync().unwrap();

        f.add(std::slice::from_ref(&after));
        f.take_calls();
        f.sync().unwrap();

        assert_eq!(f.originated(), vec![destination(&after)]);
        assert_eq!(
            f.take_calls(),
            vec![
                MulticastCall::Advertise(vec![destination(&after)]),
                MulticastCall::Withdraw(vec![destination(&before)]),
            ]
        );
    }

    #[test]
    fn sync_replaces_stale_underlay_still_in_ddm() {
        let mut f = SyncFixture::new("mrib_sync_stale_underlay");
        let previous = asm_route(225, 1, 1, 1);
        let current = with_underlay(&previous, 1);
        f.seed_ddm(&previous);
        f.add(std::slice::from_ref(&current));

        f.sync().unwrap();

        assert_eq!(f.originated(), vec![destination(&current)]);
        assert_eq!(
            f.take_calls(),
            vec![
                MulticastCall::Advertise(vec![destination(&current)]),
                MulticastCall::Withdraw(vec![destination(&previous)]),
            ]
        );
    }

    #[test]
    fn sync_retries_failed_withdrawal() {
        let mut f = SyncFixture::new("mrib_sync_retry");
        let route = asm_route(225, 1, 1, 1);
        f.add(std::slice::from_ref(&route));
        f.sync().unwrap();

        f.remove(route.key);
        f.ddm.fail_multicast_withdraw.store(true, Ordering::SeqCst);
        f.sync().expect_err("withdraw fails");
        assert_eq!(f.originated(), vec![destination(&route)]);
        f.ddm.fail_multicast_withdraw.store(false, Ordering::SeqCst);

        f.add(std::slice::from_ref(&route));
        f.take_calls();
        f.sync().expect("sync re-add");
        assert_eq!(f.originated(), vec![destination(&route)]);
        assert!(f.take_calls().is_empty());

        f.remove(route.key);
        f.sync().expect("sync retry");
        assert!(f.originated().is_empty());
    }

    #[test]
    fn sync_withdraws_removed_route_when_advertise_fails() {
        let mut f = SyncFixture::new("mrib_sync_withdraw_on_failed_add");
        let removed = asm_route(225, 1, 1, 1);
        let before = asm_route(225, 2, 2, 2);
        f.add(&[removed.clone(), before.clone()]);
        f.sync().unwrap();

        let after = with_underlay(&before, 1);
        f.remove(removed.key);
        f.add(std::slice::from_ref(&after));
        f.ddm.fail_multicast_advertise.store(true, Ordering::SeqCst);
        f.sync().expect_err("advertise fails");

        let originated = f.originated();
        assert!(!originated.contains(&destination(&removed)));
        assert!(originated.contains(&destination(&before)));
    }

    #[test]
    fn sync_adopts_lost_advertisement() {
        let mut f = SyncFixture::new("mrib_sync_failed_add");
        let route = asm_route(225, 1, 1, 1);
        f.add(std::slice::from_ref(&route));

        f.ddm.fail_multicast_advertise.store(true, Ordering::SeqCst);
        f.sync().expect_err("advertise fails");
        assert_eq!(f.originated(), vec![destination(&route)]);
        f.ddm
            .fail_multicast_advertise
            .store(false, Ordering::SeqCst);

        f.take_calls();
        f.sync().expect("sync after lost reply");
        assert_eq!(f.originated(), vec![destination(&route)]);
        assert!(f.take_calls().is_empty());

        f.remove(route.key);
        f.sync().expect("sync removal");

        assert!(f.originated().is_empty());
    }

    #[test]
    fn sync_keeps_replacement_group_after_stale_delete() {
        let mut f = SyncFixture::new("mrib_sync_replacement_group");
        let route = MulticastRoute {
            source_protocol: MulticastSourceProtocol::Static {
                group_id: uuid::Uuid::new_v4(),
            },
            ..asm_route(225, 1, 1, 1)
        };
        f.add(std::slice::from_ref(&route));
        f.seed_ddm(&route);

        f.db.remove_mcast_groups(&[group_remove(&route)]);
        f.sync().unwrap();

        assert_eq!(f.originated(), vec![destination(&route)]);
        assert!(f.take_calls().is_empty());
        assert!(f.db.get_mcast_route(&route.key).is_some());
    }

    #[test]
    fn sync_retries_after_ddm_read_fails() {
        let mut f = SyncFixture::new("mrib_sync_read_failure");
        let route = asm_route(225, 1, 1, 1);
        f.seed_ddm(&route);

        f.ddm.fail_multicast_get.store(true, Ordering::SeqCst);
        f.sync().expect_err("DDM read fails");
        assert_eq!(f.originated(), vec![destination(&route)]);
        f.ddm.fail_multicast_get.store(false, Ordering::SeqCst);

        f.sync().unwrap();
        assert!(f.originated().is_empty());
    }
}
