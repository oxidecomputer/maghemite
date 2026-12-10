// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The reconciler for transit routers, which programs the switch ASIC via
//! dendrite. See [`crate::reconciler`] for the overall design.

use crate::db::Db;
use crate::reconciler::mcast::McastReconciler;
use crate::reconciler::{
    RECONCILE_INTERVAL, ReconcilerTrigger, desired_underlay,
};
use crate::{dbg, err, inf, wrn};
use ddm_lower::dendrite::DendriteBackend;
use ddm_lower::{InterfaceName, Route};
use slog::Logger;
use slog_error_chain::InlineErrorChain;
use std::collections::HashSet;
use std::net::SocketAddrV6;
use tokio::time::MissedTickBehavior;

/// Tag used in log entries where the state machines use an interface name.
const LOG_TAG: &str = "transit_reconciler";

/// A reconciler for transit routers that applies the desired underlay routes
/// from the database to the switch ASIC via dendrite.
pub struct TransitReconciler {
    db: Db,
    backend: DendriteBackend,
    dpd_addr: SocketAddrV6,
    session_links: Vec<InterfaceName>,
    log: Logger,
}

impl TransitReconciler {
    pub fn new(
        db: Db,
        dpd_addr: SocketAddrV6,
        log: Logger,
        configured_addrobjs: &[String],
    ) -> Self {
        let session_links = configured_addrobjs
            .iter()
            .filter_map(|addrobj| {
                let Some((ifname, _)) = addrobj.split_once('/') else {
                    wrn!(
                        log,
                        LOG_TAG,
                        "omitting addrobj {addrobj:?} from multicast session \
                         links because it has no '/'"
                    );
                    return None;
                };
                Some(InterfaceName::new(ifname))
            })
            .collect();
        Self {
            db,
            backend: DendriteBackend::new(dpd_addr, &log),
            dpd_addr,
            session_links,
            log,
        }
    }

    /// Spawn the unicast and multicast reconcilers as separate tasks, so a
    /// slow pass in one doesn't hold up the other.
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        let mcast = McastReconciler::new(
            self.db.clone(),
            self.dpd_addr,
            self.session_links.clone(),
            &self.log,
        );
        tokio::spawn(mcast.run());
        tokio::spawn(self.run())
    }

    async fn run(self) {
        let mut rx = self.db.watch();
        let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            let trigger = tokio::select! {
                _ = ticker.tick() => {
                    ReconcilerTrigger::Timeout
                }
                changed = rx.changed() => {
                    if changed.is_err() {
                        // The Db was dropped; nothing left to reconcile.
                        inf!(
                            self.log,
                            LOG_TAG,
                            "exiting due to db drop (shutdown)"
                        );
                        return;
                    }
                    ReconcilerTrigger::WatchNotification
                }
            };
            let desired = desired_underlay(&rx.borrow_and_update().imported);
            self.reconcile(desired, trigger).await;
        }
    }

    /// Reconcile the desired state with dataplane state in dendrite
    async fn reconcile(
        &self,
        desired: HashSet<Route>,
        trigger: ReconcilerTrigger,
    ) {
        let current = match self.backend.list_underlay_routes().await {
            Ok(current) => current,
            Err(err) => {
                err!(
                    self.log,
                    LOG_TAG,
                    "{} pass: failed to list underlay routes: {}",
                    trigger,
                    InlineErrorChain::new(&err)
                );
                return;
            }
        };
        let remove: Vec<Route> =
            current.difference(&desired).cloned().collect();

        let add: Vec<Route> = desired.difference(&current).cloned().collect();

        dbg!(
            self.log,
            LOG_TAG,
            "{} pass: {} desired, adding {}, removing {}",
            trigger,
            desired.len(),
            add.len(),
            remove.len(),
        );

        // Remove stale routes before re-applying the desired set.
        //
        // Since dendrite removal is by prefix only, if we add route before
        // removal, we'll remove it along with the routes we actually intended
        // to delete.
        //
        // We can ignore the return value as we log all errors in the backend.
        self.backend.remove_underlay_routes(remove).await;
        self.backend.add_underlay_routes(add).await;
    }
}
