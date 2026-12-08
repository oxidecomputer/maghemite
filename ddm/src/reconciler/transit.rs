// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The reconciler for transit routers, which programs the switch ASIC via
//! dendrite. See [`crate::reconciler`] for the overall design.

use crate::db::{Db, DbData};
use crate::reconciler::{RECONCILE_INTERVAL, ReconcilerTrigger};
use crate::{dbg, err, inf};
use ddm_lower::Route;
use ddm_lower::dendrite::DendriteBackend;
use slog::Logger;
use slog_error_chain::InlineErrorChain;
use std::collections::HashSet;
use std::net::SocketAddrV6;
use tokio::time::MissedTickBehavior;

/// Tag used in log entries where the state machines use an interface name.
const LOG_TAG: &str = "transit_reconciler";

/// The underlay routes implied by a [`DbData`] snapshot on a transit router.
///
/// Dendrite has no notion of a source address, so routes carry none, and
/// underlay and bootstrap routes are forwarded the same way. Routes that share
/// a vector collapse into one.
fn desired_underlay(data: &DbData) -> HashSet<Route> {
    data.imported_underlay
        .iter()
        .chain(&data.imported_bootstrap)
        .map(|r| r.vector.lower(None))
        .collect()
}

/// A reconciler for transit routers that applies the desired underlay routes
/// from the database to the switch ASIC via dendrite.
pub struct TransitReconciler {
    db: Db,
    backend: DendriteBackend,
    log: Logger,
}

impl TransitReconciler {
    pub fn new(db: Db, dpd_addr: SocketAddrV6, log: Logger) -> Self {
        Self {
            db,
            backend: DendriteBackend::new(dpd_addr, &log),
            log,
        }
    }

    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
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
            let desired = desired_underlay(&rx.borrow_and_update());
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

#[cfg(test)]
mod test {
    use super::*;
    use crate::reconciler::test_util::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_desired_underlay_has_no_sources() {
        // Even with an underlay address, transit routes carry no source, and
        // underlay and bootstrap routes on one vector collapse into one.
        let mut data = data(Some(UNDERLAY_ADDR));
        data.imported_underlay.insert(route("fd00:1::/64", "a"));
        data.imported_underlay.insert(route("fd00:1::/64", "b"));
        data.imported_bootstrap.insert(route("fd00:1::/64", "a"));
        data.imported_bootstrap.insert(route("fd00:2::/64", "a"));

        let expected = HashSet::from([
            sourceless("fd00:1::/64"),
            sourceless("fd00:2::/64"),
        ]);
        assert_eq!(desired_underlay(&data), expected);
    }
}
