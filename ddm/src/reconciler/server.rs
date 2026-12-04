// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The reconciler for server routers, which programs the illumos kernel and
//! OPTE. See [`crate::reconciler`] for the overall design.

use crate::db::{Db, DbData, effective_route_set};
use crate::reconciler::{
    RECONCILE_INTERVAL, ReconcilerTrigger, desired_underlay,
};
use crate::{dbg, err, inf};
use ddm_api_types::net::TunnelOrigin;
use ddm_lower::illumos::IllumosBackend;
use ddm_lower::{InterfaceName, Route};
use slog::{Logger, o};
use slog_error_chain::InlineErrorChain;
use std::collections::HashSet;
use std::sync::Arc;
use tokio::time::MissedTickBehavior;

/// Tag used in log entries where the state machines use an interface name.
/// Also used as the pseudo interface name for OPTE tunnel route operations.
const LOG_TAG: &str = "server_reconciler";

/// The dataplane state implied by a [`DbData`] snapshot on a server router.
#[derive(Default, Clone)]
struct Desired {
    underlay: HashSet<Route>,
    tunnel: HashSet<TunnelOrigin>,
}

impl Desired {
    fn new(data: &DbData) -> Self {
        Self {
            underlay: desired_underlay(data),
            tunnel: effective_route_set(&data.imported_tunnel)
                .iter()
                .map(|r| r.origin)
                .collect(),
        }
    }
}

/// A reconciler for server routers that applies the desired underlay routes
/// from the database to the illumos kernel and the desired tunnel routes to
/// OPTE.
pub struct ServerReconciler {
    db: Db,
    // The libnet/OPTE calls are synchronous and run on the blocking pool.
    backend: Arc<IllumosBackend>,
    log: Logger,
}

impl ServerReconciler {
    pub fn new(db: Db, log: Logger, valid_addrobjs: &[String]) -> Self {
        let routable_interfaces = valid_addrobjs
            .iter()
            .map(|addrobj| {
                // SAFETY: `expect` is fine, because this is hardcoded smf
                // config. We expect it's correct or nothing will work, and
                // so we should fail hard and fast.
                InterfaceName::new(
                    addrobj
                        .split_once('/')
                        .expect("addrobj formatted correctly")
                        .0,
                )
            })
            .collect();
        Self {
            backend: Arc::new(IllumosBackend::new(&log, routable_interfaces)),
            db,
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
                _ = ticker.tick() => { ReconcilerTrigger::Timeout }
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
            let desired = Desired::new(&rx.borrow_and_update());
            self.reconcile(desired, trigger).await;
        }
    }

    /// Run one reconciliation pass.
    ///
    /// Awaiting the pass serializes reconciliation; the watch channel coalesces
    /// any changes that arrive meanwhile.
    ///
    /// Each pass compares the current data plane state to the desired state,
    /// adding new routes that don't exist in the current state, and removing
    /// routes that no longer exist in the desired state.
    async fn reconcile(&self, desired: Desired, trigger: ReconcilerTrigger) {
        let backend = self.backend.clone();
        let log = self.log.clone();
        let result = tokio::task::spawn_blocking(move || {
            let Desired { underlay, tunnel } = desired;
            Self::reconcile_underlay_routes(underlay, trigger, &backend, &log);
            Self::reconcile_tunnel_routes(tunnel, trigger, &backend, &log);
        })
        .await;

        // This workspace builds with panic=abort, so a panicking pass aborts
        // the whole process rather than surfacing here as a JoinError, and
        // nothing cancels the blocking task. The join can only fail while the
        // runtime is already shutting down.
        result.expect("reconcile pass failed");
    }

    fn reconcile_underlay_routes(
        desired: HashSet<Route>,
        trigger: ReconcilerTrigger,
        backend: &IllumosBackend,
        log: &Logger,
    ) {
        let log = log.new(o!("routes" => "underlay"));
        let current = match backend.get_owned_routes() {
            Ok(routes) => routes,
            Err(err) => {
                err!(
                    log,
                    LOG_TAG,
                    "{} pass: Failed to retrieve routes from illumos: {}",
                    trigger,
                    InlineErrorChain::new(&err)
                );

                // If we can't retrieve routes, this ensures we'll try to
                // add all routes, and won't try to delete any below.
                //
                // The next time through we'll hopefully succeed and be
                // more precise.
                //
                // We could also choose to exit here and try again in the
                // next pass, but it's possible that `get_owned_routes`
                // fails, but the add succeeds, thus preventing us from
                // having to wait for the next reconciliation to add new
                // routes.
                HashSet::new()
            }
        };

        let underlay_remove: Vec<Route> =
            current.difference(&desired).cloned().collect();

        let underlay_add: Vec<Route> =
            desired.difference(&current).cloned().collect();

        dbg!(
            log,
            LOG_TAG,
            "{} pass for underlay: {} desired, adding {}, removing {}",
            trigger,
            desired.len(),
            underlay_add.len(),
            underlay_remove.len(),
        );

        // We log failures in the backend. No need to duplicate here,
        // although we may want to collect stats in the future.
        let _ = backend.remove_underlay_routes(underlay_remove);

        // We log failures in the backend. No need to duplicate here,
        // although we may want to collect stats in the future.
        let _ = backend.add_underlay_routes(underlay_add);
    }

    fn reconcile_tunnel_routes(
        desired: HashSet<TunnelOrigin>,
        trigger: ReconcilerTrigger,
        backend: &IllumosBackend,
        log: &Logger,
    ) {
        let log = log.new(o!("routes" => "tunnel"));
        let Ok(current) = backend.get_tunnel_routes() else {
            // We already log errors in the backend
            return;
        };

        let tunnel_remove: HashSet<TunnelOrigin> =
            current.difference(&desired).copied().collect();

        let tunnel_add: HashSet<TunnelOrigin> =
            desired.difference(&current).copied().collect();

        dbg!(
            log,
            LOG_TAG,
            "{} pass for tunnel: {} desired, adding {}, removing {}",
            trigger,
            desired.len(),
            tunnel_add.len(),
            tunnel_remove.len(),
        );

        // Tunnel endpoints for one prefix are added and cleared
        // individually. We add before removing so that we never leave a
        // prefix without a TEP unnecessarily.
        if !tunnel_add.is_empty() {
            // We already log errors in the backend
            let _ = backend.add_tunnel_routes(&tunnel_add);
        }
        if !tunnel_remove.is_empty() {
            // We already log errors in the backend
            let _ = backend.remove_tunnel_routes(&tunnel_remove);
        }
    }
}
