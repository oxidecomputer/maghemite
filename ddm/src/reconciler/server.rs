// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The reconciler for server routers, which programs the illumos kernel and
//! OPTE. See [`crate::reconciler`] for the overall design.

use crate::db::{Db, DbData, Vector, effective_route_set};
use crate::reconciler::{RECONCILE_INTERVAL, ReconcilerTrigger};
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

/// The underlay routes implied by a [`DbData`] snapshot on a server router.
///
/// Server routers install routes into the illumos kernel with a source address
/// (RTF_SETSRC): underlay routes are sourced from the underlay address and
/// bootstrap routes from the bootstrap address. Underlay routes are left out
/// until an underlay address is set, and an underlay route takes precedence
/// over a bootstrap route on the same vector. Routes that share a vector
/// collapse into one.
fn desired_underlay(data: &DbData) -> HashSet<Route> {
    let mut routes: HashSet<Route> = HashSet::new();
    let mut underlay: HashSet<&Vector> = HashSet::new();

    if let Some(underlay_addr) = data.underlay_addr {
        underlay.extend(data.imported_underlay.iter().map(|r| &r.vector));
        routes.extend(underlay.iter().map(|v| v.lower(Some(underlay_addr))));
    }

    routes.extend(
        data.imported_bootstrap
            .iter()
            .map(|r| &r.vector)
            .filter(|v| !underlay.contains(v))
            .map(|v| v.lower(Some(data.bootstrap_addr))),
    );

    routes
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
                return;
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

        backend.remove_underlay_routes(underlay_remove);
        backend.add_underlay_routes(underlay_add);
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
            backend.add_tunnel_routes(&tunnel_add);
        }
        if !tunnel_remove.is_empty() {
            backend.remove_tunnel_routes(&tunnel_remove);
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::reconciler::test_util::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_desired_underlay_underlay_takes_precedence() {
        let mut data = data(Some(UNDERLAY_ADDR));
        // Two underlay paths and one bootstrap path along one vector, and an
        // underlay path along another.
        data.imported_underlay.insert(route("fd00:1::/64", "a"));
        data.imported_underlay.insert(route("fd00:1::/64", "b"));
        data.imported_bootstrap.insert(route("fd00:1::/64", "a"));
        data.imported_underlay.insert(route("fd00:2::/64", "a"));

        let expected = HashSet::from([
            dataplane("fd00:1::/64", UNDERLAY_ADDR),
            dataplane("fd00:2::/64", UNDERLAY_ADDR),
        ]);
        assert_eq!(desired_underlay(&data), expected);
    }

    #[test]
    fn test_desired_underlay_waits_for_underlay_addr() {
        let mut data = data(None);
        // Without an underlay address, the bootstrap route stands even on a
        // vector an underlay route shares.
        data.imported_underlay.insert(route("fd00:1::/64", "a"));
        data.imported_underlay.insert(route("fd00:2::/64", "a"));
        data.imported_bootstrap.insert(route("fd00:1::/64", "a"));

        let expected =
            HashSet::from([dataplane("fd00:1::/64", BOOTSTRAP_ADDR)]);
        assert_eq!(desired_underlay(&data), expected);
    }

    #[test]
    fn test_desired_underlay_clears_host_bits() {
        let mut data = data(Some(UNDERLAY_ADDR));
        data.imported_underlay
            .insert(route("fd80:252f:7f85:13f0::1/64", "a"));
        data.imported_underlay
            .insert(route("fd80:252f:7f85:13f0::/64", "a"));

        let expected = HashSet::from([dataplane(
            "fd80:252f:7f85:13f0::/64",
            UNDERLAY_ADDR,
        )]);
        assert_eq!(desired_underlay(&data), expected);
    }
}
