// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! This is the Maghemite external networking lower half. Its responsible for
//! synchronizing information in a routing information base onto an underlying
//! routing platform. The only platform currently supported is Dendrite.

#![allow(clippy::result_large_err)]
use crate::dendrite::{
    RouteHash, ensure_router, get_routes_for_prefix, update_dendrite,
};
use crate::error::Error;
use ddm::{
    BOUNDARY_SERVICES_VNI, add_tunnel_routes, remove_tunnel_routes,
    withdraw_tep_underlay_origin,
};
use ddm_api_types_versions::latest::net::TunnelOrigin;
use dendrite::link_is_up;
use log::mgl_log;
use mg_common::stats::MgLowerStats as Stats;
use oxnet::IpNet;
use platform::{Ddm, Dpd, SwitchZone};
use rdb::Rib;
use rdb::types::RouterUuid;
use rdb::{DEFAULT_ROUTE_PRIORITY, PrefixChangeNotification, RouterDb};
use slog::Logger;
use std::collections::HashSet;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::thread::sleep;
use std::time::Duration;

// Re-export production backends so callers (e.g. mgd) can construct them.
#[cfg(target_os = "illumos")]
pub use {
    crate::dendrite::new_dpd_client,
    ddm::new_ddm_client,
    platform::{ProductionDdm, ProductionDpd, ProductionSwitchZone},
};

mod ddm;
mod dendrite;
mod error;
mod log;
mod platform;

#[cfg(test)]
mod test;

/// Tag used for managing both dpd and rdb elements.
const MG_LOWER_TAG: &str = "mg-lower";
const COMPONENT_MG_LOWER: &str = MG_LOWER_TAG;
const MOD_SYNC: &str = "sync";
const UNIT_EVENT_LOOP: &str = "event_loop";

/// The router id on a router's tunnel origins in ddm. The default router's
/// origins have none.
fn tunnel_origin_id(router: RouterUuid) -> Option<uuid::Uuid> {
    (router != rdb::DEFAULT_ROUTER_ID).then_some(router.0)
}

/// This is the primary entry point for the lower half. It loops until
/// `shutdown` is set, observing changes in the routing databse and
/// synchronizing them to the underlying forwarding platform. The loop sets up
/// a watcher to start receiving events, does an initial synchronization, then
/// responds to changes moving foward. When `shutdown` is set, the router is
/// removed from the underlying platforms before returning. The loop runs on
/// the calling thread, so callers are responsible for running this function
/// in a separate thread if asynchronous execution is required.
#[allow(clippy::too_many_arguments)]
pub fn run(
    db: RouterDb,
    log: Logger,
    stats: Arc<Stats>,
    rt: Arc<tokio::runtime::Handle>,
    shutdown: Arc<AtomicBool>,
    dpd: &impl Dpd,
    ddm: &impl Ddm,
    sw: &impl SwitchZone,
) {
    loop {
        if shutdown.load(Ordering::Relaxed) {
            return withdraw_all(&db, &log, dpd, ddm, &rt);
        }

        let (tx, rx) = channel();

        // start the db watcher first so we catch any changes that may occur while
        // we're initializing
        db.watch(format!("{MG_LOWER_TAG}/{}", db.id()), tx);

        if let Err(e) = full_sync(&db, &log, dpd, ddm, sw, &stats, rt.clone()) {
            mgl_log!(log,
                error,
                "initialization failed: {e}";
                "error" => format!("{e}")
            );
            mgl_log!(log, info, "restarting sync loop in one second";);
            sleep(Duration::from_secs(1));
            continue;
        };

        // handle any changes that occur
        loop {
            if shutdown.load(Ordering::Relaxed) {
                return withdraw_all(&db, &log, dpd, ddm, &rt);
            }
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(change) => {
                    if let Err(e) = handle_change(
                        &db,
                        change,
                        &log,
                        dpd,
                        ddm,
                        sw,
                        rt.clone(),
                    ) {
                        mgl_log!(log,
                            error,
                            "handling change failed: {e}";
                            "error" => format!("{e}")
                        );
                        mgl_log!(log, info, "restarting sync loop";);
                        continue;
                    }
                }
                // if we've not received updates in the timeout interval, do a
                // full sync in case something has changed out from under us.
                Err(RecvTimeoutError::Timeout) => {
                    if let Err(e) =
                        full_sync(&db, &log, dpd, ddm, sw, &stats, rt.clone())
                    {
                        mgl_log!(log,
                            error,
                            "initialization failed: {e}";
                            "error" => format!("{e}")
                        );
                        mgl_log!(log, info, "restarting sync loop in one second";);
                        sleep(Duration::from_secs(1));
                        continue;
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    mgl_log!(log,
                        error,
                        "mg-lower rdb watcher disconnected";
                        "error" => format!("{}", RecvTimeoutError::Disconnected)
                    );
                    break;
                }
            }
        }
    }
}

/// Synchronize the underlying platforms with a complete set of routes from the
/// RIB. The router is created in dpd first, so this also recovers from a dpd
/// restart.
fn full_sync(
    db: &RouterDb,
    log: &Logger,
    dpd: &impl Dpd,
    ddm: &impl Ddm,
    sw: &impl SwitchZone,
    _stats: &Arc<Stats>, //TODO(ry)
    rt: Arc<tokio::runtime::Handle>,
) -> Result<(), Error> {
    let rib_in = db.full_rib(None);
    let rib_loc = db.loc_rib(None);

    ensure_router(db.id(), db.tep(), dpd, ddm, rt.clone(), log)?;

    // Compute the bestpath for each prefix and synchronize the ASIC routing
    // tables with the chosen paths.
    for prefix in rib_in.keys() {
        sync_prefix(
            db.id(),
            db.tep(),
            &rib_loc,
            prefix,
            dpd,
            ddm,
            sw,
            log,
            &rt,
        )?;
    }

    Ok(())
}

/// Remove this router from the underlying platforms. Its tunnel routes and
/// its TEP /64 are withdrawn from ddm, and the router is deleted from dpd. A
/// failure is logged and the rest still runs.
/// Assumes the router is not the default router.
fn withdraw_all(
    db: &RouterDb,
    log: &Logger,
    dpd: &impl Dpd,
    ddm: &impl Ddm,
    rt: &Arc<tokio::runtime::Handle>,
) {
    mgl_log!(log, info, "shutting down: withdrawing all platform state";);

    // This router's tunnel routes in ddm
    match rt.block_on(async { ddm.get_originated_tunnel_endpoints().await }) {
        Ok(origins) => {
            let ours: Vec<TunnelOrigin> = origins
                .into_inner()
                .into_iter()
                .filter(|x| x.router_id == tunnel_origin_id(db.id()))
                .collect();
            remove_tunnel_routes(ddm, ours.iter(), rt, log);
        }
        Err(e) => {
            mgl_log!(log,
                error,
                "withdraw: failed to get ddm tunnel endpoints: {e}";
                "error" => format!("{e}")
            );
        }
    }

    // The TEP /64 that `ensure_tep_underlay_origin` advertised
    withdraw_tep_underlay_origin(ddm, db.tep(), rt, log);

    if let Err(e) = rt.block_on(async { dpd.router_delete(db.id()).await }) {
        mgl_log!(log,
            error,
            "withdraw: failed to delete router from dpd: {e}";
            "error" => format!("{e}")
        );
    }
}

/// Synchronize a change set from the RIB to the underlying platform.
fn handle_change(
    db: &RouterDb,
    notification: PrefixChangeNotification,
    log: &Logger,
    dpd: &impl Dpd,
    ddm: &impl Ddm,
    sw: &impl SwitchZone,
    rt: Arc<tokio::runtime::Handle>,
) -> Result<(), Error> {
    let rib_loc = db.loc_rib(None);

    for prefix in notification.changed.iter() {
        sync_prefix(
            db.id(),
            db.tep(),
            &rib_loc,
            prefix,
            dpd,
            ddm,
            sw,
            log,
            &rt,
        )?
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sync_prefix(
    router: RouterUuid,
    tep: Ipv6Addr,
    rib_loc: &Rib,
    prefix: &IpNet,
    dpd: &impl Dpd,
    ddm: &impl Ddm,
    sw: &impl SwitchZone,
    log: &Logger,
    rt: &Arc<tokio::runtime::Handle>,
) -> Result<(), Error> {
    // The current routes that are on the ASIC.
    let dpd_current =
        get_routes_for_prefix(router, dpd, prefix, rt.clone(), log.clone())?;

    // The current tunnel routes of this router in ddm
    let origin_id = tunnel_origin_id(router);
    let ddm_current = rt
        .block_on(async { ddm.get_originated_tunnel_endpoints().await })?
        .into_inner()
        .into_iter()
        .filter(|x| x.overlay_prefix == *prefix && x.router_id == origin_id)
        .collect::<HashSet<_>>();

    // The best routes in the RIB
    let mut best: HashSet<RouteHash> = HashSet::new();
    if let Some(paths) = rib_loc.get(prefix) {
        for path in paths {
            best.insert(RouteHash::for_prefix_path(sw, *prefix, path.clone())?);
        }
    }

    // Remove paths for which the link is down.
    best.retain(|x| match link_is_up(dpd, &x.port_id, &x.link_id, rt) {
        Err(e) => {
            mgl_log!(log,
                error,
                "skipping install of route {} via {} ({}/{}), \
                error getting link state: {e}",
                x.cidr, x.nexthop, x.port_id, x.link_id;
                "prefix" => format!("{}", x.cidr),
                "nexthop" => format!("{}", x.nexthop),
                "port" => format!("{}", x.port_id),
                "link" => format!("{}", x.link_id),
                "error" => format!("{e}")
            );
            false
        }
        Ok(false) => {
            mgl_log!(log,
                warn,
                "skipping install of route {} via {} ({}/{}), \
                link is not up",
                x.cidr, x.nexthop, x.port_id, x.link_id;
                "prefix" => format!("{}", x.cidr),
                "nexthop" => format!("{}", x.nexthop),
                "port" => format!("{}", x.port_id),
                "link" => format!("{}", x.link_id)
            );
            false
        }
        Ok(true) => true,
    });

    //
    // Update the ASIC routing tables
    //

    // Routes that are in the best set but not on the asic should be added.
    let add: HashSet<RouteHash> =
        best.difference(&dpd_current).cloned().collect();

    // Routes that are on the asic but not in the best set should be removed.
    let del: HashSet<RouteHash> =
        dpd_current.difference(&best).cloned().collect();

    update_dendrite(router, add.iter(), del.iter(), dpd, rt.clone(), log)?;

    //
    // Update the ddm tunnel advertisements
    //

    let best_tunnel = best
        .clone()
        .into_iter()
        .map(|x| TunnelOrigin {
            boundary_addr: tep,
            overlay_prefix: x.cidr,
            metric: DEFAULT_ROUTE_PRIORITY,
            vni: BOUNDARY_SERVICES_VNI,
            router_id: origin_id,
        })
        .collect::<HashSet<_>>();

    // Routes that are in the best set but not in ddm should be added.
    let add: HashSet<TunnelOrigin> =
        best_tunnel.difference(&ddm_current).cloned().collect();

    // Routes that are in ddm but not in the best set should be removed.
    let del: HashSet<TunnelOrigin> =
        ddm_current.difference(&best_tunnel).cloned().collect();

    add_tunnel_routes(tep, ddm, add.iter(), rt, log);
    remove_tunnel_routes(ddm, del.iter(), rt, log);

    Ok(())
}
