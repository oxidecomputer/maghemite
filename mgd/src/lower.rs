// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One mg-lower thread per router.

use mg_common::lock;
use mg_common::stats::MgLowerStats;
use slog::Logger;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub struct LowerContext {
    handles: Mutex<BTreeMap<rdb::types::RouterUuid, LowerHandle>>,

    /// Address of the dpd API used to program forwarding state.
    #[cfg_attr(
        not(all(feature = "mg-lower", target_os = "illumos", not(test))),
        allow(dead_code)
    )]
    dendrite_addr: SocketAddr,

    /// Address of the ddmd admin API used to advertise routes.
    #[cfg_attr(
        not(all(feature = "mg-lower", target_os = "illumos", not(test))),
        allow(dead_code)
    )]
    ddm_addr: SocketAddr,
}

struct LowerHandle {
    shutdown: Arc<AtomicBool>,
    join: std::thread::JoinHandle<()>,
}

impl LowerContext {
    pub fn new(dendrite_addr: SocketAddr, ddm_addr: SocketAddr) -> Self {
        Self {
            handles: Mutex::default(),
            dendrite_addr,
            ddm_addr,
        }
    }

    /// Start an mg-lower thread for this router if one is not already
    /// running.
    /// Assumes it is called from within a tokio runtime.
    #[cfg(all(feature = "mg-lower", target_os = "illumos", not(test)))]
    pub fn ensure(
        &self,
        router_db: &rdb::RouterDb,
        log: &Logger,
        stats: &Arc<MgLowerStats>,
    ) {
        let mut handles = lock!(self.handles);
        if handles.contains_key(&router_db.id()) {
            return;
        }
        let router_db = router_db.clone();
        let id = router_db.id();
        let log = log.new(slog::o!("router_id" => id.to_string()));
        let stats = stats.clone();
        let rt = Arc::new(tokio::runtime::Handle::current());
        let dendrite_addr = self.dendrite_addr;
        let ddm_addr = self.ddm_addr;
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = shutdown.clone();
        let join = std::thread::Builder::new()
            .name(format!("mg-lower-{id}"))
            .spawn(move || {
                let dpd = mg_lower::ProductionDpd {
                    client: mg_lower::new_dpd_client(&log, dendrite_addr),
                };
                let ddm = mg_lower::ProductionDdm {
                    client: mg_lower::new_ddm_client(&log, ddm_addr)
                        .expect("failed to create ddm client"),
                };
                let sw = mg_lower::ProductionSwitchZone {};
                mg_lower::run(router_db, log, stats, rt, flag, &dpd, &ddm, &sw)
            })
            .expect("failed to start mg-lower");
        handles.insert(id, LowerHandle { shutdown, join });
    }

    #[cfg(not(all(feature = "mg-lower", target_os = "illumos", not(test))))]
    pub fn ensure(
        &self,
        _router_db: &rdb::RouterDb,
        _log: &Logger,
        _stats: &Arc<MgLowerStats>,
    ) {
    }

    /// Stop the router's mg-lower thread, waiting for it to withdraw the
    /// router's routes from the ASIC and its tunnel advertisements from ddm.
    pub async fn stop(&self, id: rdb::types::RouterUuid) {
        let Some(handle) = lock!(self.handles).remove(&id) else {
            return;
        };
        handle.shutdown.store(true, Ordering::Relaxed);
        // The thread polls the shutdown flag with a one second period
        // and then withdraws platform state, so join off the runtime.
        let _ = tokio::task::spawn_blocking(move || handle.join.join()).await;
    }
}
