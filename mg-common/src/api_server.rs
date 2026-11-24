// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use dropshot::{HttpServer, ServerContext};
use slog::{Logger, error, info};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub struct ApiServerSet<C: ServerContext> {
    active: BTreeMap<SocketAddr, HttpServer<C>>,
    log: Logger,
}

impl<C: ServerContext> ApiServerSet<C> {
    pub fn new(log: Logger) -> Self {
        Self {
            active: BTreeMap::new(),
            log,
        }
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.active.values().map(|s| s.local_addr()).collect()
    }

    pub async fn reconcile<F>(&mut self, addrs: &[SocketAddr], launch: &F)
    where
        F: Fn(SocketAddr) -> Result<HttpServer<C>, String>,
    {
        let remove: Vec<SocketAddr> = self
            .active
            .keys()
            .filter(|a| !addrs.contains(a))
            .copied()
            .collect();

        for addr in remove {
            if let Some(server) = self.active.remove(&addr) {
                info!(self.log, "closing api server on {addr}");
                if let Err(e) = server.close().await {
                    error!(self.log, "error closing api server on {addr}: {e}");
                }
            }
        }

        for addr in addrs {
            if self.active.contains_key(addr) {
                continue;
            }
            match launch(*addr) {
                Ok(server) => {
                    info!(
                        self.log,
                        "api server listening on {}",
                        server.local_addr()
                    );
                    self.active.insert(*addr, server);
                }
                Err(e) => {
                    error!(
                        self.log,
                        "failed to launch api server on {addr}: {e}"
                    );
                }
            }
        }
    }

    pub async fn close_all(self) {
        for (addr, server) in self.active {
            info!(self.log, "closing api server on {addr}");
            if let Err(e) = server.close().await {
                error!(self.log, "error closing api server on {addr}: {e}");
            }
        }
    }
}

pub fn spawn_api_server_manager<C, F>(
    mut servers: ApiServerSet<C>,
    mut addrs: watch::Receiver<Vec<SocketAddr>>,
    launch: F,
) -> JoinHandle<()>
where
    C: ServerContext,
    F: Fn(SocketAddr) -> Result<HttpServer<C>, String> + Send + Sync + 'static,
{
    tokio::spawn(async move {
        while addrs.changed().await.is_ok() {
            let current = addrs.borrow_and_update().clone();
            servers.reconcile(&current, &launch).await;
        }
        servers.close_all().await;
    })
}
