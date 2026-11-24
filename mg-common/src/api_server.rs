// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use camino::Utf8Path;
use dropshot::{
    ApiDescription, ConfigDropshot, HttpServer, ServerContext, VersionPolicy,
};
use slog::{Logger, error, info, o};
use slog_error_chain::InlineErrorChain;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub const UNIT_API_SERVER_MANAGER: &str = "api_server_manager";

pub struct ApiServerParams<C: ServerContext> {
    pub api: fn() -> Result<ApiDescription<C>, String>,
    pub version_policy: fn() -> VersionPolicy,
    pub context: C,
    pub request_body_max_bytes: usize,
    pub log: Logger,
}

pub fn launch_server<C: ServerContext + Clone>(
    params: &ApiServerParams<C>,
    addr: SocketAddr,
) -> Result<HttpServer<C>, String> {
    let config = ConfigDropshot {
        bind_address: addr,
        default_request_body_max_bytes: params.request_body_max_bytes,
        ..Default::default()
    };

    let log = params.log.new(o!("bind_address" => addr.to_string()));

    let api = (params.api)()?;

    // Bind the port synchronously, so bind failures propagate to the caller and
    // (in case of binding to port 0) the OS-assigned port is known.
    dropshot::ServerBuilder::new(api, params.context.clone(), log)
        .config(config)
        .version_policy((params.version_policy)())
        .start()
        .map_err(|e| format!("server start error on {addr}: {e:?}"))
}

pub fn write_port_file(
    path: &Utf8Path,
    addr: SocketAddr,
) -> Result<(), String> {
    port_file::write(path, addr).map_err(|e| {
        // Render the full error chain.
        InlineErrorChain::new(&e).to_string()
    })
}

pub struct ApiServerSet<C: ServerContext + Clone> {
    params: ApiServerParams<C>,
    active: BTreeMap<SocketAddr, HttpServer<C>>,
    log: Logger,
}

impl<C: ServerContext + Clone> ApiServerSet<C> {
    pub fn new(params: ApiServerParams<C>, log: &Logger) -> Self {
        Self {
            params,
            active: BTreeMap::new(),
            log: log.new(o!("unit" => UNIT_API_SERVER_MANAGER)),
        }
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.active.values().map(|s| s.local_addr()).collect()
    }

    pub async fn reconcile(&mut self, addrs: &[SocketAddr]) {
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
            match launch_server(&self.params, *addr) {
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

pub fn spawn_api_server_manager<C: ServerContext + Clone>(
    mut servers: ApiServerSet<C>,
    mut addrs: watch::Receiver<Vec<SocketAddr>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while addrs.changed().await.is_ok() {
            let current = addrs.borrow_and_update().clone();
            servers.reconcile(&current).await;
        }
        servers.close_all().await;
    })
}
