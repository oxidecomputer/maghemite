// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use crate::smf::smf_refresh;
use ddm::admin::ApiHandlerContext;
use slog::{Logger, error, info};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc::Receiver;
use tokio::sync::watch;

pub(crate) async fn handle_signals(
    mut ch: Receiver<Arc<Mutex<ApiHandlerContext>>>,
    addr_tx: watch::Sender<Vec<SocketAddr>>,
    log: Logger,
) -> anyhow::Result<()> {
    let mut sigusr1 = signal(SignalKind::user_defined1())?;
    tokio::spawn(async move {
        info!(log, "signal handler waiting for context");
        let ctx = loop {
            match ch.recv().await {
                Some(ctx) => break ctx,
                None => continue,
            }
        };
        info!(log, "signal handler waiting got context");

        loop {
            sigusr1.recv().await;
            if let Err(e) =
                smf_refresh(ctx.clone(), &addr_tx, log.clone()).await
            {
                error!(log, "smf update on sigusr1 failed: {e}");
            }
        }
    });
    Ok(())
}
