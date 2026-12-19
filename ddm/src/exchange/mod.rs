// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! DDM route exchange over HTTP.
//!
//! A pull response contains only announcements. While a pull is pending,
//! we apply each push and record the keys it announces or withdraws.
//! We bypass these keys when we apply the response.
//!
//! The initial pull and `ddmadm sync` both work this way. Omitting a route
//! from a response leaves it unchanged.
//!
//! The wire types are in `ddm_protocol`. The state machine in [`crate::sm`]
//! initiates the exchange and retries the initial pull on failure.

use thiserror::Error;

#[cfg(any(test, all(feature = "backend", target_os = "illumos")))]
mod mcast;

#[cfg(all(feature = "backend", target_os = "illumos"))]
mod runtime;

#[cfg(all(feature = "backend", target_os = "illumos"))]
pub(crate) use mcast::refresh_multicast_update;

#[cfg(all(feature = "backend", target_os = "illumos"))]
pub(crate) use runtime::{
    announce_multicast, announce_tunnel, announce_underlay, do_pull, handler,
    pull, withdraw_multicast, withdraw_tunnel, withdraw_underlay,
};

#[derive(Error, Debug)]
pub enum ExchangeError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("hyper error: {0}")]
    Hyper(#[from] hyper::Error),

    #[error("hyper client error: {0}")]
    HyperClient(#[from] hyper_util::client::legacy::Error),

    #[error("timeout error: {0}")]
    Timeout(#[from] tokio::time::error::Elapsed),

    #[error("peer responded with http status: {0}")]
    Http(hyper::StatusCode),

    #[error("json error: {0}")]
    SerdeJson(#[from] serde_json::Error),
}
