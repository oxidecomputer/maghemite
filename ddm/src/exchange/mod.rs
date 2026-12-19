// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! DDM route exchange over HTTP.
//!
//! A push can include both announcements and withdrawals, while a pull
//! response contains only announcements. Omitting a route from a response
//! means that the existing local RIB entry is left unchanged.
//!
//! While a pull is pending, we apply each push from the peer and record
//! the keys it announces or withdraws (see [`crate::sm::PushedKeys`]).
//! Entries for these keys are discarded when we apply the response. Otherwise,
//! we could reinstall a route after processing its withdrawal.
//!
//! The same rule applies to the initial pull, periodic pulls, and pulls
//! requested via `ddmadm sync`. The state machine in [`crate::sm`] holds
//! outbound pushes until the first scheduled pull succeeds, even if a
//! manual pull succeeds between attempts.
//!
//! Note: the wire types are in `ddm_protocol`, and we build the HTTP client and
//! server on illumos with the `backend` feature.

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
    #[error("io error")]
    Io(#[from] std::io::Error),

    #[error("hyper error")]
    Hyper(#[from] hyper::Error),

    #[error("hyper client error")]
    HyperClient(#[from] hyper_util::client::legacy::Error),

    #[error("timeout error")]
    Timeout(#[from] tokio::time::error::Elapsed),

    #[error("peer responded with http status: {0}")]
    Http(hyper::StatusCode),

    #[error("json error")]
    SerdeJson(#[from] serde_json::Error),
}
