// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::net::Ipv6Addr;
use std::time::Duration;

use crate::v1::db::RouterKind;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The routing session on one address object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PeerInfo {
    pub status: PeerStatus,
    /// How long the session has been in its current state.
    pub duration: Duration,
    /// Whether the session was added through the external peers API rather
    /// than configured when the router started.
    pub external: bool,
}

/// State of a routing session. A session has a peer only while exchanging
/// routes with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", content = "peer", rename_all = "snake_case")]
pub enum PeerStatus {
    Init,
    Solicit,
    Exchange(Peer),
}

/// A discovered DDM peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Peer {
    pub addr: Ipv6Addr,
    pub host: String,
    pub kind: RouterKind,
    /// DDM protocol version the peer advertised during discovery.
    pub version: u8,
}
