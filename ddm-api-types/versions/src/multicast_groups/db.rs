// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::net::Ipv6Addr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::net::MulticastDestination;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MulticastRoute {
    pub destination: MulticastDestination,
    pub nexthop: Ipv6Addr,
    pub ifname: String,

    // A server announces a group with an empty path. Each transit router
    // appends its ID when it redistributes the route. For example, if the
    // announcement follows `S -> T0 -> T1 -> A`, `T1` records `[T0]` and
    // `A` records `[T0, T1]`.
    #[serde(default)]
    pub path: Vec<String>,
}
