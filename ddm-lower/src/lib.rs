// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! This is the DDM lower half responsible for applying DDM routes from the
//! in-memory database in ddm/src/db.rs to the underlying platform.
//!
//!  The underlying platform is either dendrite or illumos.

use mg_common::net::InterfaceName;
use oxnet::Ipv6Net;
use std::net::Ipv6Addr;

pub mod dendrite;
#[cfg(target_os = "illumos")]
pub mod illumos;

// A route that can be installed in the underlying platform
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Route {
    pub dest: Ipv6Net,
    pub gw: Ipv6Addr,
    pub ifname: InterfaceName,
}
