// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! This is the DDM lower half responsible for applying DDM routes from the
//! in-memory database in ddm/src/db.rs to the underlying platform.
//!
//!  The underlying platform is either dendrite or illumos.

use ddm_api_types::admin::UnderlayIpv6Addr;
use derive_more::Display;
use oxnet::Ipv6Net;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;

pub mod dendrite;
#[cfg(target_os = "illumos")]
pub mod illumos;

// An illumos ifname
#[derive(
    Debug,
    Clone,
    Deserialize,
    Serialize,
    JsonSchema,
    Display,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
)]
pub struct InterfaceName(String);

impl InterfaceName {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn from_addrobj_name(addrobj_name: &str) -> Self {
        let (ifname, _) =
            addrobj_name.split_once('/').unwrap_or((addrobj_name, ""));
        Self::new(ifname)
    }
}

// A route that can be installed in the underlying platform
#[derive(
    Debug,
    Clone,
    Deserialize,
    Serialize,
    JsonSchema,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
)]
pub struct Route {
    pub dest: Ipv6Net,
    pub gw: Ipv6Addr,
    pub ifname: InterfaceName,
    pub src: Option<UnderlayIpv6Addr>,
}

impl Route {
    pub fn new(
        dest: Ipv6Net,
        gw: Ipv6Addr,
        ifname: InterfaceName,
        src: Option<UnderlayIpv6Addr>,
    ) -> Self {
        Self {
            dest: dest.clear_host(),
            gw,
            ifname,
            src,
        }
    }
}

impl std::fmt::Display for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            dest,
            gw,
            ifname,
            src,
        } = self;
        let src = match src {
            Some(s) => format!("{s}"),
            None => "None".to_string(),
        };
        write!(f, "{dest} via {gw} [{ifname}] (src: {src})")
    }
}
