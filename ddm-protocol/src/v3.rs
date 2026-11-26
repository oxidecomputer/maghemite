// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ALL TYPES IN THIS FILE ARE FOR DDM PROTOCOL VERSION 3. THEY SHALL NEVER
//! CHANGE. THESE TYPES CAN BE REMOVED WHEN DDMV3 CLIENTS AND SERVERS NO LONGER
//! EXIST BUT THEIR DEFINITIONS SHALL NEVER CHANGE.

use std::{collections::HashSet, net::Ipv6Addr};

use oxnet::{IpNet, Ipv6Net};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, Default)]
pub struct Update {
    pub underlay: Option<UnderlayUpdate>,
    pub bootstrap: Option<BootstrapUpdate>,
    pub tunnel: Option<TunnelUpdate>,
}

impl Update {
    /// This update without the announcements that have `router_id` in their
    /// path, because they have already gone through that router.
    pub fn break_loops(&self, router_id: &str) -> Self {
        // compilation barrier. a new route class must be checked here.
        let Self {
            underlay,
            bootstrap,
            tunnel,
        } = self;
        Self {
            underlay: underlay.as_ref().map(|u| u.break_loops(router_id)),
            bootstrap: bootstrap.as_ref().map(|b| b.break_loops(router_id)),
            tunnel: tunnel.as_ref().map(|t| t.break_loops(router_id)),
        }
    }

    /// Build an `Update` whose underlay/bootstrap/tunnel halves carry the
    /// announcements from `pr`. Used by [`pull`] to project a pull response
    /// back into the update event stream.
    pub fn announce(pr: PullResponse) -> Self {
        Self {
            underlay: pr.underlay.map(UnderlayUpdate::announce),
            bootstrap: pr.bootstrap.map(BootstrapUpdate::announce),
            tunnel: pr.tunnel.map(TunnelUpdate::announce),
        }
    }

    /// Returns true if this `Update` contains no advertisements or withdrawals.
    pub fn is_empty(&self) -> bool {
        // compilation barrier. a new route class must be checked here.
        let Self {
            underlay,
            bootstrap,
            tunnel,
        } = self;
        underlay.as_ref().is_none_or(UnderlayUpdate::is_empty)
            && bootstrap.as_ref().is_none_or(BootstrapUpdate::is_empty)
            && tunnel.as_ref().is_none_or(TunnelUpdate::is_empty)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, Default)]
pub struct PullResponse {
    pub underlay: Option<HashSet<PathVector>>,
    pub bootstrap: Option<HashSet<PathVector>>,
    pub tunnel: Option<HashSet<TunnelOrigin>>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, Default)]
pub struct UnderlayUpdate {
    pub announce: HashSet<PathVector>,
    pub withdraw: HashSet<PathVector>,
}

impl UnderlayUpdate {
    /// Returns true if this `UnderlayUpdate` contains no advertisements or
    /// withdrawals.
    pub fn is_empty(&self) -> bool {
        self.announce.is_empty() && self.withdraw.is_empty()
    }

    pub fn announce(prefixes: HashSet<PathVector>) -> Self {
        Self {
            announce: prefixes,
            ..Default::default()
        }
    }
    pub fn withdraw(prefixes: HashSet<PathVector>) -> Self {
        Self {
            withdraw: prefixes,
            ..Default::default()
        }
    }
    pub fn with_path_element(&self, element: String) -> Self {
        Self {
            announce: self
                .announce
                .iter()
                .map(|x| {
                    let mut pv = x.clone();
                    pv.path.push(element.clone());
                    pv
                })
                .collect(),
            withdraw: self
                .withdraw
                .iter()
                .map(|x| {
                    let mut pv = x.clone();
                    pv.path.push(element.clone());
                    pv
                })
                .collect(),
        }
    }
    pub fn break_loops(&self, hostname: &str) -> Self {
        Self {
            announce: self
                .announce
                .iter()
                .filter(|x| !x.path.iter().any(|h| h == hostname))
                .cloned()
                .collect(),
            withdraw: self.withdraw.clone(),
        }
    }
}

impl From<UnderlayUpdate> for Update {
    fn from(u: UnderlayUpdate) -> Self {
        Update {
            underlay: Some(u),
            bootstrap: None,
            tunnel: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, Default)]
pub struct BootstrapUpdate {
    pub announce: HashSet<PathVector>,
    pub withdraw: HashSet<PathVector>,
}

impl BootstrapUpdate {
    /// Returns true if this `BootstrapUpdate` contains no advertisements or
    /// withdrawals.
    pub fn is_empty(&self) -> bool {
        self.announce.is_empty() && self.withdraw.is_empty()
    }

    pub fn announce(prefixes: HashSet<PathVector>) -> Self {
        Self {
            announce: prefixes,
            ..Default::default()
        }
    }
    pub fn withdraw(prefixes: HashSet<PathVector>) -> Self {
        Self {
            withdraw: prefixes,
            ..Default::default()
        }
    }
    pub fn with_path_element(&self, element: String) -> Self {
        Self {
            announce: self
                .announce
                .iter()
                .map(|x| {
                    let mut pv = x.clone();
                    pv.path.push(element.clone());
                    pv
                })
                .collect(),
            withdraw: self
                .withdraw
                .iter()
                .map(|x| {
                    let mut pv = x.clone();
                    pv.path.push(element.clone());
                    pv
                })
                .collect(),
        }
    }
    pub fn break_loops(&self, hostname: &str) -> Self {
        Self {
            announce: self
                .announce
                .iter()
                .filter(|x| !x.path.iter().any(|h| h == hostname))
                .cloned()
                .collect(),
            withdraw: self.withdraw.clone(),
        }
    }
}

impl From<BootstrapUpdate> for Update {
    fn from(b: BootstrapUpdate) -> Self {
        Update {
            underlay: None,
            bootstrap: Some(b),
            tunnel: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, Default)]
pub struct TunnelUpdate {
    pub announce: HashSet<TunnelOrigin>,
    pub withdraw: HashSet<TunnelOrigin>,
}

impl TunnelUpdate {
    pub fn announce(prefixes: HashSet<TunnelOrigin>) -> Self {
        Self {
            announce: prefixes,
            ..Default::default()
        }
    }

    pub fn withdraw(prefixes: HashSet<TunnelOrigin>) -> Self {
        Self {
            withdraw: prefixes,
            ..Default::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.announce.is_empty() && self.withdraw.is_empty()
    }

    /// This update with `element` appended to the path of every announced
    /// and withdrawn route. A router appends its own ID before it advertises
    /// routes it learned.
    pub fn with_path_element(&self, element: &str) -> Self {
        let push = |x: &TunnelOrigin| {
            let mut t = x.clone();
            t.path.push(element.to_owned());
            t
        };
        Self {
            announce: self.announce.iter().map(push).collect(),
            withdraw: self.withdraw.iter().map(push).collect(),
        }
    }

    /// This update without the announcements that have `hostname` in their
    /// path, because they have already gone through that router. Withdrawals
    /// are kept as they are.
    pub fn break_loops(&self, hostname: &str) -> Self {
        Self {
            announce: self
                .announce
                .iter()
                .filter(|x| !x.path.iter().any(|h| h == hostname))
                .cloned()
                .collect(),
            withdraw: self.withdraw.clone(),
        }
    }
}

impl From<TunnelUpdate> for Update {
    fn from(t: TunnelUpdate) -> Self {
        Update {
            underlay: None,
            bootstrap: None,
            tunnel: Some(t),
        }
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize, JsonSchema,
)]
pub struct PathVector {
    pub destination: Ipv6Net,
    pub path: Vec<String>,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema,
)]
pub struct TunnelOrigin {
    pub overlay_prefix: IpNet,
    pub boundary_addr: Ipv6Addr,
    pub vni: u32,
    #[serde(default)]
    pub metric: u64,
    /// The routers this route was advertised through, starting with its
    /// originator. Each router appends itself before advertising the route.
    pub path: Vec<String>,
}

#[cfg(test)]
mod test {
    use super::*;

    // Write out the JSON schema for the DDMv3 protocol to a file for
    // validation. This should not change.
    #[test]
    fn test_ddm_v3_protocol() {
        #[derive(JsonSchema)]
        #[allow(dead_code)]
        struct Protocol {
            update: Update,
            pull_response: PullResponse,
        }

        let schema = schemars::schema_for!(Protocol);
        expectorate::assert_contents(
            "tests/output/ddm_v3_protocol.json",
            &serde_json::to_string_pretty(&schema).unwrap(),
        );
    }

    fn tunnel_origin(metric: u64) -> TunnelOrigin {
        TunnelOrigin {
            overlay_prefix: "0.0.0.0/0".parse().unwrap(),
            boundary_addr: "fd00:a::1".parse().unwrap(),
            vni: 99,
            metric,
            path: vec!["peer".to_string()],
        }
    }

    // A received update loses the announcements that already passed through
    // this router, and redistribution appends the router to the rest.
    // Withdrawals are passed on as they are, since a router never imported a
    // route whose path contains itself.
    #[test]
    fn tunnel_update_breaks_loops_then_extends_paths() {
        let mut looped = tunnel_origin(0);
        looped.path =
            vec!["t0".to_string(), "me".to_string(), "t1".to_string()];
        let mut fresh = tunnel_origin(0);
        fresh.path = vec!["t0".to_string(), "me2".to_string()];
        let update = TunnelUpdate {
            announce: HashSet::from([looped.clone(), fresh.clone()]),
            withdraw: HashSet::from([looped.clone()]),
        };

        let sent = update.break_loops("me").with_path_element("me");

        fresh.path.push("me".to_string());
        looped.path.push("me".to_string());
        assert_eq!(sent.announce, HashSet::from([fresh]));
        assert_eq!(sent.withdraw, HashSet::from([looped]));
    }
}
