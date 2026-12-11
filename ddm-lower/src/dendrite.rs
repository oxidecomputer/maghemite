// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The dendrite backend for ddm-lower

use crate::Route;
use dpd_client::Error as ProgenitorError;
use dpd_client::types::error::ConversionError;
use dpd_client::types::{
    Ipv6Route, Ipv6RouteUpdate, LinkId, PortId, Qsfp, Rear,
};
use dpd_client::{Client, ClientState};
use mg_common::net::{InterfaceName, InterfaceNameError};
use oxnet::Ipv6Net;
use slog::Logger;
use slog::{error, info, o};
use slog_error_chain::SlogInlineError;
use std::collections::HashSet;
use std::net::SocketAddrV6;

const DDM_DPD_TAG: &str = "ddmd";

#[derive(thiserror::Error, Debug, SlogInlineError)]
pub enum Error {
    #[error("invalid tfport interface name")]
    InvalidInterfaceName(#[from] InterfaceNameError),
    #[error("invalid port prefix: expected tfportrear or tfportqsfp, got {0}")]
    InvalidPortPrefix(InterfaceName),
    #[error("invalid rear port name {port_name} for interface {ifname}")]
    InvalidRearPortName {
        ifname: InterfaceName,
        port_name: String,
        #[source]
        err: ConversionError,
    },
    #[error("invalid front port name {port_name} for interface {ifname}")]
    InvalidFrontPortName {
        ifname: InterfaceName,
        port_name: String,
        #[source]
        err: ConversionError,
    },
    #[error("failed to list routes from dendrite")]
    ListRoutes {
        #[source]
        err: ProgenitorError<dpd_client::types::Error>,
    },
}

/// The dendrite backend for ddm-lower
pub struct DendriteBackend {
    client: Client,
    log: Logger,
}

impl DendriteBackend {
    pub fn new(dpd_addr: SocketAddrV6, log: &Logger) -> Self {
        let log = log.new(o!("backend" => "dendrite"));
        let client_state = ClientState {
            tag: DDM_DPD_TAG.into(),
            log: log.clone(),
        };
        // The client holds a connection pool, not a connection: failed
        // requests don't poison it, so it never needs to be rebuilt.
        let client = Client::new(&format!("http://{dpd_addr}"), client_state);
        Self { client, log }
    }

    /// List the underlay routes dendrite currently has installed on our
    /// behalf.
    ///
    /// Targets owned by other dpd clients are filtered out.
    pub async fn list_underlay_routes(&self) -> Result<HashSet<Route>, Error> {
        let mut routes = HashSet::new();
        let mut page_token: Option<String> = None;

        loop {
            let page = self
                .client
                .route_ipv6_list(None, page_token.as_deref())
                .await
                .map_err(|err| {
                    let error = Error::ListRoutes { err };
                    error!(self.log, "failed to list underlay routes"; &error);
                    error
                })?
                .into_inner();

            routes.extend(page.items.into_iter().flat_map(|entry| {
                let dest = entry.cidr;
                entry
                    .targets
                    .into_iter()
                    .filter(|t| t.tag == DDM_DPD_TAG)
                    .filter_map(move |t| self.route_from_target(dest, t))
            }));

            page_token = page.next_page;
            if page_token.is_none() {
                break;
            }
        }

        Ok(routes)
    }

    fn route_from_target(
        &self,
        dest: Ipv6Net,
        target: Ipv6Route,
    ) -> Option<Route> {
        let ifname = ifname_for_port_link(&target.port_id, &target.link_id)
            .map_err(Error::from)
            .inspect_err(|error| {
                // TODO: Report the number of invalid targets from the last
                // complete listing.
                //
                // A skipped route is never "viewed" as installed, meaning that
                // the reconciler won't remove it and this may be the only
                // signal.
                error!(
                    self.log,
                    "skipping target with invalid tfport name";
                    "dest" => %dest,
                    "nexthop" => %target.tgt_ip,
                    "port_id" => %target.port_id,
                    "link_id" => target.link_id.0,
                    error
                );
            })
            .ok()?;

        Some(Route {
            dest,
            gw: target.tgt_ip,
            ifname,
        })
    }

    /// Add underlay routes to dendrite, returning any errors encountered.
    ///
    /// We log any errors inside here, but we also return them so that they can
    /// be used by the reconciler for statistics and external reporting.
    pub async fn add_underlay_routes(&self, routes: Vec<Route>) {
        for r in routes {
            let port_id = match port_id_for_ifname(&r.ifname) {
                Ok(port_id) => port_id,
                Err(error) => {
                    error!(
                        self.log,
                        "failed to parse ifname to add route";
                        &error
                    );
                    continue;
                }
            };

            info!(
                self.log,
                "[{}] adding route {} -> {}", r.ifname, r.dest, r.gw,
            );

            // TODO breakout considerations
            let link_id = LinkId(0);

            let target = Ipv6Route {
                tag: DDM_DPD_TAG.into(),
                port_id,
                link_id,
                tgt_ip: r.gw,
                vlan_id: None,
            };
            let route_set = Ipv6RouteUpdate {
                cidr: r.dest,
                target,
                replace: false,
            };

            match self.client.route_ipv6_set(&route_set).await {
                Ok(_) => {
                    info!(
                        self.log,
                        "[{}] successfully added route {} -> {}",
                        r.ifname,
                        r.dest,
                        r.gw,
                    );
                }
                Err(err) => {
                    error!(
                        self.log,
                        "[{}] failed to add route {} -> {}: {}",
                        r.ifname,
                        r.dest,
                        r.gw,
                        err
                    );
                }
            }
        }
    }

    /// Remove underlay routes from dendrite, returning any errors encountered.
    ///
    /// We log any errors inside here, but we also return them so that they can
    /// be used by the reconciler for statistics and external reporting.
    ///
    // TODO: seems like this should take an egress port, if there is a
    // destination prefix with two different destination egress ports, we want
    // to be able to delete one but not the other. Looks like this would be an
    // update to the dpd api.
    pub async fn remove_underlay_routes(&self, routes: Vec<Route>) {
        for r in routes {
            info!(
                self.log,
                "[{}] removing route {} -> {}", r.ifname, r.dest, r.gw,
            );
            match self.client.route_ipv6_delete(&r.dest).await {
                Ok(_) => {
                    info!(
                        self.log,
                        "[{}] successfully removed route {} -> {}",
                        r.ifname,
                        r.dest,
                        r.gw,
                    );
                }
                // A missing route is already removed; don't report it as a
                // failure or callers will keep retrying the removal.
                Err(err)
                    if err.status() == Some(reqwest::StatusCode::NOT_FOUND) =>
                {
                    info!(
                        self.log,
                        "[{}] route {} -> {} already removed",
                        r.ifname,
                        r.dest,
                        r.gw,
                    );
                }
                Err(err) => {
                    error!(
                        self.log,
                        "[{}] failed to remove route {} -> {}: {}",
                        r.ifname,
                        r.dest,
                        r.gw,
                        err
                    );
                }
            }
        }
    }
}

/// Map a tfport interface name (`tfport{rear,qsfp}{N}_0`) to the dendrite
/// switch port it fronts.
//
// TODO this is gross, use link type properties rather than futzing
// around with strings.
// See https://github.com/oxidecomputer/maghemite/issues/1033
//
// The error size comes from the ProgenitorError variants on `Error`; this
// internal helper isn't worth boxing over.
#[allow(clippy::result_large_err)]
fn port_id_for_ifname(ifname: &InterfaceName) -> Result<PortId, Error> {
    if let Some(egress_port_num) = ifname
        .as_str()
        .strip_prefix("tfportrear")
        .and_then(|x| x.strip_suffix("_0"))
        .and_then(|x| x.parse::<u8>().ok())
    {
        let port_name = format!("rear{}", egress_port_num);
        match Rear::try_from(&port_name) {
            Ok(rear) => Ok(PortId::Rear(rear)),
            Err(err) => Err(Error::InvalidRearPortName {
                ifname: ifname.clone(),
                port_name,
                err,
            }),
        }
    } else if let Some(egress_port_num) = ifname
        .as_str()
        .strip_prefix("tfportqsfp")
        .and_then(|x| x.strip_suffix("_0"))
        .and_then(|x| x.parse::<u8>().ok())
    {
        let port_name = format!("qsfp{}", egress_port_num);
        match Qsfp::try_from(&port_name) {
            Ok(qsfp) => Ok(PortId::Qsfp(qsfp)),
            Err(err) => Err(Error::InvalidFrontPortName {
                ifname: ifname.clone(),
                port_name,
                err,
            }),
        }
    } else {
        Err(Error::InvalidPortPrefix(ifname.clone()))
    }
}

/// Map a dendrite switch port and link back to the tfport interface name that
/// fronts it, the inverse of [`port_id_for_ifname`].
//
// This must agree with `tfport_name` in dendrite's tfportd, which is what
// actually names these devices.
fn ifname_for_port_link(
    port_id: &PortId,
    link_id: &LinkId,
) -> Result<InterfaceName, InterfaceNameError> {
    InterfaceName::try_from(format!("tfport{port_id}_{}", link_id.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    fn ifname(s: &str) -> InterfaceName {
        s.parse().unwrap()
    }

    #[test]
    fn test_ifname_for_port_link() {
        for name in ["tfportrear0_0", "tfportrear31_0", "tfportqsfp7_0"] {
            let port_id = port_id_for_ifname(&ifname(name)).unwrap();
            assert_eq!(
                ifname_for_port_link(&port_id, &LinkId(0)).unwrap(),
                ifname(name),
                "{name}"
            );
        }

        // Links other than 0 are reported as dendrite sees them, even though
        // we only ever install routes on link 0 today.
        assert_eq!(
            ifname_for_port_link(
                &port_id_for_ifname(&ifname("tfportqsfp1_0")).unwrap(),
                &LinkId(2),
            )
            .unwrap(),
            ifname("tfportqsfp1_2"),
        );
    }

    #[test]
    fn test_ifname_for_max_link_id() {
        // Given dpd's current `PortId` and `LinkId` types, the longest tfport
        // names are 16 bytes (`LIFNAMSIZ - 1` is 31). We still handle the
        // error in `list_underlay_routes` because a change in dpd's port
        // naming convention shouldn't abort ddmd.
        for (port, name) in [
            ("int0", "tfportint0_255"),
            ("rear31", "tfportrear31_255"),
            ("qsfp31", "tfportqsfp31_255"),
        ] {
            let port_id = PortId::try_from(port).unwrap();
            assert_eq!(
                ifname_for_port_link(&port_id, &LinkId(u8::MAX)).unwrap(),
                ifname(name),
            );
        }
    }

    #[test]
    fn test_port_id_for_ifname() {
        assert_eq!(
            port_id_for_ifname(&ifname("tfportrear0_0"))
                .unwrap()
                .to_string(),
            "rear0"
        );
        assert_eq!(
            port_id_for_ifname(&ifname("tfportrear31_0"))
                .unwrap()
                .to_string(),
            "rear31"
        );
        assert_eq!(
            port_id_for_ifname(&ifname("tfportqsfp7_0"))
                .unwrap()
                .to_string(),
            "qsfp7"
        );

        // A port number that parses as u8 but is out of range for the switch
        // is a port-name error, not a prefix error.
        assert!(matches!(
            port_id_for_ifname(&ifname("tfportrear255_0")),
            Err(Error::InvalidRearPortName { .. })
        ));
        assert!(matches!(
            port_id_for_ifname(&ifname("tfportqsfp255_0")),
            Err(Error::InvalidFrontPortName { .. })
        ));

        // Everything else falls through to the prefix error, including
        // non-numeric and out-of-u8 port numbers and missing/other link
        // suffixes.
        for bad in [
            "igb0",
            "tfport0_0",
            "tfportrear0",
            "tfportrearX_0",
            "tfportrear0_1",
            "tfportrear300_0",
        ] {
            assert!(
                matches!(
                    port_id_for_ifname(&ifname(bad)),
                    Err(Error::InvalidPortPrefix(_))
                ),
                "{bad}"
            );
        }
    }
}
