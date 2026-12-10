// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The dendrite backend for ddm-lower

use crate::{InterfaceName, Route};
use dpd_client::Error as ProgenitorError;
use dpd_client::types::{Ipv6Route, Ipv6RouteUpdate, LinkId, PortId};
use dpd_client::{Client, ClientState};
use mg_common::tfport::{self, TfportError};
use slog::Logger;
use slog::{error, info, o};
use slog_error_chain::SlogInlineError;
use std::collections::HashSet;
use std::net::SocketAddrV6;

const DDM_DPD_TAG: &str = "ddmd";

#[derive(thiserror::Error, Debug, SlogInlineError)]
pub enum Error {
    #[error("failed to resolve switch port and link for interface {ifname}")]
    Tfport {
        ifname: InterfaceName,
        #[source]
        err: TfportError,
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
                    .map(move |t| Route {
                        dest,
                        gw: t.tgt_ip,
                        ifname: ifname_for_port_link(&t.port_id, &t.link_id),
                    })
            }));

            page_token = page.next_page;
            if page_token.is_none() {
                break;
            }
        }

        Ok(routes)
    }

    /// Add underlay routes to dendrite, returning any errors encountered.
    ///
    /// We log any errors inside here, but we also return them so that they can
    /// be used by the reconciler for statistics and external reporting.
    pub async fn add_underlay_routes(&self, routes: Vec<Route>) {
        for r in routes {
            let (port_id, link_id) = match port_link_for_ifname(&r.ifname) {
                Ok(port_link) => port_link,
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

/// Map an untagged tfport interface name (`tfport{rear,qsfp}{N}_{L}`) to the
/// dendrite switch port and link it fronts. A VLAN interface
/// (`tfportqsfp0_0.100`) is rejected.
//
// TODO: resolve the port from link properties (the tfport's ASIC port, joined
// against dpd's tfport info) beyond just parsing the interface name.
// See https://github.com/oxidecomputer/maghemite/issues/1033
//
// The error size comes from the ProgenitorError variants on `Error`; this
// internal helper isn't worth boxing over.
#[allow(clippy::result_large_err)]
fn port_link_for_ifname(
    ifname: &InterfaceName,
) -> Result<(PortId, LinkId), Error> {
    tfport::port_link_from_untagged_ifname(ifname.as_str()).map_err(|err| {
        Error::Tfport {
            ifname: ifname.clone(),
            err,
        }
    })
}

/// Map a dendrite switch port and link back to the tfport interface name that
/// fronts it, the inverse of [`port_link_for_ifname`].
//
// This must agree with `tfport_name` in dendrite's tfportd, which is what
// actually names these devices.
fn ifname_for_port_link(port_id: &PortId, link_id: &LinkId) -> InterfaceName {
    InterfaceName::new(format!("tfport{port_id}_{}", link_id.0))
}

#[cfg(test)]
mod tests {
    use super::{
        DendriteBackend, Error, ifname_for_port_link, port_link_for_ifname,
    };
    use crate::{InterfaceName, Route};
    use dpd_client::types::{Ipv6RouteUpdate, LinkId, PortId};
    use dropshot::{
        ApiDescription, ConfigDropshot, HttpError, HttpResponseOk,
        HttpResponseUpdatedNoContent, RequestContext, ServerBuilder,
        UntypedBody, endpoint,
    };
    use mg_common::tfport::TfportError;
    use pretty_assertions::assert_eq;
    use std::collections::HashSet;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::time::timeout;

    #[endpoint {
        method = PUT,
        path = "/route/ipv6",
    }]
    async fn store_ipv6_route(
        rqctx: RequestContext<Mutex<Vec<Ipv6RouteUpdate>>>,
        body: UntypedBody,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let update = serde_json::from_slice(body.as_bytes())
            .map_err(|err| HttpError::for_bad_request(None, err.to_string()))?;
        rqctx.context().lock().unwrap().push(update);
        Ok(HttpResponseUpdatedNoContent())
    }

    #[endpoint {
        method = GET,
        path = "/route/ipv6",
    }]
    async fn list_ipv6_routes(
        rqctx: RequestContext<Mutex<Vec<Ipv6RouteUpdate>>>,
    ) -> Result<HttpResponseOk<serde_json::Value>, HttpError> {
        let items: Vec<_> = rqctx
            .context()
            .lock()
            .unwrap()
            .iter()
            .map(|u| serde_json::json!({ "cidr": u.cidr, "targets": [u.target] }))
            .collect();
        Ok(HttpResponseOk(
            serde_json::json!({ "items": items, "next_page": null }),
        ))
    }

    #[tokio::test]
    async fn listed_underlay_routes_match_installed() {
        let mut api = ApiDescription::new();
        api.register(store_ipv6_route).unwrap();
        api.register(list_ipv6_routes).unwrap();
        let log = util::test::logger();
        let server = ServerBuilder::new(api, Mutex::default(), log.clone())
            .config(ConfigDropshot {
                bind_address: "[::1]:0".parse().unwrap(),
                ..Default::default()
            })
            .start()
            .unwrap();
        let SocketAddr::V6(addr) = server.local_addr() else {
            panic!("expected an IPv6 listener");
        };
        let backend = DendriteBackend::new(addr, &log);
        let dest = "fd00:1::/64".parse().unwrap();
        let gw = "fe80::1".parse().unwrap();
        let desired: HashSet<Route> = [
            (dest, "tfportqsfp7_3"),
            ("fd00:2::/64".parse().unwrap(), "tfportqsfp7_0"),
            ("fd00:3::/64".parse().unwrap(), "tfportrear2_0"),
        ]
        .into_iter()
        .map(|(dest, name)| Route {
            dest,
            gw,
            ifname: ifname(name),
        })
        .collect();
        let mut routes = vec![Route {
            dest: "fd00:4::/64".parse().unwrap(),
            gw,
            ifname: ifname("tfportqsfp7_3.100"),
        }];
        routes.extend(desired.iter().cloned());
        timeout(Duration::from_secs(30), backend.add_underlay_routes(routes))
            .await
            .expect("installing underlay routes timed out");
        {
            let updates = server.app_private().lock().unwrap();
            assert_eq!(updates.len(), desired.len(), "{updates:?}");
            let update = updates.iter().find(|u| u.cidr == dest).unwrap();
            assert_eq!(update.target.port_id.to_string(), "qsfp7");
            assert_eq!(update.target.link_id, LinkId(3));
            assert_eq!(update.target.vlan_id, None);
        }

        let current =
            timeout(Duration::from_secs(30), backend.list_underlay_routes())
                .await
                .expect("listing underlay routes timed out")
                .unwrap();
        server.close().await.unwrap();

        assert_eq!(current, desired);
    }

    fn ifname(s: &str) -> InterfaceName {
        InterfaceName::new(s)
    }

    #[test]
    fn test_ifname_for_port_link() {
        let rear = PortId::Rear("rear0".parse().unwrap());
        assert_eq!(
            ifname_for_port_link(&rear, &LinkId(0)),
            ifname("tfportrear0_0")
        );
        let qsfp = PortId::Qsfp("qsfp7".parse().unwrap());
        assert_eq!(
            ifname_for_port_link(&qsfp, &LinkId(3)),
            ifname("tfportqsfp7_3")
        );
    }

    #[test]
    fn test_port_link_for_ifname_errors() {
        // A port number that parses as u8 but is out of range for the switch
        // fails when building the `dpd` port name.
        assert!(matches!(
            port_link_for_ifname(&ifname("tfportrear255_0")),
            Err(Error::Tfport {
                err: TfportError::InvalidRearPortName { .. },
                ..
            })
        ));
        assert!(matches!(
            port_link_for_ifname(&ifname("tfportqsfp255_0")),
            Err(Error::Tfport {
                err: TfportError::InvalidQsfpPortName { .. },
                ..
            })
        ));
        assert!(matches!(
            port_link_for_ifname(&ifname("tfportqsfp0_0.100")),
            Err(Error::Tfport {
                err: TfportError::Tagged { vlan: 100, .. },
                ..
            })
        ));
    }
}
