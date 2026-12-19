// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! HTTP clients and Dropshot handlers for DDM route exchange on illumos.
//!
//! The push handler and pull client both call `handle_update` to apply
//! routes to the local RIB. The server and transit reconcilers watch the
//! unicast table. Multicast routes follow on a separate `watch` channel.

use super::ExchangeError;
use crate::db::Route;
use crate::discovery::Version;
use crate::sm::{Config, ExchangeSession, PeerIdentity, SmContext};
use crate::{err, inf, wrn};
use ddm_api_types::db::{RouterKind, TunnelRoute};
use ddm_protocol::{v2, v3};
use dropshot::ApiDescription;
use dropshot::ClientErrorStatusCode;
use dropshot::ConfigDropshot;
use dropshot::ConfigLogging;
use dropshot::ConfigLoggingLevel;
use dropshot::HttpError;
use dropshot::HttpResponseOk;
use dropshot::HttpResponseUpdatedNoContent;
use dropshot::HttpServerStarter;
use dropshot::RequestContext;
use dropshot::TypedBody;
use dropshot::{ApiDescriptionRegisterError, endpoint};
use http_body_util::BodyExt;
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use mcast::{collect_multicast, handle_multicast_update};
use slog::{Logger, o};
use std::collections::HashSet;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::timeout;

mod mcast;

pub(crate) use mcast::{announce_multicast, withdraw_multicast};

const UNIT_EXCHANGE_SERVER: &str = "exchange_server";

// Dropshot applies this limit to incoming pushes on v2 and v3. A pull
// response doesn't have a limit on size.
//
// A multicast path vector with 5-7 hops of 64-byte router IDs
// serializes to roughly 400-700 bytes. At that size, 1 MiB holds around
// 1.5-2.5k routes.
// The switch holds at most 8192 IPv4 and 4096 IPv6 overlay groups, about 12k
// routes, which fits within 10 MiB with headroom.
//
// TODO: Enforce multicast route limits in Omicron based on the switch's
// IPv4 and IPv6 table capacities (see
// <https://github.com/oxidecomputer/dendrite/blob/84867e9596d0d95f044c46da80ef3217cfca3b2c/dpd/p4/constants.p4#L20-L31>).
pub(crate) const MAX_EXCHANGE_BODY_BYTES: usize = 10 * 1024 * 1024;

#[derive(Clone)]
pub struct ExchangeHandlerContext {
    ctx: SmContext,
    peer: PeerIdentity,
    session: Arc<ExchangeSession>,
}

impl ExchangeHandlerContext {
    fn require_v3(&self) -> Result<(), HttpError> {
        if self.peer.version < Version::V3 {
            return Err(HttpError::for_client_error(
                None,
                ClientErrorStatusCode::CONFLICT,
                format!(
                    "multicast exchange requires a v3 session, but this \
                     router sees the peer at version {}",
                    u8::from(self.peer.version),
                ),
            ));
        }
        Ok(())
    }
}

pub(crate) fn announce_underlay(
    ctx: &SmContext,
    config: Config,
    prefixes: HashSet<v3::PathVector>,
    peer: &PeerIdentity,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    let update = v3::UnderlayUpdate::announce(prefixes);
    send_update(ctx, config, update.into(), peer, rt, log)
}

pub(crate) fn announce_tunnel(
    ctx: &SmContext,
    config: Config,
    endpoints: HashSet<v3::TunnelOrigin>,
    peer: &PeerIdentity,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    let update = v3::TunnelUpdate::announce(endpoints.into_iter().collect());
    send_update(ctx, config, update.into(), peer, rt, log)
}

pub(crate) fn withdraw_underlay(
    ctx: &SmContext,
    config: Config,
    prefixes: HashSet<v3::PathVector>,
    peer: &PeerIdentity,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    let update = v3::UnderlayUpdate::withdraw(prefixes);
    send_update(ctx, config, update.into(), peer, rt, log)
}

pub(crate) fn withdraw_tunnel(
    ctx: &SmContext,
    config: Config,
    endpoints: HashSet<v3::TunnelOrigin>,
    peer: &PeerIdentity,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    let update = v3::TunnelUpdate::withdraw(endpoints.into_iter().collect());
    send_update(ctx, config, update.into(), peer, rt, log)
}

pub(crate) fn do_pull(
    ctx: &SmContext,
    addr: Ipv6Addr,
    version: Version,
) -> Result<v3::PullResponse, ExchangeError> {
    let endpoint = SocketAddrV6::new(
        addr,
        ctx.config.exchange_port,
        0,
        ctx.config.if_index,
    );
    let uri = format!("http://{endpoint}/v{}/pull", u8::from(version));
    let body = ctx.rt.block_on(do_pull_common(uri))?;
    match version {
        Version::V2 => {
            let resp: v2::PullResponse = serde_json::from_slice(&body)?;
            Ok(resp.into())
        }
        // Older v3 peers may omit the multicast section. We use strict
        // decoding for all three sections. If a multicast entry fails
        // decoding, we reject the whole response, unicast routes included.
        Version::V3 => Ok(serde_json::from_slice(&body)?),
    }
}

async fn do_pull_common(uri: String) -> Result<Bytes, ExchangeError> {
    let client = Client::builder(TokioExecutor::new()).build_http();

    let req = hyper::Request::builder()
        .method(hyper::Method::GET)
        .uri(&uri)
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();

    // TODO: Add a counter for pull failures.
    //
    // Note that this will require not using ? or moving the entire clause
    // into a separate function and then checking for an error return. See
    // https://github.com/oxidecomputer/maghemite/issues/1045
    let resp =
        timeout(Duration::from_millis(250), client.request(req)).await??;
    let status = resp.status();
    if !status.is_success() {
        return Err(ExchangeError::Http(status));
    }
    Ok(resp.into_body().collect().await?.to_bytes())
}

pub(crate) fn pull(
    ctx: &SmContext,
    peer: &PeerIdentity,
    session: &Arc<ExchangeSession>,
) -> Result<(), ExchangeError> {
    // A decode error doesn't expire the peer. We retry the initial pull
    // until it succeeds or the session ends. On failure we clear the keys
    // recorded for that attempt. During the retry delay we still apply
    // pushes and record their keys. The next pull reads the peer's current
    // routes.
    //
    // If a pull requested via `ddmadm sync` fails, the session's pull
    // state returns to `Idle` without a retry.
    let pull_resp = do_pull(ctx, peer.addr, peer.version)
        .inspect_err(|_| session.pending().pull_failed())?;
    handle_update(Incoming::Pull(pull_resp), ctx, peer, session);
    Ok(())
}

fn send_update(
    ctx: &SmContext,
    config: Config,
    update: v3::Update,
    peer: &PeerIdentity,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    if peer.version < Version::V3
        && update.underlay.is_none()
        && update.tunnel.is_none()
    {
        return Ok(());
    }
    ctx.stats.updates_sent.fetch_add(1, Ordering::Relaxed);
    match peer.version {
        Version::V2 => {
            send_update_v2(ctx, config, update.into(), peer.addr, rt, log)
        }
        Version::V3 => {
            let endpoint = SocketAddrV6::new(
                peer.addr,
                config.exchange_port,
                0,
                config.if_index,
            );
            send_update_v3(ctx, config, update, endpoint.into(), rt, log)
        }
    }
}

fn send_update_v2(
    ctx: &SmContext,
    config: Config,
    update: v2::Update,
    addr: Ipv6Addr,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    let payload = serde_json::to_string(&update)?;
    let uri = format!(
        "http://[{}%{}]:{}/v2/push",
        addr, config.if_index, config.exchange_port,
    );
    send_update_common(ctx, uri, payload, config, rt, log)
}

fn send_update_v3(
    ctx: &SmContext,
    config: Config,
    update: v3::Update,
    endpoint: SocketAddr,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    let payload = serde_json::to_string(&update)?;
    let uri = format!("http://{endpoint}/v3/push");
    send_update_common(ctx, uri, payload, config, rt, log)
}

fn send_update_common(
    ctx: &SmContext,
    uri: String,
    payload: String,
    config: Config,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    let client = Client::builder(TokioExecutor::new()).build_http();

    let body = http_body_util::Full::<Bytes>::from(payload);
    let req = hyper::Request::builder()
        .method(hyper::Method::PUT)
        .uri(&uri)
        .body(body)
        .unwrap();

    let resp = client.request(req);

    rt.block_on(async move {
        match timeout(config.exchange_timeout, resp).await {
            Ok(Ok(resp)) => {
                let status = resp.status();
                if status.is_success() {
                    return Ok(());
                }
                err!(
                    log,
                    config.if_name,
                    "peer request to {} failed with status {}",
                    uri,
                    status,
                );
                ctx.stats.update_send_fail.fetch_add(1, Ordering::Relaxed);
                Err(ExchangeError::Http(status))
            }
            Ok(Err(e)) => {
                err!(
                    log,
                    config.if_name,
                    "peer request error to {}: {}",
                    uri,
                    e,
                );
                ctx.stats.update_send_fail.fetch_add(1, Ordering::Relaxed);
                Err(e.into())
            }
            Err(e) => {
                err!(
                    log,
                    config.if_name,
                    "peer request timeout to {}: {}",
                    uri,
                    e,
                );
                ctx.stats.update_send_fail.fetch_add(1, Ordering::Relaxed);
                Err(e.into())
            }
        }
    })
}

pub fn handler(
    ctx: SmContext,
    addr: Ipv6Addr,
    peer: PeerIdentity,
    session: Arc<ExchangeSession>,
    log: Logger,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let context = Arc::new(Mutex::new(ExchangeHandlerContext {
        ctx: ctx.clone(),
        peer,
        session,
    }));

    let sa = SocketAddrV6::new(addr, ctx.config.exchange_port, 0, 0);

    let config = ConfigDropshot {
        bind_address: sa.into(),
        default_request_body_max_bytes: MAX_EXCHANGE_BODY_BYTES,
        ..Default::default()
    };

    let ds_log = ConfigLogging::StderrTerminal {
        level: ConfigLoggingLevel::Error,
    }
    .to_logger("exchange")
    .map_err(|e| e.to_string())?
    .new(o!(
        "component" => crate::COMPONENT_DDM,
        "module" => crate::MOD_EXCHANGE,
        "unit" => UNIT_EXCHANGE_SERVER,
    ));

    inf!(log, ctx.config.if_name, "exchange: listening on {}", sa);

    let log = log.clone();

    let api = api_description().map_err(|e| e.to_string())?;
    let server = ctx.rt.block_on(async move {
        match HttpServerStarter::new(&config, api, context, &ds_log) {
            Ok(s) => Ok(s),
            Err(e) => {
                Err(format!("failed to start exchange server on {addr}: {e}"))
            }
        }
    })?;

    Ok(ctx.rt.spawn(async move {
        match server.start().await {
            Ok(_) => wrn!(
                log,
                ctx.config.if_name,
                "exchange: unexpected server exit"
            ),
            Err(e) => err!(
                log,
                ctx.config.if_name,
                "exchange: server start error {:?}",
                e
            ),
        }
    }))
}

pub fn api_description() -> Result<
    ApiDescription<Arc<Mutex<ExchangeHandlerContext>>>,
    ApiDescriptionRegisterError,
> {
    let mut api = ApiDescription::new();
    api.register(push_handler_v2)?;
    api.register(push_handler)?;
    api.register(pull_handler_v2)?;
    api.register(pull_handler)?;
    Ok(api)
}

#[endpoint {
    method = PUT,
    path = "/v2/push",
}]
async fn push_handler_v2(
    ctx: RequestContext<Arc<Mutex<ExchangeHandlerContext>>>,
    request: TypedBody<v2::Update>,
) -> Result<HttpResponseUpdatedNoContent, HttpError> {
    let update_v2 = request.into_inner();
    let update = v3::Update::from(update_v2);
    push_handler_common(ctx, update).await
}

#[endpoint {
    method = PUT,
    path = "/v3/push",
}]
async fn push_handler(
    ctx: RequestContext<Arc<Mutex<ExchangeHandlerContext>>>,
    request: TypedBody<v3::Update>,
) -> Result<HttpResponseUpdatedNoContent, HttpError> {
    let update = request.into_inner();
    push_handler_common(ctx, update).await
}

async fn push_handler_common(
    ctx: RequestContext<Arc<Mutex<ExchangeHandlerContext>>>,
    update: v3::Update,
) -> Result<HttpResponseUpdatedNoContent, HttpError> {
    let ctx = ctx.context().lock().await.clone();

    if update.multicast.is_some() {
        ctx.require_v3()?;
    }

    tokio::task::spawn_blocking(move || {
        handle_update(
            Incoming::Push(update),
            &ctx.ctx,
            &ctx.peer,
            &ctx.session,
        );
    })
    .await
    .map_err(|e| {
        HttpError::for_internal_error(format!("spawn update thread {}", e))
    })?;

    Ok(HttpResponseUpdatedNoContent())
}

#[endpoint {
    method = GET,
    path = "/v2/pull",
}]
async fn pull_handler_v2(
    ctx: RequestContext<Arc<Mutex<ExchangeHandlerContext>>>,
) -> Result<HttpResponseOk<v2::PullResponse>, HttpError> {
    let handler = ctx.context().lock().await.clone();
    Ok(HttpResponseOk(pull_handler_common(&handler).into()))
}

#[endpoint {
    method = GET,
    path = "/v3/pull",
}]
async fn pull_handler(
    ctx: RequestContext<Arc<Mutex<ExchangeHandlerContext>>>,
) -> Result<HttpResponseOk<v3::PullResponse>, HttpError> {
    let handler = ctx.context().lock().await.clone();
    handler.require_v3()?;
    let mut resp = pull_handler_common(&handler);
    resp.multicast = Some(collect_multicast(&handler));
    Ok(HttpResponseOk(resp))
}

fn pull_handler_common(ctx: &ExchangeHandlerContext) -> v3::PullResponse {
    let mut underlay = HashSet::new();
    let mut tunnel = HashSet::new();

    // Only transit routers redistribute prefixes
    if ctx.ctx.config.kind == RouterKind::Transit {
        for route in &ctx.ctx.db.imported() {
            // don't redistribute prefixes to their originators
            if route.nexthop == ctx.peer.addr {
                continue;
            }
            let mut pv = v3::PathVector {
                destination: route.destination,
                path: route.path.clone(),
            };
            pv.path.push(ctx.ctx.router_id.clone());
            underlay.insert(pv);
        }
        for route in &ctx.ctx.db.imported_tunnel() {
            if route.nexthop == ctx.peer.addr {
                continue;
            }
            let tv = route.origin;
            tunnel.insert(tv);
        }
    }
    let originated = ctx.ctx.db.originated();
    for prefix in &originated {
        let pv = v3::PathVector {
            destination: *prefix,
            path: vec![ctx.ctx.router_id.clone()],
        };
        underlay.insert(pv);
    }

    let originated_tunnel = ctx.ctx.db.originated_tunnel();
    for prefix in &originated_tunnel {
        let tv = v3::TunnelOrigin {
            overlay_prefix: prefix.overlay_prefix,
            boundary_addr: prefix.boundary_addr,
            vni: prefix.vni,
            metric: prefix.metric,
        };
        tunnel.insert(tv);
    }

    v3::PullResponse {
        underlay: if underlay.is_empty() {
            None
        } else {
            Some(underlay)
        },
        tunnel: if tunnel.is_empty() {
            None
        } else {
            Some(tunnel)
        },
        multicast: None,
    }
}

enum Incoming {
    Push(v3::Update),
    Pull(v3::PullResponse),
}

fn handle_update(
    incoming: Incoming,
    ctx: &SmContext,
    peer: &PeerIdentity,
    session: &Arc<ExchangeSession>,
) {
    ctx.stats.updates_received.fetch_add(1, Ordering::Relaxed);

    // Hold the `pending` lock until we have applied the update and queued any
    // redistribution. Otherwise, a push could withdraw a route between
    // filtering the pull response and applying it.
    //
    // `expire_peer` takes the interface and session locks in the same
    // order before removing routes from this peer.
    let mut pending = {
        let current_session = ctx.iface.session();
        let guard = session.pending();
        if session.is_canceled()
            || !current_session
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            inf!(
                ctx.log,
                ctx.config.if_name,
                "discarding update from stale peer {}",
                peer.addr,
            );
            return;
        }
        guard
    };

    let mut update = match incoming {
        Incoming::Push(update) => {
            pending.record(&update);
            update
        }
        Incoming::Pull(pull) => {
            let Some(keys) = pending.finish() else {
                err!(
                    ctx.log,
                    ctx.config.if_name,
                    "discarding pull from {} with no pull pending (unexpected)",
                    peer.addr,
                );
                return;
            };
            let (update, skipped) = keys.filter_pull(pull);
            if skipped > 0 {
                inf!(
                    ctx.log,
                    ctx.config.if_name,
                    "pull from {}: {skipped} routes in the response were \
                     superseded by pushes received during the pull",
                    peer.addr,
                );
            }
            update
        }
    };
    if update.is_empty() {
        return;
    }

    if let Some(underlay_update) = &update.underlay {
        handle_underlay_update(underlay_update, ctx, peer);
    }

    if let Some(tunnel_update) = &update.tunnel {
        handle_tunnel_update(tunnel_update, ctx, peer);
    }

    if let Some(multicast_update) = update.multicast.take() {
        let applied = handle_multicast_update(&multicast_update, ctx, peer);
        if !applied.is_empty() {
            update.multicast = Some(applied);
        }
    }

    if ctx.config.kind == RouterKind::Transit {
        ctx.queue_redistribution(update);
    }
}

fn handle_tunnel_update(
    update: &v3::TunnelUpdate,
    ctx: &SmContext,
    peer: &PeerIdentity,
) {
    let mut import = HashSet::new();
    let mut remove = HashSet::new();
    let db = &ctx.db;

    for x in &update.announce {
        import.insert(TunnelRoute {
            origin: v3::TunnelOrigin {
                overlay_prefix: x.overlay_prefix,
                boundary_addr: x.boundary_addr,
                vni: x.vni,
                metric: x.metric,
            },
            nexthop: peer.addr,
        });
    }
    db.import_tunnel(&import);

    for x in &update.withdraw {
        remove.insert(TunnelRoute {
            origin: v3::TunnelOrigin {
                overlay_prefix: x.overlay_prefix,
                boundary_addr: x.boundary_addr,
                vni: x.vni,
                metric: x.metric,
            },
            nexthop: peer.addr,
        });
    }
    db.delete_import_tunnel(&remove);
}

fn handle_underlay_update(
    update: &v3::UnderlayUpdate,
    ctx: &SmContext,
    peer: &PeerIdentity,
) {
    let mut import = HashSet::new();
    let db = &ctx.db;

    for prefix in &update.announce {
        // Skip announcements with ourselves in the path e.g. path vector
        // loop breaking.
        if prefix.path.contains(&ctx.router_id) {
            continue;
        }
        import.insert(Route {
            destination: prefix.destination,
            nexthop: peer.addr,
            ifname: ctx.config.if_name.clone(),
            path: prefix.path.clone(),
        });
    }
    db.import(&import);

    let mut withdraw = HashSet::new();
    for prefix in &update.withdraw {
        withdraw.insert(Route {
            destination: prefix.destination,
            nexthop: peer.addr,
            ifname: ctx.config.if_name.clone(),
            path: prefix.path.clone(),
        });
    }
    db.delete_import(&withdraw);
}
