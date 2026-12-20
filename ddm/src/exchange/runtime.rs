// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Runtime helpers for the ddm prefix exchange protocol: HTTP push/pull
//! initiators and dropshot endpoint handlers, and the plumbing that drains
//! received updates into the local DB, where the reconcilers pick them up
//! and converge the forwarding platform. illumos-only.

use super::ExchangeError;
use crate::db::Route;
use crate::discovery::Version;
use crate::sm::{Config, Event, PeerEvent, PeerIdentity, SmContext};
use crate::{dbg, err, inf, wrn};
use ddm_api_types::db::{RouterKind, TunnelRoute};
use ddm_protocol::{v2, v3};
use dropshot::ApiDescription;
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
use slog::{Logger, o};
use slog_error_chain::InlineErrorChain;
use std::collections::HashSet;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::timeout;

const UNIT_EXCHANGE_SERVER: &str = "exchange_server";

#[derive(Clone)]
pub struct ExchangeHandlerContext {
    ctx: SmContext,
    peer: PeerIdentity,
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
    rt: &Arc<tokio::runtime::Handle>,
) -> Result<v3::PullResponse, ExchangeError> {
    let uri = format!(
        "http://[{}%{}]:{}/v3/pull",
        addr, ctx.config.if_index, ctx.config.exchange_port,
    );
    let body = do_pull_common(uri, rt)?;
    Ok(serde_json::from_slice(&body)?)
}

pub(crate) fn do_pull_v2(
    ctx: &SmContext,
    addr: Ipv6Addr,
    rt: &Arc<tokio::runtime::Handle>,
) -> Result<v2::PullResponse, ExchangeError> {
    let uri = format!(
        "http://[{}%{}]:{}/v2/pull",
        addr, ctx.config.if_index, ctx.config.exchange_port,
    );
    let body = do_pull_common(uri, rt)?;
    Ok(serde_json::from_slice(&body)?)
}

fn do_pull_common(
    uri: String,
    rt: &Arc<tokio::runtime::Handle>,
) -> Result<Bytes, ExchangeError> {
    let client = Client::builder(TokioExecutor::new()).build_http();

    let req = hyper::Request::builder()
        .method(hyper::Method::GET)
        .uri(&uri)
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();

    let resp = client.request(req);

    // TODO: Add a counter for pull failures.
    //
    // Note that this will require not using ? or moving the entire clause
    // into a separate function and then checking for an error return. See
    // https://github.com/oxidecomputer/maghemite/issues/1045
    rt.block_on(async move {
        let resp = timeout(Duration::from_millis(250), resp).await??;
        let status = resp.status();
        if !status.is_success() {
            return Err(ExchangeError::Http(status));
        }
        Ok(resp.into_body().collect().await?.to_bytes())
    })
}

pub(crate) fn pull(
    ctx: &SmContext,
    peer: &PeerIdentity,
    rt: Arc<tokio::runtime::Handle>,
) -> Result<(), ExchangeError> {
    let pr: v3::PullResponse = match peer.version {
        Version::V2 => do_pull_v2(ctx, peer.addr, &rt)?.into(),
        Version::V3 => do_pull(ctx, peer.addr, &rt)?,
    };

    let update = v3::Update::announce(pr);

    handle_update(&update, ctx, peer);

    Ok(())
}

// The maximum number of bytes we can send in a push.
fn max_push_body(version: Version) -> usize {
    match version {
        // While the released version of V3 supports up to 1MB, that happened
        // mid version. So to be on the safe side for upgrading dev environments
        // that may have early versions of V3, assume 1KB.
        Version::V2 | Version::V3 => 1024,
    }
}

fn send_update(
    ctx: &SmContext,
    config: Config,
    update: v3::Update,
    peer: &PeerIdentity,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    // Serialize the payload to send
    let payload = match peer.version {
        Version::V2 => {
            serde_json::to_string(&v2::Update::from(update.clone()))?
        }
        Version::V3 => serde_json::to_string(&update)?,
    };

    // If the payload is greater than the max push size, split it in two and
    // recurse. There is technically a case where `update.split()` can return
    // `None` when there is only 1 announcement or 1 withdraw and the update
    // cannot be split. In this case the update will be sent anyway, but it also
    // should not happen in practice. It would require a single announcement or
    // withdraw to be over the max push limit. Versions of ddm prior to pending
    // message aggregation and update splitting would also fail to deliver such
    // updates.
    if payload.len() > max_push_body(peer.version) {
        dbg!(
            log,
            ctx.config.if_name,
            "update is oversized ({} bytes), splitting",
            payload.len(),
        );
        if let Some((a, b)) = update.split() {
            send_update(ctx, config.clone(), a, peer, rt.clone(), log.clone())?;
            return send_update(ctx, config, b, peer, rt, log);
        } else {
            err!(log, ctx.config.if_name, "update is unsplittable: {payload}");
        }
    }

    // Send the update
    ctx.stats.updates_sent.fetch_add(1, Ordering::Relaxed);
    let uri = format!(
        "http://[{}%{}]:{}/{}/push",
        peer.addr,
        config.if_index,
        config.exchange_port,
        peer.version.path()
    );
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
                    config.addrobj_name,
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
                    config.addrobj_name,
                    "peer request error to {}: {}",
                    uri,
                    InlineErrorChain::new(&e),
                );
                ctx.stats.update_send_fail.fetch_add(1, Ordering::Relaxed);
                Err(e.into())
            }
            Err(e) => {
                err!(
                    log,
                    config.addrobj_name,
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
    log: Logger,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let context = Arc::new(Mutex::new(ExchangeHandlerContext {
        ctx: ctx.clone(),
        peer,
    }));

    let sa = SocketAddrV6::new(addr, ctx.config.exchange_port, 0, 0);

    let config = ConfigDropshot {
        bind_address: sa.into(),
        default_request_body_max_bytes: 1024 * 1024, // 1 MB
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

    inf!(log, ctx.config.addrobj_name, "exchange: listening on {sa}",);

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
                ctx.config.addrobj_name,
                "exchange: unexpected server exit"
            ),
            Err(e) => err!(
                log,
                ctx.config.addrobj_name,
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

    tokio::task::spawn_blocking(move || {
        handle_update(&update, &ctx.ctx, &ctx.peer);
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
    pull_handler_common(ctx)
        .await
        .map(|res| res.map(Into::into))
}

#[endpoint {
    method = GET,
    path = "/v3/pull",
}]
async fn pull_handler(
    ctx: RequestContext<Arc<Mutex<ExchangeHandlerContext>>>,
) -> Result<HttpResponseOk<v3::PullResponse>, HttpError> {
    pull_handler_common(ctx).await
}

async fn pull_handler_common(
    ctx: RequestContext<Arc<Mutex<ExchangeHandlerContext>>>,
) -> Result<HttpResponseOk<v3::PullResponse>, HttpError> {
    let ctx = ctx.context().lock().await.clone();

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

    Ok(HttpResponseOk(v3::PullResponse {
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
    }))
}

fn handle_update(update: &v3::Update, ctx: &SmContext, peer: &PeerIdentity) {
    ctx.stats.updates_received.fetch_add(1, Ordering::Relaxed);

    if update.is_empty() {
        return;
    }

    // Redistribute only what changed in the db. Most of a periodic pull is
    // routes we already have, and pushing those to every other peer again
    // tells them nothing new.
    let mut changes = v3::Update::default();

    if let Some(underlay_update) = &update.underlay {
        changes.underlay = handle_underlay_update(underlay_update, ctx, peer);
    }

    if let Some(tunnel_update) = &update.tunnel {
        changes.tunnel = handle_tunnel_update(tunnel_update, ctx, peer);
    }

    // distribute updates, unless there is nothing to distribute

    if ctx.config.kind == RouterKind::Transit
        && !changes.is_empty()
        && let Err(e) =
            ctx.tx.send(Event::Peer(PeerEvent::Redistribute(changes)))
    {
        wrn!(
            ctx.log,
            ctx.config.addrobj_name,
            "failed to send update to SM: {e:?}"
        );
    }
}

/// Apply `update` from `peer` to the db, returning the announcements and
/// withdrawals that changed which tunnel origins are reachable, or `None` if
/// nothing changed.
fn handle_tunnel_update(
    update: &v3::TunnelUpdate,
    ctx: &SmContext,
    peer: &PeerIdentity,
) -> Option<v3::TunnelUpdate> {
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
    let added_origins = db.import_tunnel(&import);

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
    let removed_origins = db.delete_import_tunnel(&remove);

    let changes = v3::TunnelUpdate {
        announce: added_origins,
        withdraw: removed_origins,
    };
    if changes.is_empty() {
        None
    } else {
        Some(changes)
    }
}

/// Apply `update` from `peer` to the db, returning the announcements and
/// withdrawals that changed which path vectors are reachable, or `None` if
/// nothing changed.
fn handle_underlay_update(
    update: &v3::UnderlayUpdate,
    ctx: &SmContext,
    peer: &PeerIdentity,
) -> Option<v3::UnderlayUpdate> {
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
            ifname: ctx.config.addrobj_name.to_interface(),
            path: prefix.path.clone(),
        });
    }
    let added_paths = db.import(&import);

    let mut withdraw = HashSet::new();
    for prefix in &update.withdraw {
        withdraw.insert(Route {
            destination: prefix.destination,
            nexthop: peer.addr,
            ifname: ctx.config.addrobj_name.to_interface(),
            path: prefix.path.clone(),
        });
    }
    let removed_paths = db.delete_import(&withdraw);

    let changes = v3::UnderlayUpdate {
        announce: added_paths,
        withdraw: removed_paths,
    };
    if changes.is_empty() {
        None
    } else {
        Some(changes)
    }
}
