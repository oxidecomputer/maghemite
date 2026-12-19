// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! HTTP clients and Dropshot handlers for DDM route exchange on illumos.
//!
//! `handle_push` and `handle_pull` both call `apply_update` to modify the
//! local RIB. On a transit router, we queue changes for redistribution
//! via [`crate::sm::PeerEvent::Redistribute`].

use super::ExchangeError;
use crate::db::Route;
use crate::discovery::Version;
use crate::sm::{Config, ExchangeSession, PeerIdentity, PushedKeys, SmContext};
use crate::{dbg, err, inf, wrn};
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
use slog_error_chain::InlineErrorChain;
use std::collections::HashSet;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard};
use std::time::Duration;
use tokio::time::timeout;

mod mcast;

pub(crate) use mcast::{announce_multicast, withdraw_multicast};

const UNIT_EXCHANGE_SERVER: &str = "exchange_server";

// Dropshot applies this limit to incoming v2 and v3 pushes. Older peers
// can send an entire update within one request. See `max_push_body` for the
// threshold we use to split outbound pushes.
//
// Dendrite sizes its tables for 8192 IPv4 and 4096 IPv6 external multicast
// groups (see `dpd/p4/constants.p4`). A v3 update announcing all 12288
// groups exceeds 1 MiB even with empty paths. The request body limit does
// not apply to pull responses.
pub(crate) const MAX_EXCHANGE_BODY_BYTES: usize = 1024 * 1024;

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
        // Older v3 peers can omit the multicast section. We use strict
        // decoding for all three sections. If a multicast entry fails
        // decoding, we reject the whole response (unicast routes included).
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
    // The interface state machine issues one outbound pull at a time. The
    // initial pull runs in the same event loop as periodic pulls and pulls
    // requested via `ddmadm sync`. The peer can still push routes while we
    // wait for a response.
    //
    // In the case where a peer withdraws a route between pull attempts,
    // we apply the withdrawal without recording its key. If the key stays
    // around for the next pull, we'd drop the route even if the peer
    // advertised it again.
    session.begin_pull();
    let pull_resp = do_pull(ctx, peer.addr, peer.version)
        .inspect_err(|_| session.drain_updates())?;
    handle_pull(pull_resp, ctx, peer, session);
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
    if peer.version < Version::V3
        && update.underlay.is_none()
        && update.tunnel.is_none()
    {
        return Ok(());
    }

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
                    InlineErrorChain::new(&e),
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
    mut ctx: SmContext,
    addr: Ipv6Addr,
    peer: PeerIdentity,
    session: Arc<ExchangeSession>,
    log: Logger,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let sa = SocketAddrV6::new(addr, ctx.config.exchange_port, 0, 0);
    let rt = ctx.rt.clone();
    let if_name = ctx.config.if_name.clone();
    ctx.pending_update = v3::Update::default();
    let context = Arc::new(ExchangeHandlerContext { ctx, peer, session });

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

    inf!(log, if_name, "exchange: listening on {}", sa);

    let log = log.clone();

    let api = api_description().map_err(|e| e.to_string())?;
    let server = rt.block_on(async move {
        match HttpServerStarter::new(&config, api, context, &ds_log) {
            Ok(s) => Ok(s),
            Err(e) => {
                Err(format!("failed to start exchange server on {addr}: {e}"))
            }
        }
    })?;

    Ok(rt.spawn(async move {
        match server.start().await {
            Ok(_) => wrn!(log, if_name, "exchange: unexpected server exit"),
            Err(e) => {
                err!(log, if_name, "exchange: server start error {:?}", e)
            }
        }
    }))
}

pub fn api_description() -> Result<
    ApiDescription<Arc<ExchangeHandlerContext>>,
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
    ctx: RequestContext<Arc<ExchangeHandlerContext>>,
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
    ctx: RequestContext<Arc<ExchangeHandlerContext>>,
    request: TypedBody<v3::Update>,
) -> Result<HttpResponseUpdatedNoContent, HttpError> {
    let update = request.into_inner();
    push_handler_common(ctx, update).await
}

async fn push_handler_common(
    ctx: RequestContext<Arc<ExchangeHandlerContext>>,
    update: v3::Update,
) -> Result<HttpResponseUpdatedNoContent, HttpError> {
    let ctx = Arc::clone(ctx.context());

    if update.multicast.is_some() {
        ctx.require_v3()?;
    }

    tokio::task::spawn_blocking(move || {
        handle_push(update, &ctx.ctx, &ctx.peer, &ctx.session);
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
    ctx: RequestContext<Arc<ExchangeHandlerContext>>,
) -> Result<HttpResponseOk<v2::PullResponse>, HttpError> {
    Ok(HttpResponseOk(pull_handler_common(ctx.context()).into()))
}

#[endpoint {
    method = GET,
    path = "/v3/pull",
}]
async fn pull_handler(
    ctx: RequestContext<Arc<ExchangeHandlerContext>>,
) -> Result<HttpResponseOk<v3::PullResponse>, HttpError> {
    let handler = ctx.context();
    handler.require_v3()?;
    let mut resp = pull_handler_common(handler);
    resp.multicast = Some(collect_multicast(handler));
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

/// Return the `pending` guard if `session` is current and not canceled.
///
/// We take the interface's session lock before `pending`, just like
/// `expire_peer`. The caller holds onto `pending` until `apply_update` returns,
/// with `expire_peer` waiting for us to queue redistribution.
///
/// If `pending` is released after filtering a pull response, a push could
/// withdraw a route and the pull could then reinstall it.
fn lock_current_session<'a>(
    ctx: &SmContext,
    peer: &PeerIdentity,
    session: &'a Arc<ExchangeSession>,
) -> Option<MutexGuard<'a, Option<PushedKeys>>> {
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
        return None;
    }
    Some(guard)
}

fn handle_push(
    update: v3::Update,
    ctx: &SmContext,
    peer: &PeerIdentity,
    session: &Arc<ExchangeSession>,
) {
    ctx.stats.updates_received.fetch_add(1, Ordering::Relaxed);
    let Some(mut pending) = lock_current_session(ctx, peer, session) else {
        return;
    };
    if let Some(keys) = pending.as_mut() {
        keys.record(&update);
    }
    apply_update(update, ctx, peer);
}

fn handle_pull(
    pull: v3::PullResponse,
    ctx: &SmContext,
    peer: &PeerIdentity,
    session: &Arc<ExchangeSession>,
) {
    ctx.stats.updates_received.fetch_add(1, Ordering::Relaxed);
    let Some(mut pending) = lock_current_session(ctx, peer, session) else {
        return;
    };

    let Some(keys) = pending.take() else {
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
    apply_update(update, ctx, peer);
}

fn apply_update(update: v3::Update, ctx: &SmContext, peer: &PeerIdentity) {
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

    if let Some(multicast_update) = &update.multicast {
        changes.multicast =
            handle_multicast_update(multicast_update, ctx, peer);
    }

    if ctx.config.kind == RouterKind::Transit {
        ctx.queue_redistribution(changes);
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
            ifname: ctx.config.if_name.clone(),
            path: prefix.path.clone(),
        });
    }
    let added_paths = db.import(&import);

    let mut withdraw = HashSet::new();
    for prefix in &update.withdraw {
        withdraw.insert(Route {
            destination: prefix.destination,
            nexthop: peer.addr,
            ifname: ctx.config.if_name.clone(),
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
