// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Runtime helpers for the ddm prefix exchange protocol: HTTP push/pull
//! initiators and dropshot endpoint handlers, and the plumbing that drains
//! received updates into the local DB, where the reconcilers pick them up
//! and converge the forwarding platform. illumos-only.

use super::{ExchangeError, UpdateMode};
use crate::db::{MulticastImportSource, Route};
use crate::discovery::Version;
use crate::sm::{
    Config, Event, ExchangeSession, PeerEvent, PeerIdentity, SmContext,
};
use crate::{err, inf, wrn};
use ddm_api_types::db::{RouterKind, TunnelRoute};
use ddm_protocol::{v2, v3, v4};
use dropshot::ApiDescription;
use dropshot::ConfigDropshot;
use dropshot::ConfigLogging;
use dropshot::ConfigLoggingLevel;
use dropshot::HttpError;
use dropshot::HttpResponseOk;
use dropshot::HttpResponseUpdatedNoContent;
use dropshot::HttpServerStarter;
use dropshot::Query;
use dropshot::RequestContext;
use dropshot::TypedBody;
use dropshot::{ApiDescriptionRegisterError, endpoint};
use http_body_util::BodyExt;
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use mcast::{collect_multicast, handle_multicast_update};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use slog::{Logger, o};
use std::collections::HashSet;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::timeout;

mod mcast;

pub(crate) use mcast::{announce_multicast, withdraw_multicast};

const UNIT_EXCHANGE_SERVER: &str = "exchange_server";

pub(crate) const MAX_EXCHANGE_BODY_BYTES: usize = 1024 * 1024;

#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    JsonSchema,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PullSections {
    #[default]
    All,
    Multicast,
}

impl PullSections {
    fn retain(self, pr: &mut v4::PullResponse) {
        if self == PullSections::Multicast {
            pr.underlay = None;
            pr.tunnel = None;
        }
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    JsonSchema,
    Serialize,
    Deserialize,
)]
struct PullQuery {
    #[serde(default)]
    sections: PullSections,
}

const PULL_MULTICAST_SECTIONS_QUERY: &str = "sections=multicast";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PullOutcome {
    Done,
    MulticastSuperseded,
}

#[derive(Clone)]
pub struct ExchangeHandlerContext {
    ctx: SmContext,
    peer: PeerIdentity,
    session: Arc<ExchangeSession>,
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

fn do_pull_v4(
    ctx: &SmContext,
    addr: Ipv6Addr,
    sections: PullSections,
    rt: &Arc<tokio::runtime::Handle>,
) -> Result<v4::PullResponse, ExchangeError> {
    let mut uri = format!(
        "http://[{addr}%{}]:{}/v4/pull",
        ctx.config.if_index, ctx.config.exchange_port,
    );
    if sections == PullSections::Multicast {
        uri = format!("{uri}?{PULL_MULTICAST_SECTIONS_QUERY}");
    }
    let body = do_pull_common(uri, rt)?;
    let (pr, dropped) = decode_v4_pull(&body)?;
    if let Some(e) = dropped.first() {
        wrn!(
            ctx.log,
            ctx.config.if_name,
            "exchange pull: dropped {} invalid multicast entries, first: {e}",
            dropped.len(),
        );
    }
    Ok(pr)
}

#[derive(Deserialize)]
struct RawPullResponse {
    underlay: Option<HashSet<v3::PathVector>>,
    tunnel: Option<HashSet<v3::TunnelOrigin>>,
    multicast: Option<Vec<serde_json::Value>>,
}

fn decode_v4_pull(
    body: &[u8],
) -> Result<(v4::PullResponse, Vec<serde_json::Error>), serde_json::Error> {
    let entries: RawPullResponse = serde_json::from_slice(body)?;
    let mut dropped = Vec::new();
    let multicast = entries.multicast.map(|values| {
        values
            .into_iter()
            .filter_map(|v| {
                serde_json::from_value::<v4::MulticastPathVector>(v)
                    .map_err(|e| dropped.push(e))
                    .ok()
            })
            .collect()
    });
    let pr = v4::PullResponse {
        underlay: entries.underlay,
        tunnel: entries.tunnel,
        multicast,
    };
    Ok((pr, dropped))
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
    session: &Arc<ExchangeSession>,
    rt: Arc<tokio::runtime::Handle>,
    stop: Arc<AtomicBool>,
    mode: UpdateMode,
    sections: PullSections,
) -> Result<PullOutcome, ExchangeError> {
    let generation = session.mcast_generation();

    let pr: v4::PullResponse = match peer.version {
        Version::V2 => {
            v3::PullResponse::from(do_pull_v2(ctx, peer.addr, &rt)?).into()
        }
        Version::V3 => do_pull(ctx, peer.addr, &rt)?.into(),
        Version::V4 => do_pull_v4(ctx, peer.addr, sections, &rt)?,
    };

    if stop.load(Ordering::Relaxed) {
        return Ok(PullOutcome::Done);
    }

    Ok(import_pull(
        ctx, peer, session, mode, sections, generation, pr,
    ))
}

fn import_pull(
    ctx: &SmContext,
    peer: &PeerIdentity,
    session: &Arc<ExchangeSession>,
    mode: UpdateMode,
    sections: PullSections,
    generation: u64,
    mut pr: v4::PullResponse,
) -> PullOutcome {
    sections.retain(&mut pr);

    let update = v4::Update::announce(pr);

    let mcast_superseded = handle_update(
        &update,
        ctx,
        peer,
        session,
        mode,
        MulticastImportSource::Pull {
            nexthop: peer.addr,
            ifname: &ctx.config.if_name,
        },
        || session.mcast_generation() == generation,
    );

    if mcast_superseded {
        inf!(
            ctx.log,
            ctx.config.if_name,
            "dropping multicast section of pull from {peer}: \
             a multicast push from the peer superseded it mid-pull",
        );
        return PullOutcome::MulticastSuperseded;
    }

    PullOutcome::Done
}

fn send_update(
    ctx: &SmContext,
    config: Config,
    update: v4::Update,
    peer: &PeerIdentity,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    if peer.version < Version::V4
        && update.underlay.is_none()
        && update.tunnel.is_none()
    {
        return Ok(());
    }
    ctx.stats.updates_sent.fetch_add(1, Ordering::Relaxed);
    match peer.version {
        Version::V2 => send_update_v2(
            ctx,
            config,
            v3::Update::from(update).into(),
            peer.addr,
            rt,
            log,
        ),
        Version::V3 => {
            send_update_v3(ctx, config, update.into(), peer.addr, rt, log)
        }
        Version::V4 => send_update_v4(ctx, config, update, peer.addr, rt, log),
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
    addr: Ipv6Addr,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    let payload = serde_json::to_string(&update)?;
    let uri = format!(
        "http://[{}%{}]:{}/v3/push",
        addr, config.if_index, config.exchange_port,
    );
    send_update_common(ctx, uri, payload, config, rt, log)
}

fn send_update_v4(
    ctx: &SmContext,
    config: Config,
    update: v4::Update,
    addr: Ipv6Addr,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    let payload = serde_json::to_string(&update)?;
    if update.multicast.is_some() && payload.len() > MAX_EXCHANGE_BODY_BYTES {
        ctx.stats.update_send_fail.fetch_add(1, Ordering::Relaxed);
        return Err(ExchangeError::MulticastUpdateTooLarge {
            size: payload.len(),
            limit: MAX_EXCHANGE_BODY_BYTES,
        });
    }
    let uri = format!(
        "http://[{addr}%{}]:{}/v4/push",
        config.if_index, config.exchange_port,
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
    api.register(push_handler_v4)?;
    api.register(pull_handler_v2)?;
    api.register(pull_handler)?;
    api.register(pull_handler_v4)?;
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
    push_handler_common(ctx, update.into()).await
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
    push_handler_common(ctx, update.into()).await
}

#[endpoint {
    method = PUT,
    path = "/v4/push",
}]
async fn push_handler_v4(
    ctx: RequestContext<Arc<Mutex<ExchangeHandlerContext>>>,
    request: TypedBody<v4::Update>,
) -> Result<HttpResponseUpdatedNoContent, HttpError> {
    let update = request.into_inner();
    push_handler_common(ctx, update).await
}

async fn push_handler_common(
    ctx: RequestContext<Arc<Mutex<ExchangeHandlerContext>>>,
    update: v4::Update,
) -> Result<HttpResponseUpdatedNoContent, HttpError> {
    let ctx = ctx.context().lock().await.clone();

    if update.multicast.is_some() && ctx.peer.version < Version::V4 {
        return Err(HttpError::for_bad_request(
            None,
            "multicast exchange requires a V4 peer".into(),
        ));
    }

    tokio::task::spawn_blocking(move || {
        handle_push(&update, &ctx.ctx, &ctx.peer, &ctx.session);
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

#[endpoint {
    method = GET,
    path = "/v4/pull",
}]
async fn pull_handler_v4(
    ctx: RequestContext<Arc<Mutex<ExchangeHandlerContext>>>,
    query: Query<PullQuery>,
) -> Result<HttpResponseOk<v4::PullResponse>, HttpError> {
    let query = query.into_inner();
    let multicast = collect_multicast(&ctx.context().lock().await.clone());

    let (underlay, tunnel) = if query.sections == PullSections::All {
        let HttpResponseOk(pr) = pull_handler_common(ctx).await?;
        (pr.underlay, pr.tunnel)
    } else {
        (None, None)
    };

    Ok(HttpResponseOk(v4::PullResponse {
        underlay,
        tunnel,
        multicast: Some(multicast),
    }))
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

fn handle_push(
    update: &v4::Update,
    ctx: &SmContext,
    peer: &PeerIdentity,
    session: &Arc<ExchangeSession>,
) {
    if update.multicast.as_ref().is_some_and(|m| !m.is_empty()) {
        session.bump_mcast_generation();
    }
    handle_update(
        update,
        ctx,
        peer,
        session,
        UpdateMode::Redistribute,
        MulticastImportSource::Push,
        || true,
    );
}

fn handle_update(
    update: &v4::Update,
    ctx: &SmContext,
    peer: &PeerIdentity,
    session: &Arc<ExchangeSession>,
    mode: UpdateMode,
    mcast_source: MulticastImportSource,
    mcast_still_current: impl FnOnce() -> bool,
) -> bool {
    ctx.stats.updates_received.fetch_add(1, Ordering::Relaxed);

    let mcast_snapshot = update.multicast.is_some()
        && matches!(mcast_source, MulticastImportSource::Pull { .. });
    if update.is_empty() && !mcast_snapshot {
        return false;
    }

    let _update_guard = {
        let current_session = ctx.iface.session();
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
            return false;
        }
        session.update_guard()
    };

    if let Some(underlay_update) = &update.underlay {
        handle_underlay_update(underlay_update, ctx, peer);
    }

    if let Some(tunnel_update) = &update.tunnel {
        handle_tunnel_update(tunnel_update, ctx, peer);
    }

    let multicast = update.multicast.as_ref().map(|multicast_update| {
        handle_multicast_update(
            multicast_update,
            ctx,
            peer,
            mcast_source,
            mcast_still_current,
        )
    });

    let mcast_superseded = matches!(multicast, Some(None));

    // distribute updates, unless there is nothing to distribute

    if ctx.config.kind != RouterKind::Transit
        || mode != UpdateMode::Redistribute
    {
        return mcast_superseded;
    }

    let mut redistribute = v4::Update {
        underlay: update.underlay.clone(),
        tunnel: update.tunnel.clone(),
        multicast: multicast.flatten().filter(|m| !m.is_empty()),
    };
    if session.is_canceled() {
        redistribute = redistribute.withdrawals_only();
    }

    if !redistribute.is_empty()
        && let Err(e) = ctx.tx.send(Event::Peer(PeerEvent::Redistribute {
            update: Arc::new(redistribute),
            session: session.clone(),
        }))
    {
        wrn!(
            ctx.log,
            ctx.config.if_name,
            "failed to send update to SM: {e:?}"
        );
    }

    mcast_superseded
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
