// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Runtime helpers for the ddm prefix exchange protocol: HTTP push/pull
//! initiators and dropshot endpoint handlers, and the plumbing that drains
//! received updates into the local DB, where the reconcilers pick them up
//! and converge the forwarding platform. illumos-only.

use super::ExchangeError;
use crate::db::Route;
use crate::defaults::{
    PULL_BODY_IDLE_TIMEOUT, PULL_BODY_MAX_BYTES, PULL_BODY_PREALLOC_BYTES,
    PULL_HEADER_TIMEOUT, PULL_TOTAL_TIMEOUT,
};
use crate::discovery::Version;
use crate::sm::{Config, Event, PeerEvent, PeerIdentity, SmContext};
use crate::{err, inf, wrn};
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
use hyper::body::{Body, Bytes, Incoming};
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

/// Limits on a single pull from a peer.
struct PullLimits {
    /// Wait for the response headers.
    header_timeout: Duration,
    /// Wait between body frames. Each frame restarts it.
    body_idle_timeout: Duration,
    /// Wait for the whole pull, headers included.
    total_timeout: Duration,
    /// Largest body we buffer.
    body_max_bytes: usize,
}

impl Default for PullLimits {
    fn default() -> Self {
        Self {
            header_timeout: PULL_HEADER_TIMEOUT,
            body_idle_timeout: PULL_BODY_IDLE_TIMEOUT,
            total_timeout: PULL_TOTAL_TIMEOUT,
            body_max_bytes: PULL_BODY_MAX_BYTES,
        }
    }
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

/// Fetch a pull response from `uri`.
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

    // TODO: Add a counter for pull failures. See
    // https://github.com/oxidecomputer/maghemite/issues/1045
    rt.block_on(fetch_pull_body(client.request(req), PullLimits::default()))
}

/// Read a pull response's headers and body.
///
/// This is generic over the response future's error, allowing tests to drive it
/// with a `hyper::Error` from an in-memory connection.
async fn fetch_pull_body<E>(
    resp: impl Future<Output = Result<hyper::Response<Incoming>, E>>,
    limits: PullLimits,
) -> Result<Bytes, ExchangeError>
where
    ExchangeError: From<E>,
{
    let PullLimits {
        header_timeout,
        body_idle_timeout,
        total_timeout,
        body_max_bytes,
    } = limits;
    let fetch = async {
        let resp = timeout(header_timeout, resp)
            .await
            .map_err(|_| ExchangeError::PullHeaderTimeout(header_timeout))??;
        if !resp.status().is_success() {
            return Err(ExchangeError::Http(resp.status()));
        }
        let mut body = resp.into_body();
        let content_length = body
            .size_hint()
            .exact()
            .and_then(|len| usize::try_from(len).ok());
        if let Some(len) = content_length.filter(|&len| len > body_max_bytes) {
            return Err(ExchangeError::PullBodyTooLarge {
                len,
                limit: body_max_bytes,
            });
        }
        // Content-Length comes from the peer. We preallocate at most
        // `PULL_BODY_PREALLOC_BYTES`, as a peer could declare a body
        // just under `body_max_bytes` and then never send it.
        let mut buf = Vec::with_capacity(
            content_length.unwrap_or(0).min(PULL_BODY_PREALLOC_BYTES),
        );
        while let Some(frame) = timeout(body_idle_timeout, body.frame())
            .await
            .map_err(|_| {
            ExchangeError::PullBodyIdleTimeout(body_idle_timeout)
        })? {
            if let Ok(data) = frame?.into_data() {
                let len = buf.len().saturating_add(data.len());
                if len > body_max_bytes {
                    return Err(ExchangeError::PullBodyTooLarge {
                        len,
                        limit: body_max_bytes,
                    });
                }
                buf.extend_from_slice(&data);
            }
        }
        Ok(Bytes::from(buf))
    };
    timeout(total_timeout, fetch)
        .await
        .map_err(|_| ExchangeError::PullTotalTimeout(total_timeout))?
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

fn send_update(
    ctx: &SmContext,
    config: Config,
    update: v3::Update,
    peer: &PeerIdentity,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    ctx.stats.updates_sent.fetch_add(1, Ordering::Relaxed);
    match peer.version {
        Version::V2 => {
            send_update_v2(ctx, config, update.into(), peer.addr, rt, log)
        }
        Version::V3 => send_update_v3(ctx, config, update, peer.addr, rt, log),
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
        default_request_body_max_bytes: 1024 * 1024, // 1 MiB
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
            ctx.config.if_name,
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

#[cfg(test)]
mod tests {
    use super::{ExchangeError, PullLimits, fetch_pull_body};
    use http_body_util::Empty;
    use hyper::body::{Bytes, Incoming};
    use hyper_util::rt::TokioIo;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::time::{Instant, advance, sleep};

    const STALL_DURATION: Duration = Duration::from_secs(30);

    async fn pull_from<F>(
        server: impl FnOnce(DuplexStream) -> F,
    ) -> impl Future<Output = Result<hyper::Response<Incoming>, hyper::Error>>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let (client, srv) = duplex(64 * 1024);
        tokio::spawn(server(srv));
        let (mut send, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(client))
                .await
                .unwrap();
        tokio::spawn(conn);
        let req = hyper::Request::get("/")
            .body(Empty::<Bytes>::new())
            .unwrap();
        async move { send.send_request(req).await }
    }

    async fn read_request(sock: &mut DuplexStream) {
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await.unwrap();
    }

    async fn stalled_body(mut sock: DuplexStream) {
        read_request(&mut sock).await;
        sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1024\r\n\r\n")
            .await
            .unwrap();
        sock.write_all(&[b'{'; 512]).await.unwrap();
        sleep(STALL_DURATION).await;
    }

    #[tokio::test(start_paused = true)]
    async fn slow_response_times_out() {
        let resp = pull_from(|mut sock| async move {
            read_request(&mut sock).await;
            sleep(STALL_DURATION).await;
        })
        .await;
        let err = fetch_pull_body(resp, PullLimits::default())
            .await
            .unwrap_err();
        assert!(matches!(err, ExchangeError::PullHeaderTimeout(_)), "{err}");
    }

    #[tokio::test(start_paused = true)]
    async fn pull_body_progress_resets_idle_timeout() {
        const CHUNKS: usize = 15;
        const CHUNK: &[u8] = b"0123456789";
        const IDLE: Duration = Duration::from_secs(1);

        let resp = pull_from(|mut sock| async move {
            read_request(&mut sock).await;
            let len = CHUNKS * CHUNK.len();
            sock.write_all(
                format!("HTTP/1.1 200 OK\r\ncontent-length: {len}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            for _ in 0..CHUNKS {
                sleep(Duration::from_millis(100)).await;
                sock.write_all(CHUNK).await.unwrap();
            }
        })
        .await;
        let limits = PullLimits {
            body_idle_timeout: IDLE,
            ..PullLimits::default()
        };
        let started = Instant::now();
        let body = fetch_pull_body(resp, limits).await.unwrap();
        assert_eq!(body.len(), CHUNKS * CHUNK.len());
        assert!(started.elapsed() > IDLE);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_pull_hits_deadline() {
        let limits = PullLimits::default();
        let header_delay = limits.header_timeout / 2;
        let total = limits.total_timeout;
        let resp = pull_from(move |mut sock| async move {
            read_request(&mut sock).await;
            advance(header_delay).await;
            sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n")
                .await
                .unwrap();
            sleep(total / 2).await;
            sock.write_all(b"x").await.unwrap();
            sleep(STALL_DURATION).await;
        })
        .await;
        let started = Instant::now();
        let err = fetch_pull_body(resp, limits).await.unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            matches!(err, ExchangeError::PullTotalTimeout(t) if t == total)
        );
        assert!(
            (total..total + header_delay).contains(&elapsed),
            "{elapsed:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_pull_body_times_out() {
        let resp = pull_from(stalled_body).await;
        let err = fetch_pull_body(resp, PullLimits::default())
            .await
            .unwrap_err();
        assert!(
            matches!(err, ExchangeError::PullBodyIdleTimeout(_)),
            "{err}"
        );
    }

    async fn declared_body(mut sock: DuplexStream, content_length: String) {
        read_request(&mut sock).await;
        let hdr = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {content_length}\r\n\r\n"
        );
        sock.write_all(hdr.as_bytes()).await.unwrap();
        sleep(STALL_DURATION).await;
    }

    async fn chunked_body(mut sock: DuplexStream, len: usize) {
        read_request(&mut sock).await;
        sock.write_all(
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n",
        )
        .await
        .unwrap();
        for chunk in vec![b'{'; len].chunks(512) {
            let size = format!("{:x}\r\n", chunk.len());
            if sock.write_all(size.as_bytes()).await.is_err()
                || sock.write_all(chunk).await.is_err()
                || sock.write_all(b"\r\n").await.is_err()
            {
                return;
            }
        }
        let _ = sock.write_all(b"0\r\n\r\n").await;
    }

    #[tokio::test(start_paused = true)]
    async fn capped_pull_body_within_limit_succeeds() {
        const LIMIT: usize = 1024;
        const LEN: usize = LIMIT / 2;

        let resp = pull_from(|mut sock| async move {
            read_request(&mut sock).await;
            let hdr =
                format!("HTTP/1.1 200 OK\r\ncontent-length: {LEN}\r\n\r\n");
            sock.write_all(hdr.as_bytes()).await.unwrap();
            sock.write_all(&[b'{'; LEN]).await.unwrap();
        })
        .await;
        let limits = PullLimits {
            body_max_bytes: LIMIT,
            ..PullLimits::default()
        };
        let body = fetch_pull_body(resp, limits).await.unwrap();
        assert_eq!(body.len(), LEN);
    }

    const OVERSIZED_LIMIT: usize = 1024;
    const OVERSIZED_LEN: usize = 4 * OVERSIZED_LIMIT;

    async fn assert_too_large(
        resp: impl Future<Output = Result<hyper::Response<Incoming>, hyper::Error>>,
    ) {
        let limits = PullLimits {
            body_max_bytes: OVERSIZED_LIMIT,
            ..PullLimits::default()
        };
        let err = fetch_pull_body(resp, limits).await.unwrap_err();
        assert!(
            matches!(
                err,
                ExchangeError::PullBodyTooLarge {
                    limit: OVERSIZED_LIMIT,
                    ..
                }
            ),
            "{err}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn oversized_declared_pull_body_fails() {
        let resp =
            pull_from(|sock| declared_body(sock, OVERSIZED_LEN.to_string()))
                .await;
        assert_too_large(resp).await;
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_oversized_content_length_fails() {
        let resp = pull_from(|sock| {
            declared_body(sock, format!("{OVERSIZED_LEN}, {OVERSIZED_LEN}"))
        })
        .await;
        assert_too_large(resp).await;
    }

    #[tokio::test(start_paused = true)]
    async fn oversized_chunked_pull_body_fails() {
        let resp = pull_from(|sock| chunked_body(sock, OVERSIZED_LEN)).await;
        assert_too_large(resp).await;
    }
}
