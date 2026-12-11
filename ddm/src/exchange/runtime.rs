// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Runtime helpers for the ddm prefix exchange protocol: HTTP push/pull
//! initiators and dropshot endpoint handlers, and the plumbing that drains
//! received updates into the local DB, where the reconcilers pick them up
//! and converge the forwarding platform. illumos-only.

use super::ExchangeError;
use crate::db::Route;
use crate::defaults::{PULL_BODY_IDLE_TIMEOUT, PULL_HDR_TIMEOUT};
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
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use slog::{Logger, o};
use std::collections::HashSet;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::sync::watch;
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
    body_max_bytes: Option<usize>,
    cancel_rx: &watch::Receiver<bool>,
    rt: &Arc<tokio::runtime::Handle>,
) -> Result<v3::PullResponse, ExchangeError> {
    let uri = format!(
        "http://[{}%{}]:{}/v3/pull",
        addr, ctx.config.if_index, ctx.config.exchange_port,
    );
    let body = do_pull_common(
        uri,
        PULL_HDR_TIMEOUT,
        PULL_BODY_IDLE_TIMEOUT,
        body_max_bytes,
        cancel_rx,
        rt,
    )?;
    Ok(serde_json::from_slice(&body)?)
}

pub(crate) fn do_pull_v2(
    ctx: &SmContext,
    addr: Ipv6Addr,
    cancel_rx: &watch::Receiver<bool>,
    rt: &Arc<tokio::runtime::Handle>,
) -> Result<v2::PullResponse, ExchangeError> {
    let uri = format!(
        "http://[{}%{}]:{}/v2/pull",
        addr, ctx.config.if_index, ctx.config.exchange_port,
    );
    let body = do_pull_common(
        uri,
        PULL_HDR_TIMEOUT,
        PULL_BODY_IDLE_TIMEOUT,
        None,
        cancel_rx,
        rt,
    )?;
    Ok(serde_json::from_slice(&body)?)
}

/// Fetch a pull response from `uri`.
///
/// `header_timeout` covers the request through header reception, and each
/// body frame gets a fresh `body_idle_timeout`. There's no deadline on the
/// whole body, so a large response that keeps arriving completes; a peer that
/// sends a frame just inside the idle timeout can hold the fetch for as long
/// as it keeps that up. Sending `true` on `cancel_rx` ends the fetch during
/// either wait. `body_max_bytes` bounds the buffered body; `None` leaves it
/// unbounded.
fn do_pull_common(
    uri: String,
    header_timeout: Duration,
    body_idle_timeout: Duration,
    body_max_bytes: Option<usize>,
    cancel_rx: &watch::Receiver<bool>,
    rt: &Arc<tokio::runtime::Handle>,
) -> Result<Bytes, ExchangeError> {
    let client = Client::builder(TokioExecutor::new()).build_http();

    let req = hyper::Request::builder()
        .method(hyper::Method::GET)
        .uri(&uri)
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();

    let resp = client.request(req);
    let mut cancel_rx = cancel_rx.clone();

    // TODO: Add a counter for pull failures.
    //
    // Note that this will require not using ? or moving the entire clause
    // into a separate function and then checking for an error return. See
    // https://github.com/oxidecomputer/maghemite/issues/1045
    rt.block_on(async move {
        let fetch = async {
            let resp =
                timeout(header_timeout, resp).await.map_err(|_| {
                    ExchangeError::PullHeaderTimeout(header_timeout)
                })??;
            if !resp.status().is_success() {
                return Err(ExchangeError::Http(resp.status()));
            }
            let max = body_max_bytes.unwrap_or(usize::MAX);
            let content_length = resp
                .headers()
                .get(hyper::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<usize>().ok());
            if content_length.is_some_and(|len| len > max) {
                return Err(ExchangeError::PullBodyTooLarge(max));
            }
            let mut body = resp.into_body();
            let mut buf = Vec::new();
            while let Some(frame) =
                timeout(body_idle_timeout, body.frame()).await.map_err(
                    |_| ExchangeError::PullBodyStalled(body_idle_timeout),
                )?
            {
                if let Ok(data) = frame?.into_data() {
                    if buf.len().saturating_add(data.len()) > max {
                        return Err(ExchangeError::PullBodyTooLarge(max));
                    }
                    buf.extend_from_slice(&data);
                }
            }
            Ok(Bytes::from(buf))
        };
        tokio::select! {
            res = fetch => res,
            Ok(_) = cancel_rx.wait_for(|&c| c) => {
                Err(ExchangeError::PullCancelled)
            }
        }
    })
}

/// Stop and cancel signals for a session's pulls.
///
/// `stop` is checked before importing a pull's routes and before retrying the
/// initial pull. Setting it also fires off `cancel_tx`, which interrupts an
/// HTTP fetch in progress on the initial-pull thread.
#[derive(Clone)]
pub(crate) struct PullStop {
    stop: Arc<AtomicBool>,
    cancel_tx: Arc<watch::Sender<bool>>,
}

impl PullStop {
    pub(crate) fn new() -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(false)),
            cancel_tx: Arc::new(watch::channel(false).0),
        }
    }

    pub(crate) fn is_set(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    pub(crate) fn set(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.cancel_tx.send_replace(true);
    }

    fn cancel_rx(&self) -> watch::Receiver<bool> {
        self.cancel_tx.subscribe()
    }
}

pub(crate) fn pull(
    ctx: &SmContext,
    peer: &PeerIdentity,
    rt: Arc<tokio::runtime::Handle>,
    stop: &PullStop,
) -> Result<(), ExchangeError> {
    let cancel_rx = stop.cancel_rx();
    let pr: v3::PullResponse = match peer.version {
        Version::V2 => do_pull_v2(ctx, peer.addr, &cancel_rx, &rt)?.into(),
        Version::V3 => do_pull(ctx, peer.addr, None, &cancel_rx, &rt)?,
    };

    if stop.is_set() {
        return Ok(());
    }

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
    log: Logger,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let context = Arc::new(Mutex::new(ExchangeHandlerContext {
        ctx: ctx.clone(),
        peer,
    }));

    let sa = SocketAddrV6::new(addr, ctx.config.exchange_port, 0, 0);

    let config = ConfigDropshot {
        bind_address: sa.into(),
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

    if let Some(underlay_update) = &update.underlay {
        handle_underlay_update(underlay_update, ctx, peer);
    }

    if let Some(tunnel_update) = &update.tunnel {
        handle_tunnel_update(tunnel_update, ctx, peer);
    }

    // distribute updates, unless there is nothing to distribute

    if ctx.config.kind == RouterKind::Transit
        && let Err(e) = ctx
            .tx
            .send(Event::Peer(PeerEvent::Redistribute(update.clone())))
    {
        wrn!(
            ctx.log,
            ctx.config.if_name,
            "failed to send update to SM: {e:?}"
        );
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

#[cfg(test)]
mod tests {
    use super::{ExchangeError, do_pull_common};
    use crate::defaults::{PULL_BODY_IDLE_TIMEOUT, PULL_HDR_TIMEOUT};
    use ddm_protocol::v3;
    use dropshot::test_util::TestContext;
    use dropshot::{
        ApiDescription, ConfigDropshot, HttpError, HttpResponseOk,
        RequestContext, endpoint,
    };
    use slog::{Discard, Logger, o};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::runtime::Runtime;
    use tokio::sync::watch;

    #[endpoint { method = GET, path = "/slow" }]
    async fn pull_slow(
        _ctx: RequestContext<()>,
    ) -> Result<HttpResponseOk<v3::PullResponse>, HttpError> {
        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok(HttpResponseOk(v3::PullResponse::default()))
    }

    #[test]
    fn slow_response_times_out() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();

        let mut api = ApiDescription::new();
        api.register(pull_slow).unwrap();

        let log = Logger::root(Discard, o!());
        let server =
            TestContext::new(api, (), &ConfigDropshot::default(), None, log);
        let uri = format!("http://{}/slow", server.server.local_addr());
        let hdl = Arc::new(rt.handle().clone());
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let res = do_pull_common(
            uri,
            Duration::from_millis(50),
            PULL_BODY_IDLE_TIMEOUT,
            None,
            &cancel_rx,
            &hdl,
        );
        rt.block_on(server.teardown());
        let e = res.unwrap_err();
        assert!(matches!(e, ExchangeError::PullHeaderTimeout(_)), "{e}");
    }

    fn stalled_body_server(rt: &Runtime) -> String {
        let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let uri = format!("http://{}/", listener.local_addr().unwrap());
        rt.spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await.unwrap();
            sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1024\r\n\r\n")
                .await
                .unwrap();
            sock.write_all(&[b'{'; 512]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        uri
    }

    #[test]
    fn pull_body_progress_resets_idle_timeout() {
        const CHUNKS: usize = 15;
        const CHUNK: &[u8] = b"0123456789";

        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let uri = format!("http://{}/", listener.local_addr().unwrap());
        rt.spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await.unwrap();
            let len = CHUNKS * CHUNK.len();
            sock.write_all(
                format!("HTTP/1.1 200 OK\r\ncontent-length: {len}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            for _ in 0..CHUNKS {
                tokio::time::sleep(Duration::from_millis(100)).await;
                sock.write_all(CHUNK).await.unwrap();
            }
        });

        let hdl = Arc::new(rt.handle().clone());
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let body = do_pull_common(
            uri,
            PULL_HDR_TIMEOUT,
            Duration::from_secs(1),
            None,
            &cancel_rx,
            &hdl,
        )
        .unwrap();
        assert_eq!(body.len(), CHUNKS * CHUNK.len());
    }

    #[test]
    fn cancel_interrupts_pull() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let uri = stalled_body_server(&rt);

        let hdl = Arc::new(rt.handle().clone());
        let (cancel_tx, cancel_rx) = watch::channel(false);
        rt.spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel_tx.send_replace(true);
        });

        let started = Instant::now();
        let e = do_pull_common(
            uri,
            Duration::from_secs(10),
            Duration::from_secs(10),
            None,
            &cancel_rx,
            &hdl,
        )
        .unwrap_err();
        assert!(matches!(e, ExchangeError::PullCancelled), "{e}");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn stalled_pull_body_times_out() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let uri = stalled_body_server(&rt);

        let hdl = Arc::new(rt.handle().clone());
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let e = do_pull_common(
            uri,
            Duration::from_secs(10),
            Duration::from_millis(200),
            None,
            &cancel_rx,
            &hdl,
        )
        .unwrap_err();
        assert!(matches!(e, ExchangeError::PullBodyStalled(_)), "{e}");
    }

    fn body_server(rt: &Runtime, len: usize, content_length: bool) -> String {
        let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let uri = format!("http://{}/", listener.local_addr().unwrap());
        rt.spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = vec![b'{'; len];
            if content_length {
                let hdr =
                    format!("HTTP/1.1 200 OK\r\ncontent-length: {len}\r\n\r\n");
                sock.write_all(hdr.as_bytes()).await.unwrap();
                let _ = sock.write_all(&body).await;
            } else {
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n",
                )
                .await
                .unwrap();
                for chunk in body.chunks(512) {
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
        });
        uri
    }

    #[test]
    fn oversized_pull_body_fails() {
        const LIMIT: usize = 1024;

        for content_length in [true, false] {
            let rt = Runtime::new().unwrap();
            let _guard = rt.enter();
            let uri = body_server(&rt, 4 * LIMIT, content_length);

            let hdl = Arc::new(rt.handle().clone());
            let (_cancel_tx, cancel_rx) = watch::channel(false);
            let e = do_pull_common(
                uri,
                Duration::from_secs(10),
                Duration::from_secs(10),
                Some(LIMIT),
                &cancel_rx,
                &hdl,
            )
            .unwrap_err();
            assert!(
                matches!(e, ExchangeError::PullBodyTooLarge(LIMIT)),
                "content_length={content_length}: {e}"
            );
        }
    }
}
