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
use hyper::body::{Bytes, Incoming};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use slog::{Logger, o};
use std::collections::HashSet;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::Ordering;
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
    let body = do_pull_common(uri, body_max_bytes, cancel_rx, rt)?;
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
    let body = do_pull_common(uri, None, cancel_rx, rt)?;
    Ok(serde_json::from_slice(&body)?)
}

/// Fetch a pull response from `uri`.
fn do_pull_common(
    uri: String,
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

    // TODO: Add a counter for pull failures.
    //
    // Note that this will require not using ? or moving the entire clause
    // into a separate function and then checking for an error return. See
    // https://github.com/oxidecomputer/maghemite/issues/1045
    rt.block_on(fetch_pull_body(
        client.request(req),
        PULL_HDR_TIMEOUT,
        PULL_BODY_IDLE_TIMEOUT,
        body_max_bytes,
        cancel_rx.clone(),
    ))
}

/// Read a pull response's headers and body.
///
/// `header_timeout` covers the request through header reception, with each
/// wait for a body frame getting a fresh `body_idle_timeout`. There's no
/// deadline for the whole body. Reading it can take longer than
/// `body_idle_timeout` if each frame arrives before its timer expires.
/// A `true` on `cancel_rx` ends the fetch during either wait period.
///
/// `body_max_bytes` bounds the buffered body and `None` leaves it unbounded.
async fn fetch_pull_body<E>(
    resp: impl Future<Output = Result<hyper::Response<Incoming>, E>>,
    header_timeout: Duration,
    body_idle_timeout: Duration,
    body_max_bytes: Option<usize>,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<Bytes, ExchangeError>
where
    ExchangeError: From<E>,
{
    let max = body_max_bytes.unwrap_or(usize::MAX);
    let fetch = async {
        let resp = timeout(header_timeout, resp)
            .await
            .map_err(|_| ExchangeError::PullHeaderTimeout(header_timeout))??;
        if !resp.status().is_success() {
            return Err(ExchangeError::Http(resp.status()));
        }
        let content_length = resp
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok());
        if let Some(len) = content_length.filter(|&len| len > max) {
            return Err(ExchangeError::PullBodyTooLarge { len, limit: max });
        }
        let mut body = resp.into_body();
        // Only preallocate when the caller sets a cap; otherwise, the peer's
        // Content-Length would size the allocation.
        let mut buf = match (content_length, body_max_bytes) {
            (Some(len), Some(_)) => Vec::with_capacity(len),
            _ => Vec::new(),
        };
        while let Some(frame) = timeout(body_idle_timeout, body.frame())
            .await
            .map_err(|_| {
            ExchangeError::PullBodyStalled(body_idle_timeout)
        })? {
            if let Ok(data) = frame?.into_data() {
                let len = buf.len().saturating_add(data.len());
                if len > max {
                    return Err(ExchangeError::PullBodyTooLarge {
                        len,
                        limit: max,
                    });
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
}

/// Stop signal for a session's pulls.
///
/// The initial-pull thread checks it before retrying, and setting it
/// interrupts an HTTP fetch in progress on that thread.
#[derive(Clone)]
pub(crate) struct PullStop(watch::Sender<bool>);

impl PullStop {
    pub(crate) fn new() -> Self {
        Self(watch::Sender::new(false))
    }

    pub(crate) fn is_set(&self) -> bool {
        *self.0.borrow()
    }

    pub(crate) fn set(&self) {
        self.0.send_replace(true);
    }

    fn cancel_rx(&self) -> watch::Receiver<bool> {
        self.0.subscribe()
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

    let update = v3::Update::announce(pr);

    // The initial pull can import routes after expiry begins.
    // `expire_peer` joins that pull's thread before removing the peer's routes.
    // Sync runs on the state machine thread, so it can't overlap expiry.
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
    use super::{ExchangeError, fetch_pull_body};
    use crate::defaults::{PULL_BODY_IDLE_TIMEOUT, PULL_HDR_TIMEOUT};
    use http_body_util::Empty;
    use hyper::body::{Bytes, Incoming};
    use hyper_util::rt::TokioIo;
    use std::future::ready;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::sync::watch;
    use tokio::time::{Instant, sleep, timeout};

    const STALL_DURATION: Duration = Duration::from_secs(30);
    const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
    const _: () = assert!(
        STALL_DURATION.as_millis() > CLIENT_TIMEOUT.as_millis()
            && STALL_DURATION.as_millis() > PULL_BODY_IDLE_TIMEOUT.as_millis()
    );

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
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let e = fetch_pull_body(
            resp,
            Duration::from_millis(50),
            PULL_BODY_IDLE_TIMEOUT,
            None,
            cancel_rx,
        )
        .await
        .unwrap_err();
        assert!(matches!(e, ExchangeError::PullHeaderTimeout(_)), "{e}");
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
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let started = Instant::now();
        let body =
            fetch_pull_body(resp, PULL_HDR_TIMEOUT, IDLE, None, cancel_rx)
                .await
                .unwrap();
        assert_eq!(body.len(), CHUNKS * CHUNK.len());
        assert!(started.elapsed() > IDLE);
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_interrupts_pull() {
        let request = pull_from(stalled_body).await;
        let response = timeout(PULL_HDR_TIMEOUT, request)
            .await
            .expect("response headers timed out")
            .unwrap();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let pull = fetch_pull_body(
            ready(Ok::<_, hyper::Error>(response)),
            PULL_HDR_TIMEOUT,
            PULL_BODY_IDLE_TIMEOUT,
            None,
            cancel_rx,
        );
        tokio::pin!(pull);
        tokio::select! {
            biased;
            result = &mut pull => {
                panic!("pull completed before cancellation: {result:?}");
            }
            _ = ready(()) => {}
        }

        let started = Instant::now();
        cancel_tx.send_replace(true);
        let e = pull.await.unwrap_err();
        assert!(matches!(e, ExchangeError::PullCancelled), "{e}");
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_pull_body_times_out() {
        let resp = pull_from(stalled_body).await;
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let e = fetch_pull_body(
            resp,
            CLIENT_TIMEOUT,
            Duration::from_millis(200),
            None,
            cancel_rx,
        )
        .await
        .unwrap_err();
        assert!(matches!(e, ExchangeError::PullBodyStalled(_)), "{e}");
    }

    async fn oversized_body(
        mut sock: DuplexStream,
        len: usize,
        content_length: bool,
    ) {
        read_request(&mut sock).await;
        let body = vec![b'{'; len];
        if content_length {
            let hdr =
                format!("HTTP/1.1 200 OK\r\ncontent-length: {len}\r\n\r\n");
            sock.write_all(hdr.as_bytes()).await.unwrap();
            sleep(STALL_DURATION).await;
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
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let body = fetch_pull_body(
            resp,
            CLIENT_TIMEOUT,
            CLIENT_TIMEOUT,
            Some(LIMIT),
            cancel_rx,
        )
        .await
        .unwrap();
        assert_eq!(body.len(), LEN);
    }

    #[tokio::test(start_paused = true)]
    async fn oversized_pull_body_fails() {
        const LIMIT: usize = 1024;

        for content_length in [true, false] {
            let resp = pull_from(|sock| {
                oversized_body(sock, 4 * LIMIT, content_length)
            })
            .await;
            let (_cancel_tx, cancel_rx) = watch::channel(false);
            let e = fetch_pull_body(
                resp,
                CLIENT_TIMEOUT,
                CLIENT_TIMEOUT,
                Some(LIMIT),
                cancel_rx,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(
                    e,
                    ExchangeError::PullBodyTooLarge { limit: LIMIT, .. }
                ),
                "content_length={content_length}: {e}"
            );
        }
    }
}
