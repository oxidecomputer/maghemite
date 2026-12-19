// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use crate::db::Db;
use crate::defaults::{
    DISCOVERY_READ_TIMEOUT, EXCHANGE_EVENT_TIMEOUT,
    EXCHANGE_INITIAL_PULL_ATTEMPTS, EXCHANGE_INITIAL_PULL_INTERVAL,
    EXCHANGE_PERIODIC_PULL_INTERVAL, EXCHANGE_TCP_PORT, EXCHANGE_TIMEOUT,
    EXPIRE_THRESHOLD, IP_ADDR_WAIT, SOLICIT_INTERVAL,
};
use crate::oxstats::StatsServer;
use crate::sm::{
    AdminEvent, Event, Interface, InterfaceState, PrefixSet, SessionStats,
    SmContext, StateMachine,
};
use ddm_api::DdmAdminApi;
use ddm_api::ddm_admin_api_mod;
use ddm_api_types::admin::{
    EnableStatsRequest, ExpirePathParams, PrefixMap, StatsProducer,
};
use ddm_api_types::db::{MulticastRoute, PeerInfo, RouterKind, TunnelRoute};
use ddm_api_types::exchange::PathVector;
use ddm_api_types::external_peers::ExternalPeers;
use ddm_api_types::net::{MulticastDestination, TunnelOrigin};
use ddm_api_types_versions::v4;
use dropshot::ApiDescription;
use dropshot::ApiDescriptionBuildErrors;
use dropshot::ClientErrorStatusCode;
use dropshot::ClientSpecifiesVersionInHeader;
use dropshot::ConfigLogging;
use dropshot::ConfigLoggingLevel;
use dropshot::HttpError;
use dropshot::HttpResponseOk;
use dropshot::HttpResponseUpdatedNoContent;
use dropshot::Path;
use dropshot::RequestContext;
use dropshot::TypedBody;
use dropshot::VersionPolicy;
use iddqd::IdOrdMap;
use mg_common::api_server::ApiServerParams;
use mg_common::lock;
use oxnet::Ipv6Net;
use slog::{Logger, error, info, o, warn};
use slog_error_chain::InlineErrorChain;
use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SendError, Sender, channel};
use std::time::Duration;
use uuid::Uuid;

pub const DDM_STATS_PORT: u16 = 8001;

const UNIT_API_SERVER: &str = "api_server";

#[derive(Default)]
pub struct RouterStats {
    pub originated_underlay_prefixes: AtomicU64,
    pub originated_tunnel_endpoints: AtomicU64,
}

#[derive(Clone)]
pub struct ApiHandlerContext {
    pub db: Db,
    pub stats: Arc<RouterStats>,
    pub peers: IdOrdMap<SmContext>,
    pub stats_handler: Arc<Mutex<Option<StatsServer>>>,
    pub tunables: Tunables,
    pub router_kind: RouterKind,
    pub rack_id: Option<Uuid>,
    pub sled_id: Option<Uuid>,
    pub router_id: String,
    pub log: Logger,
}

impl ApiHandlerContext {
    pub fn event_channels(&self) -> impl Iterator<Item = &Sender<Event>> {
        self.peers.iter().map(|x| &x.tx)
    }

    /// Reject the request unless this router is of kind `kind`.
    fn require_router_kind(&self, kind: RouterKind) -> Result<(), AdminError> {
        if self.router_kind != kind {
            return Err(AdminError::UnsupportedRouterKind(kind));
        }
        Ok(())
    }
}

/// Errors returned by admin API handlers.
#[derive(Debug, thiserror::Error)]
enum AdminError {
    #[error("only supported for {0} routers")]
    UnsupportedRouterKind(RouterKind),

    #[error("address object {0} is in use by a non-external peer")]
    AddressObjectInUse(String),

    #[error("stats are not enabled")]
    StatsDisabled,

    #[error("admin event send: sending on a closed channel")]
    EventSend,

    #[error("failed to start stats server")]
    StatsServer(#[source] anyhow::Error),
}

// `SendError` only carries the unsent event back to the caller; the error
// itself always means the receiver hung up.
impl From<SendError<Event>> for AdminError {
    fn from(_: SendError<Event>) -> Self {
        Self::EventSend
    }
}

impl From<AdminError> for HttpError {
    fn from(e: AdminError) -> Self {
        let msg = InlineErrorChain::new(&e).to_string();
        match e {
            AdminError::UnsupportedRouterKind(_)
            | AdminError::AddressObjectInUse(_) => {
                Self::for_bad_request(None, msg)
            }
            AdminError::StatsDisabled => {
                // Unlike for_not_found, this sends the message to the
                // client, so it learns why nothing was found.
                Self::for_client_error(
                    None,
                    ClientErrorStatusCode::NOT_FOUND,
                    msg,
                )
            }
            AdminError::EventSend | AdminError::StatsServer(_) => {
                Self::for_internal_error(msg)
            }
        }
    }
}

#[derive(Clone)]
pub struct Tunables {
    pub solicit_interval: Duration,
    pub expire_threshold: Duration,
    pub discovery_read_timeout: Duration,
    pub ip_addr_wait: Duration,
    pub exchange_timeout: Duration,
    pub exchange_initial_pull_interval: Duration,
    pub exchange_initial_pull_attempts: u32,
    pub exchange_periodic_pull_interval: Duration,
    pub exchange_event_timeout: Duration,
    pub exchange_tcp_port: u16,
}

impl Default for Tunables {
    fn default() -> Self {
        Self {
            solicit_interval: SOLICIT_INTERVAL,
            expire_threshold: EXPIRE_THRESHOLD,
            discovery_read_timeout: DISCOVERY_READ_TIMEOUT,
            ip_addr_wait: IP_ADDR_WAIT,
            exchange_timeout: EXCHANGE_TIMEOUT,
            exchange_initial_pull_interval: EXCHANGE_INITIAL_PULL_INTERVAL,
            exchange_initial_pull_attempts: EXCHANGE_INITIAL_PULL_ATTEMPTS,
            exchange_periodic_pull_interval: EXCHANGE_PERIODIC_PULL_INTERVAL,
            exchange_event_timeout: EXCHANGE_EVENT_TIMEOUT,
            exchange_tcp_port: EXCHANGE_TCP_PORT,
        }
    }
}

pub fn api_server_params(
    context: Arc<Mutex<ApiHandlerContext>>,
) -> Result<ApiServerParams<Arc<Mutex<ApiHandlerContext>>>, String> {
    // TODO(#740): unify dropshot logger level handling with `mgd`, which
    // runs its dropshot logger at the parent log level.
    let log = ConfigLogging::StderrTerminal {
        level: ConfigLoggingLevel::Error,
    }
    .to_logger("admin")
    .map_err(|e| e.to_string())?
    .new(o!(
        "component" => crate::COMPONENT_DDM,
        "module" => crate::MOD_ADMIN,
        "unit" => UNIT_API_SERVER,
    ));

    Ok(ApiServerParams {
        api: admin_api,
        version_policy: admin_version_policy,
        context,
        request_body_max_bytes: 1024 * 1024 * 1024,
        log,
    })
}

fn admin_api() -> Result<ApiDescription<Arc<Mutex<ApiHandlerContext>>>, String>
{
    api_description().map_err(|e| e.to_string())
}

fn admin_version_policy() -> VersionPolicy {
    VersionPolicy::Dynamic(Box::new(
        ClientSpecifiesVersionInHeader::new(
            omicron_common::api::VERSION_HEADER,
            ddm_api::latest_version(),
        )
        // Reject requests for versions older than the oldest one that
        // this server still supports.
        .min_version(ddm_api::oldest_version()),
    ))
}

pub enum DdmAdminApiImpl {}

impl DdmAdminApi for DdmAdminApiImpl {
    type Context = Arc<Mutex<ApiHandlerContext>>;

    async fn get_peers(
        ctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<HashMap<String, PeerInfo>>, HttpError> {
        let ctx = lock!(ctx.context());
        Ok(HttpResponseOk(
            ctx.peers
                .iter()
                .map(|sm| {
                    (
                        sm.config.aobj_name.clone(),
                        sm.iface.snapshot().peer_info(),
                    )
                })
                .collect(),
        ))
    }

    async fn get_peers_v4(
        ctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<HashMap<u32, v4::db::PeerInfo>>, HttpError> {
        let ctx = lock!(ctx.context());
        let mut result = HashMap::new();
        for sm in ctx.peers.iter() {
            let iface = sm.iface.snapshot();
            let Some(peer) = iface.peer() else {
                continue;
            };
            let elapsed = iface.last_fsm_state_change.elapsed();
            result.insert(
                iface.if_index,
                v4::db::PeerInfo {
                    status: v4::db::PeerStatus::Exchange(elapsed),
                    addr: peer.addr,
                    host: peer.hostname.clone(),
                    kind: peer.kind,
                },
            );
        }
        Ok(HttpResponseOk(result))
    }

    async fn expire_peer(
        ctx: RequestContext<Self::Context>,
        params: Path<ExpirePathParams>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let addr = params.into_inner().addr;
        let ctx = lock!(ctx.context());

        for e in ctx.event_channels() {
            e.send(Event::Admin(AdminEvent::Expire(addr)))
                .map_err(AdminError::from)?;
        }

        Ok(HttpResponseUpdatedNoContent())
    }

    async fn get_originated(
        ctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<HashSet<Ipv6Net>>, HttpError> {
        let ctx = lock!(ctx.context());
        Ok(HttpResponseOk(ctx.db.originated()))
    }

    async fn get_originated_tunnel_endpoints(
        ctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<HashSet<TunnelOrigin>>, HttpError> {
        let ctx = lock!(ctx.context());
        Ok(HttpResponseOk(ctx.db.originated_tunnel()))
    }

    async fn get_prefixes(
        ctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<PrefixMap>, HttpError> {
        let ctx = lock!(ctx.context());
        let imported = ctx.db.imported();

        let mut result = PrefixMap::default();

        for route in imported {
            if let Some(entry) = result.get_mut(&route.nexthop) {
                entry.insert(PathVector {
                    destination: route.destination,
                    path: route.path,
                });
            } else {
                let mut s = HashSet::new();
                s.insert(PathVector {
                    destination: route.destination,
                    path: route.path,
                });
                result.insert(route.nexthop, s);
            }
        }

        Ok(HttpResponseOk(result))
    }

    async fn get_tunnel_endpoints(
        ctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<HashSet<TunnelRoute>>, HttpError> {
        let ctx = lock!(ctx.context());
        let imported = ctx.db.imported_tunnel();
        Ok(HttpResponseOk(imported))
    }

    async fn advertise_prefixes(
        ctx: RequestContext<Self::Context>,
        request: TypedBody<HashSet<Ipv6Net>>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let ctx = lock!(ctx.context());
        let prefixes = request.into_inner();
        ctx.db.originate(&prefixes);

        for e in ctx.event_channels() {
            e.send(Event::Admin(AdminEvent::Announce(PrefixSet::Underlay(
                prefixes.clone(),
            ))))
            .map_err(AdminError::from)?;
        }

        ctx.stats
            .originated_underlay_prefixes
            .store(ctx.db.originated_count() as u64, Ordering::Relaxed);

        Ok(HttpResponseUpdatedNoContent())
    }

    async fn advertise_tunnel_endpoints(
        ctx: RequestContext<Self::Context>,
        request: TypedBody<HashSet<TunnelOrigin>>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let ctx = lock!(ctx.context());
        ctx.require_router_kind(RouterKind::Transit)?;
        let endpoints = request.into_inner();
        slog::info!(ctx.log, "advertise tunnel: {:#?}", endpoints);
        ctx.db.originate_tunnel(&endpoints);

        for e in ctx.event_channels() {
            e.send(Event::Admin(AdminEvent::Announce(PrefixSet::Tunnel(
                endpoints.clone(),
            ))))
            .map_err(AdminError::from)?;
        }

        ctx.stats
            .originated_tunnel_endpoints
            .store(ctx.db.originated_tunnel_count() as u64, Ordering::Relaxed);
        Ok(HttpResponseUpdatedNoContent())
    }

    async fn withdraw_prefixes(
        ctx: RequestContext<Self::Context>,
        request: TypedBody<HashSet<Ipv6Net>>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let ctx = lock!(ctx.context());
        let prefixes = request.into_inner();
        ctx.db.withdraw(&prefixes);

        for e in ctx.event_channels() {
            e.send(Event::Admin(AdminEvent::Withdraw(PrefixSet::Underlay(
                prefixes.clone(),
            ))))
            .map_err(AdminError::from)?;
        }

        ctx.stats
            .originated_underlay_prefixes
            .store(ctx.db.originated_count() as u64, Ordering::Relaxed);

        Ok(HttpResponseUpdatedNoContent())
    }

    async fn withdraw_tunnel_endpoints(
        ctx: RequestContext<Self::Context>,
        request: TypedBody<HashSet<TunnelOrigin>>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let ctx = lock!(ctx.context());
        ctx.require_router_kind(RouterKind::Transit)?;
        let endpoints = request.into_inner();
        slog::info!(ctx.log, "withdraw tunnel: {:#?}", endpoints);
        ctx.db.withdraw_tunnel(&endpoints);

        for e in ctx.event_channels() {
            e.send(Event::Admin(AdminEvent::Withdraw(PrefixSet::Tunnel(
                endpoints.clone(),
            ))))
            .map_err(AdminError::from)?;
        }

        ctx.stats
            .originated_tunnel_endpoints
            .store(ctx.db.originated_tunnel_count() as u64, Ordering::Relaxed);

        Ok(HttpResponseUpdatedNoContent())
    }

    async fn get_originated_multicast_groups(
        ctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<HashSet<MulticastDestination>>, HttpError> {
        let ctx = lock!(ctx.context());
        Ok(HttpResponseOk(ctx.db.originated_mcast()))
    }

    async fn get_multicast_groups(
        ctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<HashSet<MulticastRoute>>, HttpError> {
        let ctx = lock!(ctx.context());
        Ok(HttpResponseOk(ctx.db.imported_mcast()))
    }

    async fn advertise_multicast_groups(
        ctx: RequestContext<Self::Context>,
        request: TypedBody<HashSet<MulticastDestination>>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let ctx = lock!(ctx.context());
        let groups = request.into_inner();
        slog::info!(ctx.log, "advertise multicast groups";
            "count" => groups.len());
        ctx.db.originate_mcast(&groups);

        for e in ctx.event_channels() {
            e.send(Event::Admin(AdminEvent::Announce(PrefixSet::Multicast(
                groups.clone(),
            ))))
            .map_err(AdminError::from)?;
        }

        Ok(HttpResponseUpdatedNoContent())
    }

    async fn withdraw_multicast_groups(
        ctx: RequestContext<Self::Context>,
        request: TypedBody<HashSet<MulticastDestination>>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let ctx = lock!(ctx.context());
        let groups = request.into_inner();
        slog::info!(ctx.log, "withdraw multicast groups";
            "count" => groups.len());
        ctx.db.withdraw_mcast(&groups);

        for e in ctx.event_channels() {
            e.send(Event::Admin(AdminEvent::Withdraw(PrefixSet::Multicast(
                groups.clone(),
            ))))
            .map_err(AdminError::from)?;
        }

        Ok(HttpResponseUpdatedNoContent())
    }

    async fn sync(
        ctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let ctx = lock!(ctx.context());

        for e in ctx.event_channels() {
            e.send(Event::Admin(AdminEvent::Sync))
                .map_err(AdminError::from)?;
        }

        Ok(HttpResponseUpdatedNoContent())
    }

    async fn enable_stats(
        ctx: RequestContext<Self::Context>,
        request: TypedBody<EnableStatsRequest>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let rq = request.into_inner();
        let (jh, log) = {
            let ctx = lock!(ctx.context());
            (ctx.stats_handler.clone(), ctx.log.clone())
        };

        let mut jh = lock!(jh);
        if jh.is_none() {
            let hostname = hostname::get()
                .expect("failed to get hostname")
                .to_string_lossy()
                .to_string();
            *jh = Some(
                crate::oxstats::start_server(
                    DDM_STATS_PORT,
                    ctx.context().clone(),
                    hostname,
                    rq.rack_id,
                    rq.sled_id,
                    log,
                )
                .map_err(AdminError::StatsServer)?,
            );
        }

        Ok(HttpResponseUpdatedNoContent())
    }

    async fn disable_stats(
        ctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let ctx = lock!(ctx.context());
        let mut jh = lock!(ctx.stats_handler);
        if let Some(ref h) = *jh {
            h.handle.abort();
        }
        *jh = None;

        Ok(HttpResponseUpdatedNoContent())
    }

    async fn get_stats_producer(
        ctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<StatsProducer>, HttpError> {
        let ctx = lock!(ctx.context());
        let server = lock!(ctx.stats_handler);
        let server = server.as_ref().ok_or(AdminError::StatsDisabled)?;
        Ok(HttpResponseOk(server.producer.clone()))
    }

    async fn set_external_peers(
        ctx: RequestContext<Self::Context>,
        request: TypedBody<ExternalPeers>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let mut ctx = lock!(ctx.context());
        ctx.require_router_kind(RouterKind::Transit)?;

        let rq = request.into_inner();

        // State machines are identified by address object name, so an
        // external peer must not reuse one belonging to a static peer.
        if let Some(aobj) = ctx
            .peers
            .iter()
            .filter(|p| !p.iface.snapshot().external)
            .map(|p| &p.config.aobj_name)
            .find(|aobj| rq.address_objects.contains(*aobj))
        {
            return Err(AdminError::AddressObjectInUse(aobj.clone()).into());
        }

        let current = ctx.db.get_external_peers();
        let to_create = rq.address_objects.difference(&current);
        let to_remove = current.difference(&rq.address_objects);

        info!(ctx.log, "peer change request";
            "requested" => ?rq.address_objects,
            "to_create" => ?to_create,
            "to_remove" => ?to_remove,
            "current" => ?current,
        );
        ctx.db.set_external_peers(rq.address_objects.clone());

        for addr_obj in to_create.into_iter() {
            if ctx.peers.get(addr_obj.as_str()).is_some() {
                // this should not be possible given we still hold the ctx lock
                error!(
                    ctx.log,
                    "BUG: state machine for address object {addr_obj} already exists"
                );
                continue;
            }

            let (tx, rx) = channel();

            let config = crate::sm::Config {
                solicit_interval: ctx.tunables.solicit_interval,
                expire_threshold: ctx.tunables.expire_threshold,
                discovery_read_timeout: ctx.tunables.discovery_read_timeout,
                ip_addr_wait: ctx.tunables.ip_addr_wait,
                exchange_timeout: ctx.tunables.exchange_timeout,
                exchange_initial_pull_interval: ctx
                    .tunables
                    .exchange_initial_pull_interval,
                exchange_initial_pull_attempts: ctx
                    .tunables
                    .exchange_initial_pull_attempts,
                exchange_periodic_pull_interval: ctx
                    .tunables
                    .exchange_periodic_pull_interval,
                exchange_event_timeout: ctx.tunables.exchange_event_timeout,
                exchange_port: ctx.tunables.exchange_tcp_port,
                aobj_name: addr_obj.clone(),
                if_name: String::default(), // initialized in state machine
                if_index: 0,                // initialized in state machine
                // External peers are only a thing for transit routers.
                kind: RouterKind::Transit,
                addr: Ipv6Addr::UNSPECIFIED,
                rack_id: ctx.rack_id,
                sled_id: ctx.sled_id,
            };
            let sm_ctx = SmContext {
                config,
                db: ctx.db.clone(),
                event_channels: ctx
                    .peers
                    .iter()
                    .map(|p| (p.config.aobj_name.clone(), p.tx.clone()))
                    .collect(),
                tx: tx.clone(),
                log: ctx.log.clone(),
                router_id: ctx.router_id.clone(),
                rt: Arc::new(tokio::runtime::Handle::current()),
                iface: Interface::new(InterfaceState::external()),
                stats: Arc::new(SessionStats::default()),
                discovery_stop: None,
                first_run: true,
                pending_update: ddm_protocol::v3::Update::default(),
            };
            let mut sm = StateMachine {
                ctx: sm_ctx.clone(),
                rx: Some(rx),
            };

            sm.run().unwrap();

            ctx.peers.insert_overwrite(sm_ctx);
        }

        for aobj in to_remove.into_iter() {
            let Some(p) = ctx
                .peers
                .get(aobj.as_str())
                .filter(|p| p.iface.snapshot().external)
            else {
                warn!(
                    ctx.log,
                    "failed to find external peer {aobj} during removal"
                );
                continue;
            };
            let _ = p.tx.send(Event::Admin(AdminEvent::Shutdown));
            info!(ctx.log, "removing external peer for address object {aobj}");
            ctx.peers.remove(aobj.as_str());
        }

        Ok(HttpResponseUpdatedNoContent())
    }

    async fn get_external_peers(
        ctx: RequestContext<Self::Context>,
    ) -> Result<HttpResponseOk<ExternalPeers>, HttpError> {
        let ctx = lock!(ctx.context());
        ctx.require_router_kind(RouterKind::Transit)?;

        Ok(HttpResponseOk(ExternalPeers {
            address_objects: ctx.db.get_external_peers(),
        }))
    }
}

pub fn api_description() -> Result<
    ApiDescription<Arc<Mutex<ApiHandlerContext>>>,
    ApiDescriptionBuildErrors,
> {
    ddm_admin_api_mod::api_description::<DdmAdminApiImpl>()
}
