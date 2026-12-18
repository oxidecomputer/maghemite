// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use anyhow::Context;
use camino::Utf8PathBuf;
use clap::{ArgGroup, Parser};
use ddm::admin::{ApiHandlerContext, RouterStats, Tunables};
use ddm::db::Db;
use ddm::defaults::{
    DISCOVERY_READ_TIMEOUT, EXCHANGE_EVENT_TIMEOUT,
    EXCHANGE_INITIAL_PULL_ATTEMPTS, EXCHANGE_INITIAL_PULL_INTERVAL,
    EXCHANGE_PERIODIC_PULL_INTERVAL, EXCHANGE_TCP_PORT, EXCHANGE_TIMEOUT,
    EXPIRE_THRESHOLD, IP_ADDR_WAIT, SOLICIT_INTERVAL, millis_u64,
};
#[cfg(all(feature = "backend", target_os = "illumos"))]
use ddm::reconciler::{ServerReconciler, TransitReconciler};
use ddm::sm::StateMachine;
#[cfg(all(feature = "backend", target_os = "illumos"))]
use ddm::sm::{Interface, InterfaceState, SmContext};
use ddm_api_types::DEFAULT_ADMIN_PORT;
use ddm_api_types::db::RouterKind;
use mg_common::api_server::{
    ApiServerSet, spawn_api_server_manager, write_port_file,
};
use mg_common::lock;
use mg_common::net::AddrObj;
use signal::handle_signals;
use slog::{Drain, Logger, error};
#[cfg(all(feature = "backend", target_os = "illumos"))]
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
#[cfg(all(feature = "backend", target_os = "illumos"))]
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

mod signal;
mod smf;

#[derive(Debug, Parser)]
#[command(version, about, long_about = None, styles = get_styles())]
#[command(group(
    ArgGroup::new("transit_backend")
        .args(["dendrite", "api_only"])
        .multiple(true)
))]
struct Arg {
    /// Address objects to route over.
    #[arg(short, long = "addr", name = "addr")]
    addresses: Vec<AddrObj>,

    /// How long to wait between solicitations (milliseconds).
    #[arg(long, default_value_t = millis_u64(SOLICIT_INTERVAL))]
    solicit_interval: u64,

    /// How long to wait without a solicitation response before expiring a peer
    /// (milliseconds).
    #[arg(long, default_value_t = millis_u64(EXPIRE_THRESHOLD))]
    expire_threshold: u64,

    /// How often to check for link failure while waiting for discovery messges
    /// (milliseconds).
    #[arg(long, default_value_t = millis_u64(DISCOVERY_READ_TIMEOUT))]
    discovery_read_timeout: u64,

    /// How long to wait between attempts to get an IP address for a specified
    /// address object (milliseconds).
    #[arg(long, default_value_t = millis_u64(IP_ADDR_WAIT))]
    ip_addr_wait: u64,

    /// How long to wait for a response to exchange messages (milliseconds).
    #[arg(long, default_value_t = millis_u64(EXCHANGE_TIMEOUT))]
    pub exchange_timeout: u64,

    /// How long to wait between pull attempts until a pull from a peer first
    /// succeeds (milliseconds).
    #[arg(long, default_value_t = millis_u64(EXCHANGE_INITIAL_PULL_INTERVAL))]
    pub exchange_initial_pull_interval: u64,

    /// How many consecutive pull attempts may fail before the first success
    /// before the peer is expired.
    #[arg(long, default_value_t = EXCHANGE_INITIAL_PULL_ATTEMPTS)]
    pub exchange_initial_pull_attempts: u32,

    /// How long to wait between pulls from a peer once a pull has succeeded
    /// (milliseconds).
    #[arg(long, default_value_t = millis_u64(EXCHANGE_PERIODIC_PULL_INTERVAL))]
    pub exchange_periodic_pull_interval: u64,

    /// How long to wait for an event before checking whether a pull from a
    /// peer is due (milliseconds).
    #[arg(long, default_value_t = millis_u64(EXCHANGE_EVENT_TIMEOUT))]
    pub exchange_event_timeout: u64,

    /// Address to listen on for the admin API.
    #[arg(long, default_value_t = Ipv6Addr::UNSPECIFIED.into())]
    admin_addr: IpAddr,

    /// Port to listen on for the admin API.
    #[arg(long, default_value_t = DEFAULT_ADMIN_PORT)]
    admin_port: u16,

    /// Kind of router to run. A transit router requires a backend: either
    /// --dendrite or --api-only.
    #[arg(
        long,
        default_value_t = RouterKind::Server,
        requires_if("transit", "transit_backend")
    )]
    kind: RouterKind,

    /// The tcp port to listen on for exchange messages.
    #[arg(long, default_value_t = EXCHANGE_TCP_PORT)]
    exchange_port: u16,

    /// Whether or not to use Dendrite as the underlying routing and forwarding
    /// platform.
    #[arg(long, default_value_t = false)]
    dendrite: bool,

    /// Hostname for the Dendrite dpd server.
    #[arg(long, default_value_t = String::from("localhost"))]
    dpd_host: String,

    /// Listening port for the Dendrite dpd server.
    #[arg(long, default_value_t = dpd_client::default_port())]
    dpd_port: u16,

    /// DNS servers used to find nexus.
    #[arg(long)]
    dns_servers: Vec<String>,

    /// Register as an oximeter producer.
    #[arg(long)]
    with_stats: bool,

    /// Port to listen on for the oximeter API.
    #[arg(long, default_value_t = 8001)]
    oximeter_port: u16,

    /// Id of the rack this router is running on.
    #[arg(long)]
    rack_uuid: Option<Uuid>,

    /// Id of the sled this router is running on.
    #[arg(long)]
    sled_uuid: Option<Uuid>,

    // Explicitly set router id instead of using hostname
    #[arg(long)]
    router_id: Option<String>,

    /// Serve only the admin API. Skips the routing state machine
    /// (discovery, exchange, route synchronization), allowing test fixtures
    /// to obtain a real `ddmd` admin endpoint without the kernel-level
    /// networking the state machine requires.
    ///
    /// Analogous to `mgd --no-bgp-dispatcher`.
    #[arg(long, default_value_t = false, conflicts_with = "addr")]
    api_only: bool,

    /// Write the socket address to this file, for use with test harnesses that
    /// tell ddmd to bind to port 0.
    ///
    /// This file should not exist at process startup, though its parent
    /// directory should.
    #[arg(long)]
    admin_port_file: Option<Utf8PathBuf>,
}

fn main() -> anyhow::Result<()> {
    oxide_tokio_rt::run(run())
}

async fn run() -> anyhow::Result<()> {
    let arg = Arg::parse();

    let log = init_logger();

    let listen_addresses = if mg_common::smf::is_smf_active() {
        mg_common::smf::get_listen_addresses_from_smf()
            .context("read listen addresses from smf")?
    } else {
        vec![SocketAddr::new(arg.admin_addr, arg.admin_port)]
    };
    let (addr_tx, mut addr_rx) = tokio::sync::watch::channel(listen_addresses);

    let (sig_tx, sig_rx) = tokio::sync::mpsc::channel(1);
    handle_signals(sig_rx, addr_tx, log.clone())
        .await
        .context("set up refresh signal handler")?;

    let db = Db::new();

    let rt = Arc::new(tokio::runtime::Handle::current());
    let hostname = hostname::get()
        .context("get hostname")?
        .to_string_lossy()
        .to_string();

    let router_id = match &arg.router_id {
        Some(id) => id.clone(),
        None => hostname.clone(),
    };

    let sms = start_state_machines(&arg, &db, &router_id, &rt, &log)?;

    #[cfg(all(feature = "backend", target_os = "illumos"))]
    if !arg.api_only {
        match arg.kind {
            RouterKind::Transit => {
                // --dendrite is guaranteed by the arg validation in run().
                //
                // The dendrite backend takes a socket address, while dpd
                // configuration historically allows any hostname.
                use std::net::ToSocketAddrs;
                let (host, port) = (arg.dpd_host.as_str(), arg.dpd_port);
                let addrs: Vec<_> = (host, port)
                    .to_socket_addrs()
                    .with_context(|| {
                        format!("resolve dpd host {host:?} port {port}")
                    })?
                    .collect();
                let dpd_addr = addrs
                    .iter()
                    .find_map(|addr| match addr {
                        std::net::SocketAddr::V6(v6) => Some(*v6),
                        std::net::SocketAddr::V4(_) => None,
                    })
                    .with_context(|| {
                        format!(
                            "dpd host {host:?} port {port} must resolve to an IPv6 \
                             address, got {addrs:?}"
                        )
                    })?;
                TransitReconciler::new(db.clone(), dpd_addr, log.clone())
                    .spawn();
            }
            RouterKind::Server => {
                ServerReconciler::new(
                    db.clone(),
                    log.clone(),
                    arg.addresses.as_slice(),
                )
                .spawn();
            }
        }
    }

    let router_stats = Arc::new(RouterStats::default());
    let peers = sms.iter().map(|x| x.ctx.clone()).collect();

    let context = Arc::new(Mutex::new(ApiHandlerContext {
        db,
        stats: router_stats,
        peers,
        stats_handler: Arc::new(Mutex::new(None)),
        router_kind: arg.kind,
        tunables: Tunables {
            solicit_interval: Duration::from_millis(arg.solicit_interval),
            expire_threshold: Duration::from_millis(arg.expire_threshold),
            discovery_read_timeout: Duration::from_millis(
                arg.discovery_read_timeout,
            ),
            ip_addr_wait: Duration::from_millis(arg.ip_addr_wait),
            exchange_timeout: Duration::from_millis(arg.exchange_timeout),
            exchange_initial_pull_interval: Duration::from_millis(
                arg.exchange_initial_pull_interval,
            ),
            exchange_initial_pull_attempts: arg.exchange_initial_pull_attempts,
            exchange_periodic_pull_interval: Duration::from_millis(
                arg.exchange_periodic_pull_interval,
            ),
            exchange_event_timeout: Duration::from_millis(
                arg.exchange_event_timeout,
            ),
            exchange_tcp_port: arg.exchange_port,
        },
        log: log.clone(),
        rack_id: arg.rack_uuid,
        sled_id: arg.sled_uuid,
        router_id: router_id.clone(),
    }));

    if arg.with_stats
        && let (Some(rack_uuid), Some(sled_uuid)) =
            (arg.rack_uuid, arg.sled_uuid)
    {
        let h = match ddm::oxstats::start_server(
            arg.oximeter_port,
            context.clone(),
            hostname.clone(),
            rack_uuid,
            sled_uuid,
            log.clone(),
        ) {
            Ok(handler) => Some(handler),
            Err(e) => {
                error!(log, "failed to start stats server: {e}");
                None
            }
        };
        let ctx = lock!(context);
        *lock!(ctx.stats_handler) = h;
    }

    if let Err(e) = sig_tx.send(context.clone()).await {
        error!(log, "send context to signal handler {e}");
    }

    let params = ddm::admin::api_server_params(context)
        .map_err(anyhow::Error::msg)
        .context("build ddmd admin API server parameters")?;
    let mut servers = ApiServerSet::new(params, &log);
    let initial = addr_rx.borrow_and_update().clone();
    servers.reconcile(&initial).await;

    if let Some(path) = arg.admin_port_file {
        let bound = *servers
            .local_addrs()
            .first()
            .context("no ddmd admin API server running")?;
        write_port_file(&path, bound)
            .map_err(anyhow::Error::msg)
            .context("write ddmd admin port file")?;
    }

    spawn_api_server_manager(servers, addr_rx);

    std::thread::park();
    Ok(())
}

/// Build, wire, and start the per-address routing state machines.
///
/// Returns the running [`StateMachine`] handles plus the sender side of each
/// machine's event channel. When `--api-only` is set the function
/// short-circuits to empty vectors, leaving the daemon to serve only its
/// admin API. The illumos and non-illumos variants share that early-exit
/// branch, only the actual machine setup is platform-specific.
#[cfg(all(feature = "backend", target_os = "illumos"))]
fn start_state_machines(
    arg: &Arg,
    db: &Db,
    router_id: &str,
    rt: &Arc<tokio::runtime::Handle>,
    log: &Logger,
) -> anyhow::Result<Vec<StateMachine>> {
    if arg.api_only {
        return Ok(Vec::new());
    }

    let mut sms = Vec::new();
    let mut event_channels = BTreeMap::new();

    for name in &arg.addresses {
        if event_channels.contains_key(name) {
            slog::warn!(log, "ignoring repeated address object {name}");
            continue;
        }

        let (tx, rx) = channel();

        let config = ddm::sm::Config {
            solicit_interval: Duration::from_millis(arg.solicit_interval),
            expire_threshold: Duration::from_millis(arg.expire_threshold),
            discovery_read_timeout: Duration::from_millis(
                arg.discovery_read_timeout,
            ),
            ip_addr_wait: Duration::from_millis(arg.ip_addr_wait),
            exchange_timeout: Duration::from_millis(arg.exchange_timeout),
            exchange_initial_pull_interval: Duration::from_millis(
                arg.exchange_initial_pull_interval,
            ),
            exchange_initial_pull_attempts: arg.exchange_initial_pull_attempts,
            exchange_periodic_pull_interval: Duration::from_millis(
                arg.exchange_periodic_pull_interval,
            ),
            exchange_event_timeout: Duration::from_millis(
                arg.exchange_event_timeout,
            ),
            exchange_port: arg.exchange_port,
            addrobj_name: name.clone(),
            if_index: 0,
            kind: arg.kind,
            addr: Ipv6Addr::UNSPECIFIED,
            sled_id: arg.sled_uuid,
            rack_id: arg.rack_uuid,
        };

        let ctx = SmContext {
            config,
            db: db.clone(),
            event_channels: BTreeMap::new(),
            tx: tx.clone(),
            log: log.clone(),
            router_id: router_id.to_string(),
            rt: rt.clone(),
            iface: Interface::new(InterfaceState::default()),
            stats: Arc::new(ddm::sm::SessionStats::default()),
            discovery_stop: None,
            first_run: true,
            pending_update: ddm_protocol::v3::Update::default(),
        };

        let sm = StateMachine { ctx, rx: Some(rx) };
        sms.push(sm);
        event_channels.insert(name.clone(), tx);
    }

    // Add an event channel sender for each state machine to every other state
    // machine.
    for sm in &mut sms {
        // dont give a state machine an event sender to itself.
        sm.ctx.event_channels = event_channels
            .iter()
            .filter(|(name, _)| **name != sm.ctx.config.addrobj_name)
            .map(|(name, tx)| (name.clone(), tx.clone()))
            .collect();
    }

    for sm in &mut sms {
        sm.run().with_context(|| {
            format!("start state machine for {}", sm.ctx.config.addrobj_name)
        })?;
    }

    Ok(sms)
}

/// Non-illumos variant: the routing state machine depends on illumos
/// kernel networking, so on every other platform the function returns
/// empty vectors and the daemon serves only its admin API.
#[cfg(not(all(feature = "backend", target_os = "illumos")))]
fn start_state_machines(
    _arg: &Arg,
    _db: &Db,
    _hostname: &str,
    _rt: &Arc<tokio::runtime::Handle>,
    _log: &Logger,
) -> anyhow::Result<Vec<StateMachine>> {
    Ok(Vec::new())
}

pub(crate) fn init_logger() -> Logger {
    let drain = slog_bunyan::new(std::io::stdout()).build().fuse();
    let drain = slog_async::Async::new(drain)
        .chan_size(0x8000)
        .build()
        .fuse();
    slog::Logger::root(drain, slog::o!())
}

pub fn get_styles() -> clap::builder::Styles {
    clap::builder::Styles::styled()
        .header(anstyle::Style::new().bold().underline().fg_color(Some(
            anstyle::Color::Rgb(anstyle::RgbColor(245, 207, 101)),
        )))
        .literal(anstyle::Style::new().bold().fg_color(Some(
            anstyle::Color::Rgb(anstyle::RgbColor(72, 213, 151)),
        )))
        .invalid(anstyle::Style::new().bold().fg_color(Some(
            anstyle::Color::Rgb(anstyle::RgbColor(72, 213, 151)),
        )))
        .valid(anstyle::Style::new().bold().fg_color(Some(
            anstyle::Color::Rgb(anstyle::RgbColor(72, 213, 151)),
        )))
        .usage(anstyle::Style::new().bold().fg_color(Some(
            anstyle::Color::Rgb(anstyle::RgbColor(245, 207, 101)),
        )))
        .error(anstyle::Style::new().bold().fg_color(Some(
            anstyle::Color::Rgb(anstyle::RgbColor(232, 104, 134)),
        )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switch_zone_addresses() {
        let names: Vec<_> = (0..32)
            .map(|port| format!("tfportrear{port}_0/ll"))
            .collect();
        let args = ["ddmd", "--kind", "transit", "--dendrite"]
            .into_iter()
            .chain(names.iter().flat_map(|name| ["-a", name.as_str()]));
        let arg = Arg::try_parse_from(args).unwrap();
        let parsed: Vec<_> =
            arg.addresses.into_iter().map(String::from).collect();
        assert_eq!(parsed, names);
    }

    #[test]
    fn global_zone_addresses() {
        for (a, b) in [("cxgbe0/ll", "cxgbe1/ll"), ("net0/ll", "net1/ll")] {
            let arg = Arg::try_parse_from(["ddmd", "-a", a, "-a", b]).unwrap();
            let parsed: Vec<_> =
                arg.addresses.into_iter().map(String::from).collect();
            assert_eq!(parsed, [a, b]);
        }
    }

    #[test]
    fn bad_addr_rejected_at_startup() {
        let err = Arg::try_parse_from(["ddmd", "-a", "net0/ll", "-a", "net1/"])
            .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }
}
