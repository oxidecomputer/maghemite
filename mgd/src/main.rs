// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use crate::admin::HandlerContext;
use crate::bfd_admin::BfdContext;
use crate::bgp_admin::BgpContext;
use crate::log::dlog;
use anyhow::Context;
use bgp::connection::tcp::{BgpConnectionTcp, BgpListenerTcp};
use camino::Utf8PathBuf;
use clap::{Parser, Subcommand};
use mg_api_types::bfd::BfdPeerConfig;
use mg_api_types::bgp::config::{
    BgpPeerParameters, Ipv4UnicastConfig, Ipv6UnicastConfig,
};
use mg_api_types::rdb::neighbor::{BgpNeighborInfo, BgpUnnumberedNeighborInfo};
use mg_api_types::rdb::router::BgpRouterInfo;
use mg_api_types_versions::v11;
use mg_common::api_server::{ApiServerSet, spawn_api_server_manager};
use mg_common::cli::oxide_cli_style;
use mg_common::lock;
use mg_common::log::init_logger;
use mg_common::stats::MgLowerStats;
use oxnet::{IpNet, Ipv4Net, Ipv6Net};
use signal::handle_signals;
use slog::Logger;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::thread::Builder;
use uuid::Uuid;

pub const COMPONENT_MGD: &str = "mgd";
pub const MOD_ADMIN: &str = "admin";
const UNIT_DAEMON: &str = "daemon";

mod admin;
mod bfd_admin;
mod bgp_admin;
mod error;
mod log;
mod oxstats;
mod rib_admin;
mod signal;
mod smf;
mod static_admin;
mod unnumbered_manager;
mod validation;

#[derive(Parser, Debug)]
#[command(version, about, long_about = None, styles = oxide_cli_style())]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the mgd routing daemon.
    Run(RunArgs),
}

#[derive(Parser, Debug)]
struct RunArgs {
    /// Address to listen on for the admin API.
    #[arg(long, default_value_t = Ipv6Addr::UNSPECIFIED.into())]
    admin_addr: IpAddr,

    /// Port to listen on for the admin API.
    #[arg(long, default_value_t = 4676)]
    admin_port: u16,

    /// Write the socket address to this file, for use with test harnesses that
    /// tell mgd to bind to port 0.
    ///
    /// This file should not exist at process startup, though its parent
    /// directory should.
    #[arg(long)]
    admin_port_file: Option<Utf8PathBuf>,

    /// Do not run a BGP connection dispatcher.
    #[arg(long, default_value_t = false)]
    no_bgp_dispatcher: bool,

    /// Where to store the local database
    #[arg(long, default_value = "/var/run")]
    data_dir: String,

    /// Register as an oximemeter producer.
    #[arg(long)]
    with_stats: bool,

    /// DNS servers used to find nexus.
    #[arg(long)]
    dns_servers: Vec<String>,

    /// Port to listen on for the oximeter API.
    #[arg(long, default_value_t = 4677)]
    oximeter_port: u16,

    /// Id of the rack this router is running on.
    #[arg(long)]
    rack_uuid: Option<Uuid>,

    /// Id of the sled this router is running on.
    #[arg(long)]
    sled_uuid: Option<Uuid>,

    /// SocketAddr the MGS service is listening on.
    #[arg(long, default_value = "[::1]:12225")]
    mgs_addr: SocketAddr,

    /// SocketAddr of the dpd API used to program forwarding state.
    #[arg(
        long,
        default_value_t = SocketAddr::new(
            Ipv6Addr::LOCALHOST.into(),
            dpd_client::default_port(),
        )
    )]
    dendrite_addr: SocketAddr,

    /// SocketAddr of the ddmd admin API used to advertise routes.
    #[arg(
        long,
        default_value_t = SocketAddr::new(
            Ipv6Addr::LOCALHOST.into(),
            ddm_admin_client::default_port(),
        )
    )]
    ddm_addr: SocketAddr,

    /// SocketAddr for the BGP Dispatcher to listen on.
    #[arg(long, default_value = "[::]:179")]
    bgp_dispatcher_addr: SocketAddr,
}

fn main() -> anyhow::Result<()> {
    let args = Cli::parse();
    match args.command {
        Commands::Run(run_args) => oxide_tokio_rt::run(run(run_args)),
    }
}

async fn run(args: RunArgs) -> anyhow::Result<()> {
    let log = init_logger();

    let listen_addresses = if mg_common::smf::is_smf_active() {
        mg_common::smf::get_listen_addresses_from_smf()
            .context("read listen addresses from smf")?
    } else {
        vec![SocketAddr::new(args.admin_addr, args.admin_port)]
    };
    let (addr_tx, mut addr_rx) = tokio::sync::watch::channel(listen_addresses);

    let (sig_tx, sig_rx) = tokio::sync::mpsc::channel(1);
    handle_signals(sig_rx, addr_tx, log.clone())
        .await
        .context("set up refresh signal handler")?;

    let db_path = format!("{}/rdb", args.data_dir);
    let db = rdb::Db::new(&db_path, log.clone())
        .with_context(|| format!("open datastore {db_path:?}"))?;
    let bgp = init_bgp(&args, &log)?;

    let tep_ula = get_tunnel_endpoint_ula(&db)?;
    let bfd = BfdContext::new(log.clone());

    let context = Arc::new(HandlerContext {
        #[cfg(all(feature = "mg-lower", target_os = "illumos"))]
        tep: tep_ula,
        log: log.clone(),
        bgp,
        bfd,
        mg_lower_stats: Arc::new(MgLowerStats::default()),
        db: db.clone(),
        stats_server_running: Mutex::new(false),
        oximeter_port: args.oximeter_port,
    });

    detect_switch_slot(
        context.clone(),
        args.mgs_addr,
        tokio::runtime::Handle::current(),
    );

    if let Err(e) = sig_tx.send(context.clone()).await {
        dlog!(log, error, "error sending handler context to signal handler: {e}";
            "params" => format!("tep {tep_ula}, dir {}, oximeter_port {}",
                args.data_dir.clone(), args.oximeter_port
            ),
            "error" => format!("{e}")
        );
    }

    #[cfg(all(feature = "mg-lower", target_os = "illumos"))]
    {
        let rt = Arc::new(tokio::runtime::Handle::current());
        let ctx = context.clone();
        let log = log.clone();
        let db = ctx.db.clone();
        let stats = context.mg_lower_stats.clone();
        let dpd = mg_lower::ProductionDpd {
            client: mg_lower::new_dpd_client(&log, args.dendrite_addr),
        };
        let ddm = mg_lower::ProductionDdm {
            client: mg_lower::new_ddm_client(&log, args.ddm_addr)
                .with_context(|| {
                    format!("create ddm client for {}", args.ddm_addr)
                })?,
        };
        let sw = mg_lower::ProductionSwitchZone {};
        Builder::new()
            .name("mg-lower".to_string())
            .spawn(move || {
                mg_lower::run(ctx.tep, db, log, stats, rt, &dpd, &ddm, &sw);
            })
            .context("start mg-lower thread")?;
    }

    start_bgp_routers(
        context.clone(),
        db.get_bgp_routers()
            .context("get BGP routers from datastore")?,
        db.get_bgp_neighbors()
            .context("get BGP neighbors from datastore")?,
        db.get_unnumbered_bgp_neighbors()
            .context("get BGP unnumbered neighbors from datastore")?,
    )?;

    start_bfd_sessions(
        context.clone(),
        db.get_bfd_neighbors()
            .context("get BFD neighbors from datastore")?,
    )?;

    initialize_static_routes(&db, &context.log)?;

    let hostname = hostname::get()
        .context("get hostname")?
        .to_string_lossy()
        .to_string();

    if args.with_stats
        && let (Some(rack_uuid), Some(sled_uuid)) =
            (args.rack_uuid, args.sled_uuid)
    {
        let mut is_running = lock!(context.stats_server_running);
        if !*is_running {
            match oxstats::start_server(
                context.clone(),
                &hostname,
                rack_uuid,
                sled_uuid,
                log.clone(),
            ) {
                Ok(_) => *is_running = true,
                Err(e) => {
                    dlog!(log, error, "failed to start stats server: {e}";
                        "params" => format!("hostname {hostname}, rack {rack_uuid}, sled {sled_uuid}"),
                        "error" => format!("{e}")
                    )
                }
            }
        }
    }

    let launch = {
        let log = log.clone();
        let context = context.clone();
        move |addr| admin::launch_server(&log, addr, context.clone())
    };
    let mut servers =
        ApiServerSet::new(log.new(slog::o!("unit" => "api-server-manager")));
    let initial = addr_rx.borrow_and_update().clone();
    servers.reconcile(&initial, &launch).await;

    if let Some(path) = args.admin_port_file {
        let bound = *servers
            .local_addrs()
            .first()
            .context("no mgd admin API server running")?;
        admin::write_port_file(&path, bound)
            .map_err(anyhow::Error::msg)
            .context("write mgd admin port file")?;
    }

    spawn_api_server_manager(servers, addr_rx, launch)
        .await
        .context("API server manager task failed")?;
    Ok(())
}

fn detect_switch_slot(
    ctx: Arc<HandlerContext>,
    mgs_socket_addr: SocketAddr,
    rt: tokio::runtime::Handle,
) {
    let url = format!("http://{mgs_socket_addr}");
    let client_log = ctx.log.new(slog::o!("unit" => "gateway-client"));
    let task = async move || {
        let client = gateway_client::Client::new(&url, client_log);
        let ctx = ctx.clone();

        loop {
            // check in with gateway
            let gateway_client::types::SpIdentifier { slot, .. } = match client
                .sp_local_switch_id()
                .await
            {
                Ok(v) => *v,
                Err(e) => {
                    slog::error!(ctx.log, "failed to resolve switch slot"; "error" => %e);
                    tokio::time::sleep(tokio::time::Duration::from_secs(10))
                        .await;
                    continue;
                }
            };

            slog::info!(ctx.log, "we are in switch slot {slot}");

            // update db
            let mut db = ctx.db.clone();
            db.set_slot(Some(slot));
            break;
        }
    };

    rt.spawn(task());
}

fn init_bgp(args: &RunArgs, log: &Logger) -> anyhow::Result<BgpContext> {
    let sessions = Arc::new(Mutex::new(bgp::router::SessionMap::new()));

    // Create BgpContext first to get access to unnumbered_manager
    let bgp_context = BgpContext::new(sessions.clone(), log.clone());

    if !args.no_bgp_dispatcher {
        let bgp_dispatcher =
            bgp::dispatcher::Dispatcher::<BgpConnectionTcp>::new(
                sessions.clone(),
                args.bgp_dispatcher_addr.to_string(),
                log.clone(),
                Some(bgp_context.unnumbered_manager.clone()), // Enable link-local connection routing
            );

        let listener_str =
            format!("bgp-dispatcher-{}", bgp_dispatcher.listen_addr());

        Builder::new()
            .name(listener_str.clone())
            .spawn(move || bgp_dispatcher.run::<BgpListenerTcp>())
            .with_context(|| format!("start {listener_str} thread"))?;
    }

    Ok(bgp_context)
}

fn start_bgp_routers(
    context: Arc<HandlerContext>,
    routers: BTreeMap<u32, BgpRouterInfo>,
    neighbors: Vec<BgpNeighborInfo>,
    uneighbors: Vec<BgpUnnumberedNeighborInfo>,
) -> anyhow::Result<()> {
    dlog!(context.log, info, "starting bgp routers: {routers:#?}");
    let mut guard = context.bgp.router.lock().expect("lock bgp routers");
    for (asn, info) in routers {
        bgp_admin::helpers::add_router(
            context.clone(),
            mg_api_types::bgp::config::Router {
                asn,
                id: info.id,
                listen: info.listen.clone(),
                graceful_shutdown: info.graceful_shutdown,
            },
            &mut guard,
        )
        .with_context(|| format!("add BGP router {asn} {info:#?}"))?;
    }
    drop(guard);

    for nbr in neighbors {
        bgp_admin::helpers::add_neighbor(
            context.clone(),
            mg_api_types::bgp::config::Neighbor {
                asn: nbr.asn,
                group: nbr.group.clone(),
                name: nbr.name.clone(),
                host: nbr.host.into(),
                parameters: BgpPeerParameters {
                    remote_asn: nbr.parameters.remote_asn,
                    min_ttl: nbr.parameters.min_ttl,
                    hold_time: nbr.parameters.hold_time,
                    idle_hold_time: nbr.parameters.idle_hold_time,
                    delay_open: nbr.parameters.delay_open,
                    connect_retry: nbr.parameters.connect_retry,
                    keepalive: nbr.parameters.keepalive,
                    resolution: nbr.parameters.resolution,
                    passive: nbr.parameters.passive,
                    md5_auth_key: nbr.parameters.md5_auth_key.clone(),
                    multi_exit_discriminator: nbr
                        .parameters
                        .multi_exit_discriminator,
                    communities: nbr.parameters.communities.clone(),
                    local_pref: nbr.parameters.local_pref,
                    enforce_first_as: nbr.parameters.enforce_first_as,
                    deterministic_collision_resolution: false,
                    idle_hold_jitter: None,
                    connect_retry_jitter: None,
                    ipv4_unicast: if nbr.parameters.ipv4_enabled {
                        Some(Ipv4UnicastConfig {
                            nexthop: nbr.parameters.nexthop4,
                            import_policy:
                                v11::bgp::policy::ImportExportPolicy4::from(
                                    nbr.parameters.allow_import4.clone(),
                                )
                                .into(),
                            export_policy:
                                v11::bgp::policy::ImportExportPolicy4::from(
                                    nbr.parameters.allow_export4.clone(),
                                )
                                .into(),
                        })
                    } else {
                        None
                    },
                    ipv6_unicast: if nbr.parameters.ipv6_enabled {
                        Some(Ipv6UnicastConfig {
                            nexthop: nbr.parameters.nexthop6,
                            import_policy:
                                v11::bgp::policy::ImportExportPolicy6::from(
                                    nbr.parameters.allow_import6.clone(),
                                )
                                .into(),
                            export_policy:
                                v11::bgp::policy::ImportExportPolicy6::from(
                                    nbr.parameters.allow_export6.clone(),
                                )
                                .into(),
                        })
                    } else {
                        None
                    },
                    vlan_id: nbr.parameters.vlan_id,
                    src_addr: nbr.parameters.src_addr,
                    src_port: nbr.parameters.src_port,
                },
            },
            true,
        )
        .with_context(|| format!("add BGP neighbor {nbr:#?}"))?;
    }

    for nbr in uneighbors {
        bgp_admin::helpers::add_unnumbered_neighbor(
            context.clone(),
            mg_api_types::bgp::config::UnnumberedNeighbor {
                asn: nbr.asn,
                group: nbr.group.clone(),
                name: nbr.name.clone(),
                interface: nbr.interface.clone(),
                act_as_a_default_ipv6_router: nbr.router_lifetime,
                parameters: BgpPeerParameters {
                    remote_asn: nbr.parameters.remote_asn,
                    min_ttl: nbr.parameters.min_ttl,
                    hold_time: nbr.parameters.hold_time,
                    idle_hold_time: nbr.parameters.idle_hold_time,
                    delay_open: nbr.parameters.delay_open,
                    connect_retry: nbr.parameters.connect_retry,
                    keepalive: nbr.parameters.keepalive,
                    resolution: nbr.parameters.resolution,
                    passive: nbr.parameters.passive,
                    md5_auth_key: nbr.parameters.md5_auth_key.clone(),
                    multi_exit_discriminator: nbr
                        .parameters
                        .multi_exit_discriminator,
                    communities: nbr.parameters.communities.clone(),
                    local_pref: nbr.parameters.local_pref,
                    enforce_first_as: nbr.parameters.enforce_first_as,
                    deterministic_collision_resolution: false,
                    idle_hold_jitter: None,
                    connect_retry_jitter: None,
                    ipv4_unicast: if nbr.parameters.ipv4_enabled {
                        Some(Ipv4UnicastConfig {
                            nexthop: nbr.parameters.nexthop4,
                            import_policy:
                                v11::bgp::policy::ImportExportPolicy4::from(
                                    nbr.parameters.allow_import4.clone(),
                                )
                                .into(),
                            export_policy:
                                v11::bgp::policy::ImportExportPolicy4::from(
                                    nbr.parameters.allow_export4.clone(),
                                )
                                .into(),
                        })
                    } else {
                        None
                    },
                    ipv6_unicast: if nbr.parameters.ipv6_enabled {
                        Some(Ipv6UnicastConfig {
                            nexthop: nbr.parameters.nexthop6,
                            import_policy:
                                v11::bgp::policy::ImportExportPolicy6::from(
                                    nbr.parameters.allow_import6.clone(),
                                )
                                .into(),
                            export_policy:
                                v11::bgp::policy::ImportExportPolicy6::from(
                                    nbr.parameters.allow_export6.clone(),
                                )
                                .into(),
                        })
                    } else {
                        None
                    },
                    vlan_id: nbr.parameters.vlan_id,
                    src_addr: nbr.parameters.src_addr,
                    src_port: nbr.parameters.src_port,
                },
            },
            true,
        )
        .with_context(|| format!("add BGP unnumbered neighbor {nbr:#?}"))?;
    }
    Ok(())
}

fn start_bfd_sessions(
    context: Arc<HandlerContext>,
    configs: Vec<BfdPeerConfig>,
) -> anyhow::Result<()> {
    dlog!(context.log, info, "starting bfd sessions: {configs:#?}");
    for config in configs {
        let peer = config.peer;
        bfd_admin::add_peer(context.clone(), config)
            .with_context(|| format!("add BFD peer {peer}"))?;
    }
    Ok(())
}

// Read static routes from disk, normalize prefixes by unsetting host bits,
// deduplicate, and re-add them to the db (updating both the on-disk db and
// the rib). This handles migration from old versions where host bits weren't
// automatically zeroed, and consolidates routes that differ only in host bits
// into ECMP routes.
fn initialize_static_routes(db: &rdb::Db, log: &Logger) -> anyhow::Result<()> {
    let routes = db
        .get_static(None)
        .context("get static routes from datastore")?;

    let original_count = routes.len();

    // Normalize all prefixes by unsetting host bits and deduplicate.
    // BTreeSet automatically deduplicates routes that become identical after
    // normalization (same prefix + nexthop + vlan_id + rib_priority).
    let normalized: BTreeSet<rdb::StaticRouteKey> = routes
        .iter()
        .map(|srk| {
            let mut normalized = *srk;
            // Clear host bits by reconstructing from network address
            normalized.prefix = match normalized.prefix {
                IpNet::V4(net) => {
                    IpNet::V4(Ipv4Net::new_unchecked(net.prefix(), net.width()))
                }
                IpNet::V6(net) => {
                    IpNet::V6(Ipv6Net::new_unchecked(net.prefix(), net.width()))
                }
            };
            normalized
        })
        .collect();

    let normalized_count = normalized.len();

    // Remove all old routes (both normalized and unnormalized) from the
    // persistent DB to ensure a clean state.
    db.remove_static_routes(&routes)
        .context("remove old static routes during normalization")?;

    // Add back the normalized, deduplicated routes.
    let normalized_vec: Vec<_> = normalized.into_iter().collect();
    db.add_static_routes(&normalized_vec).with_context(|| {
        format!("add normalized static routes {normalized_vec:#?}")
    })?;

    // Log information about the normalization process if any changes occurred.
    if original_count != normalized_count {
        slog::info!(
            log,
            "normalized static routes on startup";
            "original_count" => original_count,
            "normalized_count" => normalized_count,
            "deduplicated" => original_count - normalized_count,
        );
    }
    Ok(())
}

fn get_tunnel_endpoint_ula(db: &rdb::Db) -> anyhow::Result<Ipv6Addr> {
    if let Some(addr) = db
        .get_tep_addr()
        .context("get tunnel endpoint from datastore")?
    {
        return Ok(addr);
    }

    // creat the randomized ULA fdxx:xxxx:xxxx:xxxx::1 as a tunnel endpoint
    let mut r = [0u8; 7];
    rand::fill(&mut r);
    let tep_ula = Ipv6Addr::from([
        0xfd, r[0], r[1], r[2], r[3], r[4], r[5], r[6], 0, 0, 0, 0, 0, 0, 0, 1,
    ]);

    db.set_tep_addr(tep_ula).with_context(|| {
        format!("save tunnel endpoint {tep_ula} to datastore")
    })?;

    Ok(tep_ula)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdb::StaticRouteKey;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;
    use tempfile::TempDir;

    fn setup_test_db() -> (rdb::Db, TempDir, Logger) {
        let temp_dir = TempDir::new().unwrap();
        let log = mg_common::log::init_logger();
        let db = rdb::Db::new(temp_dir.path().to_str().unwrap(), log.clone())
            .unwrap();
        (db, temp_dir, log)
    }

    #[test]
    fn test_initialize_static_routes_deduplicates_same_nexthop() {
        let (db, _temp, log) = setup_test_db();

        // Add two routes with different host bits but same nexthop
        // They should normalize to the same route and deduplicate
        let routes = vec![
            StaticRouteKey {
                prefix: "10.0.0.1/24".parse().unwrap(),
                nexthop: IpAddr::V4(Ipv4Addr::from_str("192.168.1.1").unwrap()),
                vlan_id: None,
                rib_priority: 0,
            },
            StaticRouteKey {
                prefix: "10.0.0.5/24".parse().unwrap(),
                nexthop: IpAddr::V4(Ipv4Addr::from_str("192.168.1.1").unwrap()),
                vlan_id: None,
                rib_priority: 0,
            },
        ];

        db.add_static_routes(&routes).unwrap();

        // Verify we have 2 routes before normalization
        let before = db.get_static(None).unwrap();
        assert_eq!(before.len(), 2);

        // Run initialization
        initialize_static_routes(&db, &log).unwrap();

        // Verify we have 1 route after normalization (deduplicated)
        let after = db.get_static(None).unwrap();
        assert_eq!(after.len(), 1);

        // Verify the route has the normalized prefix
        let route = &after[0];
        assert_eq!(
            route.prefix,
            "10.0.0.0/24".parse::<oxnet::IpNet>().unwrap(),
        );
        assert_eq!(
            route.nexthop,
            IpAddr::V4(Ipv4Addr::from_str("192.168.1.1").unwrap())
        );
    }

    #[test]
    fn test_initialize_static_routes_creates_ecmp() {
        let (db, _temp, log) = setup_test_db();

        // Add two routes with different host bits AND different nexthops
        // They should normalize to the same prefix but keep both routes (ECMP)
        let routes = vec![
            StaticRouteKey {
                prefix: "10.0.0.1/24".parse().unwrap(),
                nexthop: IpAddr::V4(Ipv4Addr::from_str("192.168.1.1").unwrap()),
                vlan_id: None,
                rib_priority: 0,
            },
            StaticRouteKey {
                prefix: "10.0.0.5/24".parse().unwrap(),
                nexthop: IpAddr::V4(Ipv4Addr::from_str("192.168.1.2").unwrap()),
                vlan_id: None,
                rib_priority: 0,
            },
        ];

        db.add_static_routes(&routes).unwrap();

        // Verify we have 2 routes before normalization
        let before = db.get_static(None).unwrap();
        assert_eq!(before.len(), 2);

        // Run initialization
        initialize_static_routes(&db, &log).unwrap();

        // Verify we still have 2 routes after normalization (ECMP)
        let after = db.get_static(None).unwrap();
        assert_eq!(after.len(), 2);

        // Verify both routes have the normalized prefix but different nexthops
        for route in &after {
            assert_eq!(
                route.prefix,
                "10.0.0.0/24".parse::<oxnet::IpNet>().unwrap()
            );
        }
        assert_ne!(after[0].nexthop, after[1].nexthop);
    }

    #[test]
    fn test_initialize_static_routes_preserves_normalized() {
        let (db, _temp, log) = setup_test_db();

        // Add a route that's already normalized
        let routes = vec![StaticRouteKey {
            prefix: "10.0.0.0/24".parse().unwrap(),
            nexthop: IpAddr::V4(Ipv4Addr::from_str("192.168.1.1").unwrap()),
            vlan_id: None,
            rib_priority: 0,
        }];

        db.add_static_routes(&routes).unwrap();

        // Run initialization
        initialize_static_routes(&db, &log).unwrap();

        // Verify the route is unchanged
        let after = db.get_static(None).unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0], routes[0]);
    }

    #[test]
    fn test_initialize_static_routes_empty_db() {
        let (db, _temp, log) = setup_test_db();

        // Run initialization on empty DB - should not panic
        initialize_static_routes(&db, &log).unwrap();

        // Verify DB is still empty
        let after = db.get_static(None).unwrap();
        assert_eq!(after.len(), 0);
    }

    #[test]
    fn test_initialize_static_routes_ipv6() {
        let (db, _temp, log) = setup_test_db();

        // Test IPv6 normalization
        let routes = vec![
            StaticRouteKey {
                prefix: "2001:db8::1/64".parse::<oxnet::IpNet>().unwrap(),
                nexthop: IpAddr::V6(Ipv6Addr::from_str("fe80::1").unwrap()),
                vlan_id: None,
                rib_priority: 0,
            },
            StaticRouteKey {
                prefix: "2001:db8::5/64".parse::<oxnet::IpNet>().unwrap(),
                nexthop: IpAddr::V6(Ipv6Addr::from_str("fe80::2").unwrap()),
                vlan_id: None,
                rib_priority: 0,
            },
        ];

        db.add_static_routes(&routes).unwrap();

        // Run initialization
        initialize_static_routes(&db, &log).unwrap();

        // Verify we have 2 routes (ECMP) with normalized prefix
        let after = db.get_static(None).unwrap();
        assert_eq!(after.len(), 2);
        for route in &after {
            assert_eq!(
                route.prefix,
                "2001:db8::/64".parse::<oxnet::IpNet>().unwrap()
            );
        }
    }

    #[test]
    fn test_initialize_static_routes_mixed_families() {
        let (db, _temp, log) = setup_test_db();

        // Test mixed IPv4 and IPv6 routes
        let routes = vec![
            StaticRouteKey {
                prefix: "10.0.0.1/24".parse::<oxnet::IpNet>().unwrap(),
                nexthop: IpAddr::V4(Ipv4Addr::from_str("192.168.1.1").unwrap()),
                vlan_id: None,
                rib_priority: 0,
            },
            StaticRouteKey {
                prefix: "2001:db8::1/64".parse::<oxnet::IpNet>().unwrap(),
                nexthop: IpAddr::V6(Ipv6Addr::from_str("fe80::1").unwrap()),
                vlan_id: None,
                rib_priority: 0,
            },
        ];

        db.add_static_routes(&routes).unwrap();

        // Run initialization
        initialize_static_routes(&db, &log).unwrap();

        // Verify both routes are normalized
        let after = db.get_static(None).unwrap();
        assert_eq!(after.len(), 2);
        assert!(after[0].prefix.is_network_address());
        assert!(after[1].prefix.is_network_address());
    }
}
