// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use client_common::println_nopipe;
use colored::*;
use ddm_admin_client::Client;
use ddm_api_types_versions::latest::db::{PeerStatus, RouterKind};
use ddm_api_types_versions::latest::external_peers::ExternalPeers;
use ddm_api_types_versions::latest::net as types;
use mg_common::cli::oxide_cli_style;
use mg_common::format_duration_human;
use oximeter::types::{
    Datum, FieldValue, ProducerResults, ProducerResultsItem,
};
use oxnet::{IpNet, Ipv6Net};
use slog::{Drain, Logger};
use std::collections::BTreeMap;
use std::io::{Write, stdout};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;
use tabwriter::TabWriter;
use uuid::Uuid;

/// Port ddmd serves its oximeter producer on by default.
const DEFAULT_STATS_PORT: u16 = 8001;

/// How long to wait for the oximeter producer to respond.
const STATS_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Parser)]
#[command(version, about, long_about = None, styles = oxide_cli_style())]
struct Arg {
    /// Address of the router's admin API.
    #[arg(short, long, default_value_t = Ipv6Addr::UNSPECIFIED.into())]
    address: IpAddr,

    /// Admin API TCP port.
    #[arg(short, long, default_value_t = ddm_admin_client::default_port())]
    port: u16,

    #[clap(subcommand)]
    subcmd: SubCommand,
}

#[derive(Debug, Parser)]
enum SubCommand {
    /// Get the peer on each address object, if there is one.
    GetPeers,

    /// Get the counters for each session from the router's oximeter producer.
    PeerStats(PeerStats),

    /// Get the oximeter producer serving the router's stats.
    StatsProducer,

    /// Expire a peer.
    ExpirePeer(Peer),

    /// Get the underlay prefixes learned from peers.
    GetPrefixes,

    /// Get the prefixes a DDM router has originated.
    GetOriginated,

    /// Advertise prefixes from a DDM router.
    AdvertisePrefixes(Prefixes),

    /// Withdraw prefixes from a DDM router.
    WithdrawPrefixes(Prefixes),

    /// Get the tunnel endpoints learned from peers.
    TunnelImported,

    /// Get the tunnel endpoints a DDM router has originated.
    TunnelOriginated,

    /// Advertise tunnel endpoints from a transit router.
    TunnelAdvertise(TunnelEndpoint),

    /// Withdraw tunnel endpoints from a transit router.
    TunnelWithdraw(TunnelEndpoint),

    /// Get the multicast routes learned from peers.
    MulticastImported,

    /// Get the multicast groups a DDM router has originated.
    MulticastOriginated,

    /// Advertise a multicast group from a DDM router.
    MulticastAdvertise(MulticastDestinationArgs),

    /// Withdraw a multicast group from a DDM router.
    MulticastWithdraw(MulticastDestinationArgs),

    /// Pull routes from active peers. Routes omitted from a response remain
    /// unchanged.
    Sync,

    /// Set external peers as a list of address objects.
    SetExternalPeers {
        addr_obj: Vec<String>,
    },

    // Get external peers
    GetExternalPeers,
}

#[derive(Debug, Parser)]
struct Prefixes {
    prefixes: Vec<Ipv6Net>,
}

#[derive(Debug, Parser)]
struct TunnelEndpoint {
    #[arg(short, long)]
    pub overlay_prefix: IpNet,

    #[arg(short, long)]
    pub boundary_addr: Ipv6Addr,

    #[arg(short, long)]
    pub vni: u32,

    #[arg(short, long)]
    pub metric: u64,
}

#[derive(Debug, Parser)]
struct MulticastDestinationArgs {
    #[arg(short = 'g', long)]
    pub group: types::ExternalMulticastIp,

    #[arg(short = 'u', long)]
    pub underlay_group: types::UnderlayMulticastIpv6,

    #[arg(short, long)]
    pub source: Option<IpAddr>,
}

impl TryFrom<MulticastDestinationArgs> for types::MulticastDestination {
    type Error = types::MulticastRouteError;

    fn try_from(args: MulticastDestinationArgs) -> Result<Self, Self::Error> {
        Ok(types::MulticastDestination {
            key: types::MulticastRouteKey::new(args.source, args.group)?,
            underlay_group: args.underlay_group,
        })
    }
}

#[derive(Debug, Parser)]
struct PeerStats {
    /// Address object of the session to show. None shows every session.
    addrobj: Option<String>,

    /// Oximeter producer ID. If not set, it is fetched from the router.
    #[arg(long)]
    producer_id: Option<Uuid>,

    /// Oximeter producer address. If not set, the address the router
    /// reports is used, or this host's underlay address on port 8001 when the
    /// router is not asked.
    #[arg(long)]
    producer_addr: Option<SocketAddr>,

    /// Print the metrics as JSON, keyed by address object and then by metric
    /// name.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Parser)]
struct Peer {
    addr: Ipv6Addr,
}

fn main() -> Result<()> {
    match oxide_tokio_rt::run(run()) {
        Ok(()) => Ok(()),
        Err(e) => {
            if mg_common::is_broken_pipe(&e) {
                std::process::exit(0);
            }
            Err(e)
        }
    }
}

async fn run() -> Result<()> {
    let arg = Arg::parse();
    let sa: SocketAddr = match arg.address {
        IpAddr::V4(a) => SocketAddrV4::new(a, arg.port).into(),
        IpAddr::V6(a) => SocketAddrV6::new(a, arg.port, 0, 0).into(),
    };
    let endpoint = format!("http://{}", sa);
    let log = init_logger();
    let client = Client::new(&endpoint, log.clone())?;

    match arg.subcmd {
        SubCommand::GetPeers => {
            let msg = client.get_peers().await?;
            let mut tw = TabWriter::new(stdout());
            writeln!(
                &mut tw,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                "Interface".dimmed(),
                "Host".dimmed(),
                "Address".dimmed(),
                "Kind".dimmed(),
                "Version".dimmed(),
                "External".dimmed(),
                "Status".dimmed(),
                "Duration".dimmed(),
            )?;
            let peers: BTreeMap<_, _> = msg.into_inner().into_iter().collect();
            for (addrobj, info) in &peers {
                let (state, peer) = match &info.status {
                    PeerStatus::Init => ("Init", None),
                    PeerStatus::Solicit => ("Solicit", None),
                    PeerStatus::Exchange(p) => ("Exchange", Some(p)),
                };
                let (host, addr, kind, version) = match peer {
                    Some(p) => (
                        p.host.clone(),
                        p.addr.to_string(),
                        match p.kind {
                            RouterKind::Server => "Server",
                            RouterKind::Transit => "Transit",
                        },
                        p.version.to_string(),
                    ),
                    None => ("-".into(), "-".into(), "-", "-".into()),
                };
                writeln!(
                    &mut tw,
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    addrobj,
                    host,
                    addr,
                    kind,
                    version,
                    if info.external { "Yes" } else { "No" },
                    state,
                    format_duration_human(info.duration),
                )?;
            }
            tw.flush()?;
        }
        SubCommand::PeerStats(args) => peer_stats(&client, args).await?,
        SubCommand::StatsProducer => {
            let producer = client.get_stats_producer().await?.into_inner();
            let mut tw = TabWriter::new(stdout());
            writeln!(&mut tw, "{}\t{}", "ID".dimmed(), producer.id)?;
            writeln!(&mut tw, "{}\t{}", "Address".dimmed(), producer.address)?;
            tw.flush()?;
        }
        SubCommand::ExpirePeer(peer) => {
            client.expire_peer(&peer.addr).await?;
        }
        SubCommand::GetPrefixes => {
            let msg = client.get_prefixes().await?;
            let mut tw = TabWriter::new(stdout());
            writeln!(
                &mut tw,
                "{}\t{}\t{}",
                "Destination".dimmed(),
                "Next Hop".dimmed(),
                "Path".dimmed(),
            )?;
            for (nexthop, mut destinations) in msg.into_inner() {
                for pv in &mut destinations {
                    // show path from perspective of this node, e.g. nearest node
                    // first
                    if let Some(p) = pv.path.pop() {
                        writeln!(
                            &mut tw,
                            "{}\t{}\t{}",
                            pv.destination, nexthop, p,
                        )?;
                    }
                    for p in &pv.path {
                        writeln!(&mut tw, "\t\t{}", p,)?;
                    }
                }
            }
            tw.flush()?;
        }
        SubCommand::GetOriginated => {
            let msg = client.get_originated().await?;
            let mut tw = TabWriter::new(stdout());
            writeln!(&mut tw, "{}", "Prefix".dimmed(),)?;
            for prefix in msg.into_inner() {
                writeln!(&mut tw, "{}", prefix)?;
            }
            tw.flush()?;
        }
        SubCommand::AdvertisePrefixes(ac) => {
            client.advertise_prefixes(&ac.prefixes).await?;
        }
        SubCommand::WithdrawPrefixes(ac) => {
            client.withdraw_prefixes(&ac.prefixes).await?;
        }
        SubCommand::TunnelImported => {
            let msg = client.get_tunnel_endpoints().await?;
            let mut tw = TabWriter::new(stdout());
            writeln!(
                &mut tw,
                "{}\t{}\t{}\t{}",
                "Overlay Prefix".dimmed(),
                "Boundary Address".dimmed(),
                "VNI".dimmed(),
                "Metric".dimmed(),
            )?;
            for endpoint in msg.into_inner() {
                writeln!(
                    &mut tw,
                    "{}\t{}\t{}\t{}",
                    endpoint.origin.overlay_prefix,
                    endpoint.origin.boundary_addr,
                    endpoint.origin.vni,
                    endpoint.origin.metric,
                )?;
            }
            tw.flush()?;
        }
        SubCommand::TunnelOriginated => {
            let msg = client.get_originated_tunnel_endpoints().await?;
            let mut tw = TabWriter::new(stdout());
            writeln!(
                &mut tw,
                "{}\t{}\t{}\t{}",
                "Overlay Prefix".dimmed(),
                "Boundary Address".dimmed(),
                "VNI".dimmed(),
                "Metric".dimmed(),
            )?;
            for endpoint in msg.into_inner() {
                writeln!(
                    &mut tw,
                    "{}\t{}\t{}\t{}",
                    endpoint.overlay_prefix,
                    endpoint.boundary_addr,
                    endpoint.vni,
                    endpoint.metric,
                )?;
            }
            tw.flush()?;
        }
        SubCommand::TunnelAdvertise(ep) => {
            client
                .advertise_tunnel_endpoints(&vec![types::TunnelOrigin {
                    overlay_prefix: ep.overlay_prefix,
                    boundary_addr: ep.boundary_addr,
                    vni: ep.vni,
                    metric: ep.metric,
                }])
                .await?;
        }
        SubCommand::TunnelWithdraw(ep) => {
            client
                .withdraw_tunnel_endpoints(&vec![types::TunnelOrigin {
                    overlay_prefix: ep.overlay_prefix,
                    boundary_addr: ep.boundary_addr,
                    vni: ep.vni,
                    metric: ep.metric,
                }])
                .await?;
        }
        SubCommand::MulticastImported => {
            let mut routes = client.get_multicast_groups().await?.into_inner();
            routes.sort_by(|a, b| {
                destination_sort_key(&a.destination)
                    .cmp(&destination_sort_key(&b.destination))
                    .then_with(|| a.nexthop.cmp(&b.nexthop))
                    .then_with(|| a.ifname.cmp(&b.ifname))
            });
            let mut tw = TabWriter::new(stdout());
            writeln!(
                &mut tw,
                "{}\t{}\t{}\t{}\t{}\t{}",
                "Group".dimmed(),
                "Source".dimmed(),
                "Underlay Group".dimmed(),
                "Next Hop".dimmed(),
                "Interface".dimmed(),
                "Path".dimmed(),
            )?;
            for route in &routes {
                writeln!(
                    &mut tw,
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    route.destination.key.group(),
                    source_col(route.destination.key.source()),
                    route.destination.underlay_group,
                    route.nexthop,
                    route.ifname,
                    if route.path.is_empty() {
                        "[]".to_string()
                    } else {
                        let nearest_first: Vec<_> = route
                            .path
                            .iter()
                            .rev()
                            .map(String::as_str)
                            .collect();
                        nearest_first.join(" ")
                    },
                )?;
            }
            tw.flush()?;
        }
        SubCommand::MulticastOriginated => {
            let mut dsts =
                client.get_originated_multicast_groups().await?.into_inner();
            dsts.sort_by_key(destination_sort_key);
            let mut tw = TabWriter::new(stdout());
            writeln!(
                &mut tw,
                "{}\t{}\t{}",
                "Group".dimmed(),
                "Source".dimmed(),
                "Underlay Group".dimmed(),
            )?;
            for dst in &dsts {
                writeln!(
                    &mut tw,
                    "{}\t{}\t{}",
                    dst.key.group(),
                    source_col(dst.key.source()),
                    dst.underlay_group,
                )?;
            }
            tw.flush()?;
        }
        SubCommand::MulticastAdvertise(args) => {
            client
                .advertise_multicast_groups(&vec![args.try_into()?])
                .await?;
        }
        SubCommand::MulticastWithdraw(args) => {
            client
                .withdraw_multicast_groups(&vec![args.try_into()?])
                .await?;
        }
        SubCommand::Sync => {
            client.sync().await?;
        }
        SubCommand::SetExternalPeers { addr_obj } => {
            client
                .set_external_peers(&ExternalPeers {
                    address_objects: addr_obj.iter().cloned().collect(),
                })
                .await?;
        }
        SubCommand::GetExternalPeers => {
            let peers = client.get_external_peers().await?.into_inner();
            for p in peers.address_objects {
                println_nopipe!("{p}");
            }
        }
    }

    Ok(())
}

fn destination_sort_key(
    destination: &types::MulticastDestination,
) -> (types::MulticastRouteKey, types::UnderlayMulticastIpv6) {
    (destination.key, destination.underlay_group)
}

fn source_col(source: Option<IpAddr>) -> String {
    match source {
        Some(s) => s.to_string(),
        None => String::from("(*,G)"),
    }
}

/// Session metrics shown by `peer-stats`, in display order.
const SESSION_METRICS: [(&str, &str); 12] = [
    ("solicitations_sent", "Solicitations sent"),
    ("solicitations_received", "Solicitations received"),
    ("advertisements_sent", "Advertisements sent"),
    ("advertisements_received", "Advertisements received"),
    ("peer_expirations", "Peer expirations"),
    ("peer_address_changes", "Peer address changes"),
    ("peer_sessions_established", "Peer sessions established"),
    ("updates_sent", "Updates sent"),
    ("updates_received", "Updates received"),
    ("update_send_fail", "Update send failures"),
    ("imported_underlay_prefixes", "Imported underlay prefixes"),
    ("imported_tunnel_endpoints", "Imported tunnel endpoints"),
];

async fn peer_stats(client: &Client, args: PeerStats) -> Result<()> {
    let (id, addr) = match args.producer_id {
        Some(id) => {
            let addr = match args.producer_addr {
                Some(addr) => addr,
                None => SocketAddr::new(
                    mg_common::nexus::local_underlay_address()
                        .context("find underlay address for the producer")?,
                    DEFAULT_STATS_PORT,
                ),
            };
            (id, addr)
        }
        None => {
            let producer = client
                .get_stats_producer()
                .await
                .context("get the oximeter producer from the router")?
                .into_inner();
            (producer.id, args.producer_addr.unwrap_or(producer.address))
        }
    };

    let url = format!("http://{addr}/{id}");
    let results: ProducerResults = reqwest::Client::builder()
        .timeout(STATS_TIMEOUT)
        .build()?
        .get(&url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .with_context(|| format!("collect stats from {url}"))?
        .json()
        .await
        .with_context(|| format!("decode stats from {url}"))?;

    // address object -> metric name -> value
    let mut sessions: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    for item in results {
        let samples = match item {
            ProducerResultsItem::Ok(samples) => samples,
            ProducerResultsItem::Err(e) => {
                bail!("producer at {url} failed to produce stats: {e}")
            }
        };
        for sample in samples {
            if sample.target_name() != "ddm_session" {
                continue;
            }
            // ddmd reports the address object name in the interface field.
            let Some(FieldValue::String(addrobj)) = sample
                .target_fields()
                .find(|f| f.name == "interface")
                .map(|f| &f.value)
            else {
                continue;
            };
            let value = match sample.measurement.datum() {
                Datum::U64(v) => *v,
                Datum::CumulativeU64(c) => c.value(),
                _ => continue,
            };
            sessions
                .entry(addrobj.to_string())
                .or_default()
                .insert(sample.metric_name().to_string(), value);
        }
    }

    if let Some(addrobj) = &args.addrobj {
        sessions.retain(|name, _| name == addrobj);
        if sessions.is_empty() {
            return Err(anyhow!("no session on address object {addrobj}"));
        }
    }

    if args.json {
        println_nopipe!("{}", serde_json::to_string_pretty(&sessions)?);
        return Ok(());
    }

    let mut tw = TabWriter::new(stdout());
    for (addrobj, mut metrics) in sessions {
        writeln!(&mut tw, "{}", addrobj.bold())?;
        for (name, label) in SESSION_METRICS {
            if let Some(value) = metrics.remove(name) {
                writeln!(&mut tw, "  {}\t{}", label.dimmed(), value)?;
            }
        }
        // Metrics this version of ddmadm does not know about.
        for (name, value) in metrics {
            writeln!(&mut tw, "  {}\t{}", name.dimmed(), value)?;
        }
    }
    tw.flush()?;
    Ok(())
}

fn init_logger() -> Logger {
    let decorator = slog_term::TermDecorator::new().build();
    let drain = slog_term::FullFormat::new(decorator).build().fuse();
    let drain = slog_envlogger::new(drain).fuse();
    let drain = slog_async::Async::new(drain).build().fuse();
    slog::Logger::root(drain, slog::o!())
}
