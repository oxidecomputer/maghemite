// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! MRIB (Multicast RIB) inspection commands.
//!
//! This module provides read-only inspection of multicast routing state.
//! Omicron is the source of truth for multicast group membership and
//! programs the MRIB via the mg-api. Administrative writes are not
//! exposed here to avoid conflicts with Omicron-managed state.

use std::net::IpAddr;

use anyhow::{Context, Result};
use clap::{Args, Subcommand};

use client_common::println_nopipe;
use mg_admin_client::Client;
use mg_api_types::mrib::{
    ExternalMulticastIp, MulticastRoute, MulticastSourceProtocol,
};
use mg_api_types::rdb::rib::AddressFamily;

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// View MRIB state.
    Status(StatusCommand),
}

#[derive(Debug, Args)]
pub struct StatusCommand {
    /// Address family to filter by.
    #[arg(value_enum)]
    address_family: Option<AddressFamily>,

    /// Multicast group address (if omitted, matches every group).
    #[arg(short, long, conflicts_with = "address_family")]
    group: Option<IpAddr>,

    /// Source address (if omitted, matches both (*,G) and (S,G) routes).
    #[arg(short, long, conflicts_with = "address_family")]
    source: Option<IpAddr>,
}

pub async fn commands(command: Commands, c: Client) -> Result<()> {
    let Commands::Status(StatusCommand {
        address_family,
        group,
        source,
    }) = command;

    let group = group
        .map(ExternalMulticastIp::try_from)
        .transpose()
        .context("invalid multicast group")?;

    let routes = c
        .get_mrib(address_family.as_ref(), group.as_ref(), source.as_ref())
        .await
        .context("get MRIB routes")?
        .into_inner();

    if routes.is_empty() {
        let filtered =
            group.is_some() || source.is_some() || address_family.is_some();
        let message = if filtered {
            "No multicast routes match the given filters"
        } else {
            "No multicast routes"
        };
        println_nopipe!("{message}");
    } else {
        routes.iter().for_each(print_route);
    }
    Ok(())
}

pub(crate) fn print_route(route: &MulticastRoute) {
    let source = route
        .key
        .source()
        .map_or_else(|| "*".to_string(), |s| s.to_string());
    let origin = match route.source_protocol {
        MulticastSourceProtocol::Static { group_id } => {
            format!("static group_id={group_id}")
        }
    };

    println_nopipe!(
        "({source},{}) underlay={} origin={origin}",
        route.key.group(),
        route.underlay_group,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Parser, error::ErrorKind};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn parse_status(args: &[&str]) -> Result<StatusCommand, clap::Error> {
        let argv = ["mgadm", "--address", "::1", "mrib", "status"]
            .into_iter()
            .chain(args.iter().copied());
        let crate::Commands::Mrib(Commands::Status(cmd)) =
            crate::Cli::try_parse_from(argv)?.command
        else {
            unreachable!("expected mrib status");
        };
        Ok(cmd)
    }

    #[test]
    fn test_status_specific_route() {
        let cmd = parse_status(&["-g", "225.1.2.3"]).unwrap();
        assert_eq!(cmd.group, Some(IpAddr::V4(Ipv4Addr::new(225, 1, 2, 3))));
        assert_eq!(cmd.source, None);
    }

    #[test]
    fn test_status_specific_route_all_flags() {
        let cmd = parse_status(&["-g", "225.1.2.3", "-s", "10.0.0.1"]).unwrap();
        assert_eq!(cmd.group, Some(IpAddr::V4(Ipv4Addr::new(225, 1, 2, 3))));
        assert_eq!(cmd.source, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    }

    #[test]
    fn test_status_specific_route_ipv6() {
        let cmd =
            parse_status(&["--group", "ff0e::1", "--source", "2001:db8::1"])
                .unwrap();
        assert_eq!(
            cmd.group,
            Some(IpAddr::V6(Ipv6Addr::new(0xff0e, 0, 0, 0, 0, 0, 0, 1)))
        );
        assert_eq!(
            cmd.source,
            Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)))
        );
    }

    #[test]
    fn test_status_list_with_af() {
        let cmd = parse_status(&["ipv4"]).unwrap();
        assert_eq!(cmd.group, None);
        assert_eq!(cmd.address_family, Some(AddressFamily::Ipv4));
    }

    #[test]
    fn test_status_list_all() {
        let cmd = parse_status(&[]).unwrap();
        assert_eq!(cmd.group, None);
        assert_eq!(cmd.address_family, None);
        assert_eq!(cmd.source, None);
    }

    #[test]
    fn test_status_filter_combinations() {
        for args in [
            &["-g", "239.1.1.1", "ipv4"][..],
            &["-s", "10.0.0.1", "ipv4"],
        ] {
            let error = parse_status(args).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict, "{args:?}");
        }
        for args in [
            &["-g", "239.1.1.1", "-s", "10.0.0.1"][..],
            &["-s", "10.0.0.1"],
            &["ipv6"],
        ] {
            assert!(parse_status(args).is_ok(), "{args:?} should parse");
        }
    }
}
