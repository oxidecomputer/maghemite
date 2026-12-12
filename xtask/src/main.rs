// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2025 Oxide Computer Company

use clap::{Parser, Subcommand};
use client_common::eprintln_nopipe;

mod external;
mod prev_release;

#[derive(Debug, Parser)]
struct Xtasks {
    #[command(subcommand)]
    subcommand: XtaskCommands,
}

/// Maghemite xtask support
#[derive(Debug, Subcommand)]
#[clap(name = "xtask")]
enum XtaskCommands {
    /// Manage OpenAPI documents
    Openapi(Box<external::External>),
    /// Point the ddm-*-prev test dependencies at the maghemite commit that
    /// the last shipped Oxide release used (run by Renovate)
    RenovatePrevRelease,
}

#[expect(
    clippy::disallowed_macros,
    reason = "using `#[tokio::main]` in xtasks is fine, as they are not \
     deployed in production"
)]
#[tokio::main]
async fn main() {
    let task = Xtasks::parse();
    if let Err(e) = match task.subcommand {
        XtaskCommands::Openapi(external) => (*external)
            .exec_bin("maghemite-dropshot-apis", "maghemite-dropshot-apis"),
        XtaskCommands::RenovatePrevRelease => prev_release::run().await,
    } {
        eprintln_nopipe!("failed: {e}");
        std::process::exit(-1);
    }
}
