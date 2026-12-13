// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Point the `ddm-*-prev` test dependencies at the maghemite commit that the
//! last shipped Oxide release used.
//!
//! Renovate bumps the release in .github/renovate-last-omicron-release.toml
//! from public release notes (see .github/renovate.json), then runs this xtask
//! through tools/renovate-post-upgrade.sh. The release's maghemite commit comes
//! from omicron's package-manifest.toml at its final candidate tag.

use client_common::println_nopipe;
use octocrab::Octocrab;
use omicron_zone_package::config::{self as package_config, PackageName};
use omicron_zone_package::package::PackageSource;
use serde::Deserialize;
use std::path::Path;
use std::process::{Command, ExitStatus};
use toml_edit::{DocumentMut, Value};

const OWNER: &str = "oxidecomputer";
const OMICRON: &str = "omicron";
const MG_DDM: PackageName = PackageName::new_const("mg-ddm");
const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
const RELEASE_FILE: &str = ".github/renovate-last-omicron-release.toml";
const MANIFEST: &str = "tests/Cargo.toml";
const PREV_DEPS: [&str; 2] =
    ["ddm-admin-client-prev", "ddm-api-types-versions-prev"];

/// Run the pre-release xtask. This determines what maghemite commit the last
/// Omicron release used and updates `ddm-*-prev` dependencies in
/// tests/Cargo.toml accordingly.
pub async fn run() -> Result<(), Error> {
    // Read the current tests cargo manifest.
    let root = Path::new(ROOT);
    let path = root.join(MANIFEST);
    let text = std::fs::read_to_string(&path).map_err(Error::ReadManifest)?;

    // Determine the maghemite commit used in the last omicron release.
    let LastRelease { release } = toml::from_str(
        &std::fs::read_to_string(root.join(RELEASE_FILE))
            .map_err(Error::ReadRelease)?,
    )?;
    let gh = octocrab::instance();
    let tag = omicron_rc_tag(&gh, release).await?;
    let commit = shipped_maghemite_commit(&gh, &tag).await?;
    println_nopipe!(
        "Oxide release {release} ({tag}) shipped maghemite {commit}"
    );

    // Update the tests cargo manifest if necessary.
    let mut doc: DocumentMut = text.parse()?;
    if !set_revs(&mut doc, &commit)? {
        println_nopipe!("{MANIFEST} is up to date");
        return Ok(());
    }
    std::fs::write(&path, doc.to_string()).map_err(Error::WriteManifest)?;

    // Run a cargo check on the new dep. This will also update the lockfile for
    // us.
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        .args(["check", "-p", "mg-tests", "--tests"])
        .current_dir(root)
        .status()
        .map_err(Error::CargoSpawn)?;
    if !status.success() {
        return Err(Error::CargoFailed(status));
    }
    Ok(())
}

/// The release's final candidate tag, e.g. rel/v23/rc1 when rc0 and rc1
/// exist.
async fn omicron_rc_tag(gh: &Octocrab, release: u32) -> Result<String, Error> {
    let prefix = format!("refs/tags/rel/v{release}/rc");
    let refs = gh.git(OWNER, OMICRON).list_matching_refs(&prefix).await?;
    let rc = refs
        .iter()
        .filter_map(|r| r.ref_field.strip_prefix(&prefix)?.parse::<u32>().ok())
        .max()
        .ok_or(Error::NoCandidate(release))?;
    Ok(format!("rel/v{release}/rc{rc}"))
}

/// The maghemite commit that omicron's mg-ddm package uses at `tag`.
async fn shipped_maghemite_commit(
    gh: &Octocrab,
    tag: &str,
) -> Result<String, Error> {
    let text = gh
        .repos(OWNER, OMICRON)
        .get_content()
        .path("package-manifest.toml")
        .r#ref(tag)
        .send()
        .await?
        .take_items()
        .into_iter()
        .next()
        .and_then(|c| c.decoded_content())
        .ok_or_else(|| Error::NoPackageManifest(tag.into()))?;
    let manifest = package_config::parse_manifest(&text)?;
    let package = manifest
        .packages
        .get(&MG_DDM)
        .ok_or_else(|| Error::NoMgDdm(tag.into()))?;
    let PackageSource::Prebuilt { commit, .. } = &package.source else {
        return Err(Error::NotPrebuilt(tag.into()));
    };
    Ok(commit.clone())
}

/// Set `rev` on each `ddm-*-prev` dependency, keeping the file's formatting.
/// Returns whether any rev changed.
fn set_revs(doc: &mut DocumentMut, commit: &str) -> Result<bool, Error> {
    let deps = doc
        .get_mut("dependencies")
        .and_then(|d| d.as_table_like_mut())
        .ok_or(Error::NoDependencies)?;
    let mut changed = false;
    for name in PREV_DEPS {
        let dep = deps
            .get_mut(name)
            .and_then(|d| d.as_table_like_mut())
            .ok_or(Error::NoDependency(name))?;
        let rev = dep
            .get_mut("rev")
            .and_then(|r| r.as_value_mut())
            .ok_or(Error::NoRev(name))?;
        if rev.as_str() == Some(commit) {
            continue;
        }
        let decor = rev.decor().clone();
        *rev = Value::from(commit);
        *rev.decor_mut() = decor;
        changed = true;
    }
    Ok(changed)
}

/// The contents of `RELEASE_FILE`.
#[derive(Deserialize)]
struct LastRelease {
    release: u32,
}

/// Errors that can be encountered when updating `ddm-*-prev` dependencies.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("reading {MANIFEST}: {0}")]
    ReadManifest(std::io::Error),
    #[error("writing {MANIFEST}: {0}")]
    WriteManifest(std::io::Error),
    #[error("parsing {MANIFEST}: {0}")]
    ParseManifest(#[from] toml_edit::TomlError),
    #[error("{MANIFEST} has no [dependencies]")]
    NoDependencies,
    #[error("{MANIFEST} has no {0} dependency table")]
    NoDependency(&'static str),
    #[error("{0} has no rev")]
    NoRev(&'static str),

    #[error("reading {RELEASE_FILE}: {0}")]
    ReadRelease(std::io::Error),
    #[error("parsing {RELEASE_FILE}: {0}")]
    ParseRelease(#[from] toml::de::Error),

    #[error("GitHub API: {0}")]
    GitHub(#[from] octocrab::Error),
    #[error("no omicron tag rel/v{0}/rc*")]
    NoCandidate(u32),

    #[error("parsing omicron package-manifest.toml: {0}")]
    ParsePackageManifest(#[from] package_config::ParseError),
    #[error("no omicron package-manifest.toml at {0}")]
    NoPackageManifest(String),
    #[error("omicron package-manifest.toml at {0} has no mg-ddm package")]
    NoMgDdm(String),
    #[error("mg-ddm at {0} is not a prebuilt package")]
    NotPrebuilt(String),

    #[error("running cargo check: {0}")]
    CargoSpawn(std::io::Error),
    #[error("cargo check of mg-tests failed: {0}")]
    CargoFailed(ExitStatus),
}
