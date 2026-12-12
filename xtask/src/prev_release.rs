// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/
//
// Copyright 2026 Oxide Computer Company

//! Point the ddm-*-prev test dependencies at the maghemite commit that the
//! last shipped Oxide release used.
//!
//! Renovate bumps the `# oxide-release: N` marker in tests/Cargo.toml from the
//! release notes (see .github/renovate.json), then runs this through
//! tools/renovate-post-upgrade.sh. The commit comes from omicron's
//! package-manifest.toml at the release's final candidate tag.

use anyhow::{Context, Result, ensure};
use client_common::println_nopipe;
use serde::Deserialize;
use std::path::Path;
use std::process::{Command, Stdio};
use toml_edit::{DocumentMut, Value};

const OMICRON: &str = "https://github.com/oxidecomputer/omicron";
const MAGHEMITE: &str = "https://github.com/oxidecomputer/maghemite";
const MANIFEST: &str = "tests/Cargo.toml";
const MARKER: &str = "# oxide-release: ";
const PREV_DEPS: [&str; 2] =
    ["ddm-admin-client-prev", "ddm-api-types-versions-prev"];

/// The parts of omicron's package-manifest.toml we read. Deserialization
/// fails if mg-ddm is missing or is no longer a prebuilt maghemite package.
#[derive(Deserialize)]
struct PackageManifest {
    package: Packages,
}

#[derive(Deserialize)]
struct Packages {
    #[serde(rename = "mg-ddm")]
    mg_ddm: Package,
}

#[derive(Deserialize)]
struct Package {
    source: Source,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Source {
    Prebuilt { repo: String, commit: String },
}

pub async fn run() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("xtask has no parent directory")?;
    let path = root.join(MANIFEST);
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("reading {}", path.display()))?;

    let release = release_marker(&text)?;
    let tag = final_candidate(release)?;
    let commit = shipped_commit(&tag).await?;
    println_nopipe!(
        "Oxide release {release} ({tag}) shipped maghemite {commit}"
    );

    let mut doc: DocumentMut = text
        .parse()
        .with_context(|| format!("parsing {MANIFEST}"))?;
    set_revs(&mut doc, &commit)?;
    std::fs::write(&path, doc.to_string())
        .with_context(|| format!("writing {}", path.display()))?;

    // Re-resolve the lockfile for the new revs without updating anything
    // else.
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        .args(["metadata", "--format-version", "1"])
        .current_dir(root)
        .stdout(Stdio::null())
        .status()
        .context("running cargo metadata")?;
    ensure!(status.success(), "cargo metadata failed: {status}");
    Ok(())
}

/// The release number from the single `# oxide-release: N` line.
fn release_marker(text: &str) -> Result<u32> {
    let markers: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix(MARKER))
        .collect();
    let [n] = markers[..] else {
        anyhow::bail!(
            "expected one `{MARKER}N` line in {MANIFEST}, found {}",
            markers.len()
        );
    };
    n.trim()
        .parse()
        .with_context(|| format!("bad oxide-release marker {n:?}"))
}

/// The release's final candidate tag, e.g. rel/v23/rc1 when rc0 and rc1
/// exist.
fn final_candidate(release: u32) -> Result<String> {
    let prefix = format!("refs/tags/rel/v{release}/rc");
    let out = Command::new("git")
        .args(["ls-remote", "--tags", "--refs", OMICRON])
        .arg(format!("rel/v{release}/rc*"))
        .output()
        .context("running git ls-remote")?;
    ensure!(
        out.status.success(),
        "git ls-remote {OMICRON} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rc = String::from_utf8(out.stdout)
        .context("git ls-remote output is not UTF-8")?
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .filter_map(|(_, r)| r.strip_prefix(&prefix)?.parse::<u32>().ok())
        .max()
        .with_context(|| format!("no omicron tag rel/v{release}/rc*"))?;
    Ok(format!("rel/v{release}/rc{rc}"))
}

/// The maghemite commit that omicron's mg-ddm package uses at `tag`.
async fn shipped_commit(tag: &str) -> Result<String> {
    let url = format!(
        "https://raw.githubusercontent.com/oxidecomputer/omicron/{tag}/\
         package-manifest.toml"
    );
    let text = reqwest::get(&url)
        .await
        .and_then(|r| r.error_for_status())
        .with_context(|| format!("fetching {url}"))?
        .text()
        .await
        .with_context(|| format!("reading {url}"))?;
    let manifest: PackageManifest = toml::from_str(&text)
        .with_context(|| format!("parsing package-manifest.toml at {tag}"))?;
    let Source::Prebuilt { repo, commit } = manifest.package.mg_ddm.source;
    ensure!(repo == "maghemite", "mg-ddm at {tag} comes from {repo:?}");
    ensure!(
        commit.len() == 40
            && commit
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "mg-ddm at {tag} has malformed commit {commit:?}"
    );
    Ok(commit)
}

/// Set `rev` on each ddm-*-prev dependency, keeping the file's formatting.
fn set_revs(doc: &mut DocumentMut, commit: &str) -> Result<()> {
    let deps = doc
        .get_mut("dependencies")
        .and_then(|d| d.as_table_like_mut())
        .with_context(|| format!("{MANIFEST} has no [dependencies]"))?;
    for name in PREV_DEPS {
        let dep = deps
            .get_mut(name)
            .and_then(|d| d.as_table_like_mut())
            .with_context(|| format!("no {name} table in {MANIFEST}"))?;
        let git = dep.get("git").and_then(|g| g.as_str());
        ensure!(
            git == Some(MAGHEMITE),
            "{name} is not a git dependency on {MAGHEMITE}"
        );
        let rev = dep
            .get_mut("rev")
            .and_then(|r| r.as_value_mut())
            .with_context(|| format!("{name} has no rev"))?;
        let decor = rev.decor().clone();
        *rev = Value::from(commit);
        *rev.decor_mut() = decor;
    }
    Ok(())
}
