// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Reconcile Dendrite underlay multicast membership from DDM imports.
//!
//! `ddmd`'s transit reconciler supplies the input, i.e., for each underlay
//! group, the interfaces on which the peers behind its imports were
//! discovered.
//!
//! ## Membership Reconciliation
//!
//! The [Nexus multicast RPW] reconciles the switch groups in `dpd` and the
//! MRIB routes in `mgd` that `mg-lower` advertises via DDM. Peer expiry can
//! change a switch's import interfaces while the Nexus group and its MRIB
//! routes stay the same.
//!
//! On a multicast database notification, `ddmd`'s transit reconciler sweeps
//! the groups whose desired interfaces have changed since the last pass.
//! Each pass also retries pending groups (missing groups with members to
//! program, or groups whose last `dpd` read/write failed).
//!
//! Creating a group in `dpd` doesn't notify `ddmd`. We retry pending groups
//! at a `MCAST_PENDING_INTERVAL` (10s in `ddm`) with a read per group.
//!
//! The full sweep runs at startup and at each `RECONCILE_INTERVAL` (30s in
//! `ddm`). It lists `dpd` and covers groups with imports or a session member.
//! After a `ddmd` restart, the listing returns stale session members even for
//! groups without imports. If Nexus recreates a group empty after a `dpd`
//! restart, the sweep restores its session members from imports. If a listing
//! fails, the next pass retries it.
//!
//! `ddmd` writes only `Underlay` members on the rear links configured for
//! its peering sessions with `-a` (i.e., session members), per the ownership
//! rule from [#1032 review]. For example, `-a tfportrear0_0/v6` puts
//! `tfportrear0_0` in the session set even when its peer is down. For each
//! group in the sweep, `ddmd` sets session membership from current imports,
//! even after a restart. Members on other links and `External` members
//! remain as is.
//!
//! `dpd` replaces the full member set on writes. Unicast and tunnel updates
//! can add or remove entries without reading back the full set. However, inline
//! multicast updates would need per-group serialization along with a retry
//! mechanism. The reconciliation sweep provides both mechanisms: a single task
//! resolving groups in sequence and subsequent passes retrying failures.
//! Each pass collapses route updates into at most one read-modify-write
//! per group, avoiding unnecessary writes when the computed member set
//! matches `dpd`.
//!
//! ## Underlay Groups and Membership
//!
//! Each imported `MulticastRoute` in `ddmd` identifies an advertising peer
//! (`nexthop`), and is kept with the interface that peer was discovered on,
//! akin to how unicast routes work. This interface supplies the switch port
//! (`PortId`, with the link fixed at `LinkId(0)` as for unicast routes), while
//! resolved members are deduplicated per underlay group address (the group key
//! in `dpd`). The overlay group is not part of this key.
//!
//! Nexus creates each underlay group and deletes it by tag. Within an existing
//! group, `ddmd` writes the members whose packet copies keep their Geneve
//! encapsulation (`Underlay` in `dpd`) and preserves the members whose copies
//! are decapsulated before delivery (`External`).
//!
//! Rack-originated traffic already carries Geneve encapsulation addressed to
//! the underlay group and bypasses ingress NAT ([Dendrite packet paths]).
//!
//! Writes pass back the tag from the same pass's read, which the
//! [update API] checks against the group's tag, and `ddmd` replaces just
//! the member list while the tag and the group itself remain within Nexus.
//!
//! See [RFD 488] for the multicast architecture.
//!
//! [RFD 488]: https://rfd.shared.oxide.computer/rfd/0488
//! [Nexus multicast RPW]: https://github.com/oxidecomputer/omicron/blob/dce8d982923f37fd912fd0b22594eddd6447cf61/nexus/src/app/background/tasks/multicast/groups.rs#L1103-L1122
//! [#1032 review]: https://github.com/oxidecomputer/maghemite/pull/1032#discussion_r4791044085
//! [Dendrite packet paths]: https://github.com/oxidecomputer/dendrite/blob/ec3d83e5c6b59a8938efc0835be51e88fb6cc406/dpd/src/mcast/mod.rs#L22-L25
//! [update API]: https://github.com/oxidecomputer/dendrite/blob/ec3d83e5c6b59a8938efc0835be51e88fb6cc406/dpd-api/src/lib.rs#L3151-L3167

use std::collections::{BTreeSet, HashMap, HashSet};

use dpd_client::Client;
use dpd_client::types::{
    Direction, LinkId, MulticastGroupMember, MulticastGroupResponse,
    MulticastGroupUnderlayResponse, MulticastGroupUpdateUnderlayEntry, PortId,
};
use dpd_types_versions::latest::mcast::{MulticastTag, UnderlayMulticastIpv6};
use futures::TryStreamExt;
use reqwest::StatusCode;
use slog::{Logger, debug, error, info, warn};
use slog_error_chain::InlineErrorChain;

use super::DendriteBackend;
use crate::InterfaceName;

impl DendriteBackend {
    /// Run a membership sweep over `changed` and pending groups. If `changed`
    /// is `None`, use groups with imports or session members listed by `dpd`.
    ///
    /// Groups outside the sweep are left alone.
    ///
    /// Switch links are resolved on each pass from the interface each route's
    /// peer was discovered on, with only the links in the session set
    /// becoming members.
    ///
    /// The session members come from `ddmd`'s configured address objects, so
    /// they hold across a restart. After a restart, the first full sweep
    /// removes session members no current import derives, and they return as
    /// imports replay (as with unicast routes since [#1027]).
    ///
    /// TODO: Count sweep outcomes (passes, writes, failures, missing groups) in
    /// ddmd's `RouterStats` once the `ddm-router.toml` schema can export them.
    ///
    /// [#1027]: https://github.com/oxidecomputer/maghemite/pull/1027
    pub async fn reconcile_mcast_membership(
        &self,
        state: &mut McastMembershipState,
        desired: &DesiredMemberInterfaces,
        changed: Option<&BTreeSet<UnderlayMulticastIpv6>>,
    ) {
        reconcile_membership(state, desired, changed, &self.client, &self.log)
            .await;
    }
}

async fn reconcile_membership<C: GroupClient>(
    state: &mut McastMembershipState,
    desired: &DesiredMemberInterfaces,
    changed: Option<&BTreeSet<UnderlayMulticastIpv6>>,
    client: &C,
    log: &Logger,
) {
    let groups = match changed {
        Some(changed) if !state.needs_full_sweep => changed.clone(),
        _ => {
            let mut groups: BTreeSet<UnderlayMulticastIpv6> =
                desired.keys().copied().collect();
            groups.extend(changed.into_iter().flatten());
            match client
                .list_session_groups(&state.session_members, log)
                .await
            {
                Some(listed) => {
                    groups.extend(listed);
                    state.needs_full_sweep = false;
                }
                None => state.needs_full_sweep = true,
            }
            groups
        }
    };
    reconcile_groups(state, desired, &groups, client, log).await;
}

/// Reconcile `groups` and the pending groups in `state` against `desired`.
///
/// A group stays pending with the next pass retrying it instead of waiting for
/// the full sweep, when it concludes a pass in either state:
///
/// - It has members resolved from its imports but is missing from `dpd`, e.g.,
///   a group Nexus has yet to create.
/// - Its `dpd` read or write failed, including a write that removes its last
///   set of members.
async fn reconcile_groups<C: GroupClient>(
    state: &mut McastMembershipState,
    desired: &DesiredMemberInterfaces,
    groups: &BTreeSet<UnderlayMulticastIpv6>,
    client: &C,
    log: &Logger,
) {
    // An interface that leaves every import logs again if it comes back.
    let imported: HashSet<&InterfaceName> =
        desired.values().flatten().collect();
    state.unresolved.retain(|ifname| imported.contains(ifname));

    let groups: BTreeSet<UnderlayMulticastIpv6> =
        groups.iter().chain(&state.pending).copied().collect();
    let pending = reconcile_pass(
        &state.session_members,
        &mut state.unresolved,
        desired,
        &groups,
        client,
        log,
    )
    .await;

    for group in pending.missing.difference(&state.pending) {
        warn!(
            log,
            "underlay group has members to program but is missing from dpd \
             (not yet created, or deleted by Nexus while still imported), \
             retrying each pass";
            "group" => %group
        );
    }
    for group in pending.failed.difference(&state.pending) {
        warn!(
            log,
            "underlay group could not be read or written, retrying each pass";
            "group" => %group
        );
    }
    state.pending.clear();
    state.pending.extend(pending.missing);
    state.pending.extend(pending.failed);
}

/// The per-group interfaces whose links may become `Underlay` members.
///
/// Only interfaces on rear switch links configured for `ddmd`'s peering
/// sessions become members. Others, e.g., QSFP links, are filtered out of each
/// pass.
pub type DesiredMemberInterfaces =
    HashMap<UnderlayMulticastIpv6, BTreeSet<InterfaceName>>;

type Members = HashSet<MulticastGroupMember>;

/// Membership state kept by the transit reconciler between passes.
#[derive(Debug)]
pub struct McastMembershipState {
    session_members: Members,
    /// Imported interfaces already logged as unresolved.
    unresolved: HashSet<InterfaceName>,
    /// Groups retried on every pass until they settle.
    pending: BTreeSet<UnderlayMulticastIpv6>,
    /// Full-sweep check, which remains set until a full sweep lists `dpd`.
    needs_full_sweep: bool,
}

impl McastMembershipState {
    pub fn new(
        session_ifnames: impl IntoIterator<Item = InterfaceName>,
        log: &Logger,
    ) -> Self {
        let ifnames: Vec<InterfaceName> = session_ifnames.into_iter().collect();
        let session_members =
            resolve_links(&ifnames, None, &mut HashSet::new(), log)
                .into_values()
                .collect();
        Self {
            session_members,
            unresolved: HashSet::new(),
            pending: BTreeSet::new(),
            needs_full_sweep: true,
        }
    }
}

/// Reconcile each group in `groups`. Returns the groups left pending.
async fn reconcile_pass<C: GroupClient>(
    session_members: &Members,
    unresolved: &mut HashSet<InterfaceName>,
    desired: &DesiredMemberInterfaces,
    groups: &BTreeSet<UnderlayMulticastIpv6>,
    client: &C,
    log: &Logger,
) -> PendingGroups {
    let links = resolve_links(
        groups
            .iter()
            .filter_map(|group| desired.get(group))
            .flatten(),
        Some(session_members),
        unresolved,
        log,
    );

    let mut pending = PendingGroups::default();
    for &group_ip in groups {
        let ifnames = desired.get(&group_ip).into_iter().flatten();
        match reconcile_group(
            group_ip,
            ifnames,
            &links,
            session_members,
            client,
            log,
        )
        .await
        {
            ReconcileOutcome::Confirmed => {}
            ReconcileOutcome::Missing => {
                pending.missing.insert(group_ip);
            }
            ReconcileOutcome::Failed => {
                pending.failed.insert(group_ip);
            }
        }
    }
    pending
}

/// The outcome of reconciliation on a single group.
#[derive(Debug, PartialEq, Eq)]
enum ReconcileOutcome {
    /// The read matched or the write succeeded, or the group is missing with
    /// no members to program.
    Confirmed,
    /// The group is missing from `dpd` while some of its imports still
    /// resolve to members.
    Missing,
    /// A `dpd` read or write failed, and the next pass retries the group.
    Failed,
}

/// Groups to retry on the next pass.
#[derive(Default)]
struct PendingGroups {
    /// Missing from `dpd`, with members to program.
    missing: BTreeSet<UnderlayMulticastIpv6>,
    /// A `dpd` read or write failed.
    failed: BTreeSet<UnderlayMulticastIpv6>,
}

/// The outcome of writing a group's member list to `dpd`.
#[derive(Clone, Copy)]
enum WriteOutcome {
    /// Members were written.
    Updated,
    /// The write failed, and the next pass retries it.
    Failed,
}

/// The outcome of reading a group's state from `dpd`.
#[derive(Clone)]
enum FetchOutcome {
    /// The fetched group exists and its authorization tag and current members
    /// were read without issue.
    Found(MulticastTag, Vec<MulticastGroupMember>),
    /// The fetched group does not exist in `dpd`, possibly because Nexus has
    /// not yet created it or because it was deleted before this operation.
    Missing,
    /// The read failed with the group's state unknown on this pass and the
    /// next pass retrying it.
    Failed,
}

/// The `dpd` group operations used during reconciliation.
///
/// NOTE: tests implement this trait in order to inject failures and pause
/// requests.
trait GroupClient {
    /// Read an underlay group's current members along with its authorization
    /// tag.
    async fn fetch_group(
        &self,
        log: &Logger,
        group_ip: UnderlayMulticastIpv6,
    ) -> FetchOutcome;

    /// Write `members` to an underlay group authorized by its current `tag`.
    async fn write_members(
        &self,
        log: &Logger,
        group_ip: UnderlayMulticastIpv6,
        tag: &MulticastTag,
        members: Vec<MulticastGroupMember>,
    ) -> WriteOutcome;

    /// List the underlay groups in `dpd` that have at least one member in
    /// `session_members`, or `None` if listing fails.
    ///
    /// The list only selects which groups a full sweep reconciles. Each group
    /// still gets its own [`GroupClient::fetch_group`] read. Both calls go
    /// through `dpd`'s `observed_group`, which runs any pending ASIC repair and
    /// reads members back from the ASIC. They differ when that repair fails:
    /// the [list] falls back to the stored group, while the [GET] returns
    /// `McastRepairPending`, which keeps the group pending here.
    ///
    /// [list]: https://github.com/oxidecomputer/dendrite/blob/ec3d83e5c6b59a8938efc0835be51e88fb6cc406/dpd/src/mcast/api.rs#L736-L744
    /// [GET]: https://github.com/oxidecomputer/dendrite/blob/ec3d83e5c6b59a8938efc0835be51e88fb6cc406/dpd/src/mcast/api.rs#L317-L327
    async fn list_session_groups(
        &self,
        session_members: &Members,
        log: &Logger,
    ) -> Option<Vec<UnderlayMulticastIpv6>>;
}

impl GroupClient for Client {
    /// This distinguishes a group that is genuinely missing
    /// (`FetchOutcome::Missing`) from one with state that could not be read
    /// (`FetchOutcome::Failed`) at the time of execution.
    ///
    /// Therefore, a withdrawn group is not dropped from the sweep when
    /// encountering a transient read failure before its members are confirmed
    /// drained.
    async fn fetch_group(
        &self,
        log: &Logger,
        group_ip: UnderlayMulticastIpv6,
    ) -> FetchOutcome {
        match self.multicast_group_get_underlay(&group_ip).await {
            Ok(resp) => {
                let MulticastGroupUnderlayResponse { tag, members, .. } =
                    resp.into_inner();
                MulticastTag::try_from(tag)
                    .map(|tag| FetchOutcome::Found(tag, members))
                    .unwrap_or_else(|e| {
                        debug!(
                            log,
                            "underlay group tag is invalid, retrying next pass";
                            "group" => %group_ip,
                            "error" => %e
                        );
                        FetchOutcome::Failed
                    })
            }
            // The creation and deletion of an underlay group is owned by Nexus,
            // which creates the group before traffic flows toward it.
            //
            // We bypass membership programming until the group exists.
            Err(e) if e.status() == Some(StatusCode::NOT_FOUND) => {
                debug!(
                    log,
                    "underlay group not found in dpd";
                    "group" => %group_ip
                );
                FetchOutcome::Missing
            }
            Err(e) => {
                warn!(
                    log,
                    "failed to get underlay group";
                    "group" => %group_ip,
                    "error" => %InlineErrorChain::new(&e)
                );
                FetchOutcome::Failed
            }
        }
    }

    /// Any failure, including a 404 or a 400 for a retag since being read,
    /// falls into a [`WriteOutcome::Failed`]. `dpd` also returns 404 for a
    /// missing ASIC resource on a group that could still exist, deferring to
    /// the next pass's read to decide whether the group is gone or not.
    async fn write_members(
        &self,
        log: &Logger,
        group_ip: UnderlayMulticastIpv6,
        tag: &MulticastTag,
        members: Vec<MulticastGroupMember>,
    ) -> WriteOutcome {
        let body = MulticastGroupUpdateUnderlayEntry { members };
        match self
            .multicast_group_update_underlay(&group_ip, tag, &body)
            .await
        {
            Ok(_) => WriteOutcome::Updated,
            Err(dpd_client::Error::ErrorResponse(resp))
                if resp.error_code.as_deref()
                    == Some(dpd_client::MCAST_TAG_MISMATCH_ERROR_CODE) =>
            {
                debug!(
                    log,
                    "underlay group tag changed since the read, retrying next \
                     pass";
                    "group" => %group_ip
                );
                WriteOutcome::Failed
            }
            Err(e) => {
                warn!(
                    log,
                    "failed to update underlay group members";
                    "group" => %group_ip,
                    "error" => %InlineErrorChain::new(&e)
                );
                WriteOutcome::Failed
            }
        }
    }

    async fn list_session_groups(
        &self,
        session_members: &Members,
        log: &Logger,
    ) -> Option<Vec<UnderlayMulticastIpv6>> {
        self.multicast_groups_list_stream(None)
            .try_filter_map(|group| async move {
                match group {
                    MulticastGroupResponse::Underlay {
                        group_ip,
                        members,
                        ..
                    } => Ok(members
                        .iter()
                        .any(|member| session_members.contains(member))
                        .then_some(group_ip)),
                    MulticastGroupResponse::External { .. } => Ok(None),
                }
            })
            .try_collect()
            .await
            .inspect_err(|e| {
                warn!(
                    log,
                    "failed to list multicast groups";
                    "error" => %InlineErrorChain::new(e)
                )
            })
            .ok()
    }
}

/// Aggregate one underlay group's desired replication members.
///
/// `ifnames` are the interfaces on which the peers behind an underlay group's
/// imports were discovered.
///
/// Interfaces that don't resolve to a switch link during this pass do not
/// contribute toward membership.
///
/// Members are derived from each import's interface. All distinct downstream
/// links convey distinct interfaces, making each of these its own member.
/// Imports learned over the same link collapse into one member because just
/// one copy out from this link reaches the sled behind it.
fn group_members<'a>(
    ifnames: impl IntoIterator<Item = &'a InterfaceName>,
    links: &HashMap<&InterfaceName, MulticastGroupMember>,
) -> Members {
    ifnames
        .into_iter()
        .filter_map(|ifname| links.get(ifname).cloned())
        .collect()
}

/// Resolve each distinct interface in `imported` to an `Underlay` member once
/// per pass.
///
/// Interfaces are dropped when they don't map to a switch link, map to a
/// non-rear port, or (with `session_members` provided) map to a link outside
/// it.
fn resolve_links<'a>(
    imported: impl IntoIterator<Item = &'a InterfaceName>,
    session_members: Option<&Members>,
    unresolved: &mut HashSet<InterfaceName>,
    log: &Logger,
) -> HashMap<&'a InterfaceName, MulticastGroupMember> {
    let ifnames: BTreeSet<&InterfaceName> = imported.into_iter().collect();

    ifnames
        .into_iter()
        .filter_map(|ifname| {
            let port_id = super::port_id_for_ifname(ifname)
                .inspect_err(|e| {
                    if unresolved.insert(ifname.clone()) {
                        warn!(
                            log,
                            "cannot resolve interface to a switch link, \
                             omitting as multicast member";
                            "ifname" => %ifname,
                            "error" => %e
                        )
                    }
                })
                .ok()?;
            let link_id = LinkId(0);

            // TODO: Before allowing QSFP members, define which external
            // peering links belong in the session member set and how to
            // prevent replication loops across racks (RFD 488).
            if !matches!(port_id, PortId::Rear(_)) {
                if unresolved.insert(ifname.clone()) {
                    info!(
                        log,
                        "omitting multicast member, cross-rack replication \
                         is not supported";
                        "ifname" => %ifname,
                        "port" => %port_id
                    );
                }
                return None;
            }

            let member = MulticastGroupMember {
                port_id,
                link_id,
                direction: Direction::Underlay,
            };
            if session_members.is_some_and(|s| !s.contains(&member)) {
                if unresolved.insert(ifname.clone()) {
                    error!(
                        log,
                        "omitting multicast member on a link outside the \
                         configured session set";
                        "ifname" => %ifname
                    );
                }
                return None;
            }
            unresolved.remove(ifname);
            Some((ifname, member))
        })
        .collect()
}

/// Reconcile an underlay group's members in `dpd` against the interfaces of its
/// imports.
///
/// With desired members `D`, existing members `E` in `dpd`, and session
/// members `S`, the write consists of `D ∪ (E \ S)`.
///
/// # Notes
///
/// - A failed read or write leaves the group pending for the next pass.
/// - A missing group stays pending only if it has members to program.
async fn reconcile_group<'a, C: GroupClient>(
    group_ip: UnderlayMulticastIpv6,
    ifnames: impl IntoIterator<Item = &'a InterfaceName>,
    links: &HashMap<&InterfaceName, MulticastGroupMember>,
    session_members: &Members,
    client: &C,
    log: &Logger,
) -> ReconcileOutcome {
    let desired = group_members(ifnames, links);

    let (tag, existing) = match client.fetch_group(log, group_ip).await {
        FetchOutcome::Found(tag, existing) => {
            (tag, existing.into_iter().collect::<Members>())
        }
        // The group is missing from `dpd` and has 0 members. Nexus has yet
        // to create it, or it has already been deleted.
        //
        // We keep the group around while some of its imports continue
        // resolving to members, giving way for a later pass to program
        // it once it exists.
        FetchOutcome::Missing if desired.is_empty() => {
            return ReconcileOutcome::Confirmed;
        }
        FetchOutcome::Missing => return ReconcileOutcome::Missing,
        FetchOutcome::Failed => return ReconcileOutcome::Failed,
    };

    let mut to_write = &existing - session_members;
    to_write.extend(desired.iter().cloned());
    if to_write == existing {
        return ReconcileOutcome::Confirmed;
    }

    let members: Vec<_> = to_write.into_iter().collect();
    let count = members.len();
    match client.write_members(log, group_ip, &tag, members).await {
        WriteOutcome::Updated => {
            info!(
                log,
                "updated underlay group members";
                "group" => %group_ip,
                "members" => count,
                "from_imports" => desired.len()
            );
            ReconcileOutcome::Confirmed
        }
        WriteOutcome::Failed => ReconcileOutcome::Failed,
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use dpd_client::ClientState;
    use dpd_client::types::LinkId;
    use http_body_util::{BodyExt, Full};
    use hyper::body::{Bytes, Incoming};
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper::{Method, Request, Response};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;

    use super::*;
    use crate::dendrite::DDM_DPD_TAG;

    fn underlay(last: u16) -> UnderlayMulticastIpv6 {
        UnderlayMulticastIpv6::new(Ipv6Addr::new(
            0xff04, 0, 0, 0, 0, 0, 0, last,
        ))
        .unwrap()
    }

    fn desired<'a>(
        entries: impl IntoIterator<Item = (UnderlayMulticastIpv6, &'a str)>,
    ) -> DesiredMemberInterfaces {
        let mut desired = DesiredMemberInterfaces::new();
        for (group, ifname_str) in entries {
            desired.entry(group).or_default().insert(ifname(ifname_str));
        }
        desired
    }

    fn ifname(ifname: &str) -> InterfaceName {
        InterfaceName::new(ifname)
    }

    fn to_ifnames(ifnames: &[&str]) -> Vec<InterfaceName> {
        ifnames.iter().copied().map(ifname).collect()
    }

    fn resolved_members(ifnames: &[&str]) -> Members {
        let log = Logger::root(slog::Discard, slog::o!());
        let ifnames = to_ifnames(ifnames);
        group_members(
            &ifnames,
            &resolve_links(&ifnames, None, &mut HashSet::new(), &log),
        )
    }

    fn rear(port: &str, link: u8) -> (PortId, LinkId) {
        (
            PortId::Rear(dpd_client::types::Rear::try_from(port).unwrap()),
            LinkId(link),
        )
    }

    fn member(port: &str, link: u8) -> MulticastGroupMember {
        let (port_id, link_id) = rear(port, link);
        MulticastGroupMember {
            port_id,
            link_id,
            direction: Direction::Underlay,
        }
    }

    #[test]
    fn resolve_links_bypasses_non_rear_interfaces() {
        let log = Logger::root(slog::Discard, slog::o!());
        let mut unresolved = HashSet::new();

        let ifnames = to_ifnames(&[
            "vioif0",
            "vioif0",
            "bad0",
            "tfportqsfp0_0",
            "tfportrear0_0",
        ]);
        let links = resolve_links(&ifnames, None, &mut unresolved, &log);
        let rear0 = ifname("tfportrear0_0");
        assert_eq!(links, HashMap::from([(&rear0, member("rear0", 0))]));
        assert_eq!(
            unresolved,
            HashSet::from([
                ifname("vioif0"),
                ifname("bad0"),
                ifname("tfportqsfp0_0"),
            ]),
        );
    }

    #[test]
    fn membership_follows_links() {
        let group = underlay(1);
        let both =
            desired([(group, "tfportrear0_0"), (group, "tfportrear1_0")]);
        let one = desired([(group, "tfportrear1_0")]);
        let mock = MockDpd::new(found(Vec::new()), WriteOutcome::Updated);
        let mut state = session_state(&["tfportrear0_0", "tfportrear1_0"]);

        run_sweep(&mut state, &both, &mock);
        run_sweep(&mut state, &one, &mock);
        assert!(state.pending.is_empty());
        let writes = mock.writes();
        assert_eq!(writes.len(), 2);
        assert_eq!(
            set(&writes[0]),
            set(&[member("rear0", 0), member("rear1", 0)])
        );
        assert_eq!(writes[1], vec![member("rear1", 0)]);
    }

    type ListedGroups = Vec<(UnderlayMulticastIpv6, Vec<MulticastGroupMember>)>;

    /// Records write operations and makes successful updates visible to
    /// fetches.
    struct MockDpd {
        fetch: std::sync::Mutex<FetchOutcome>,
        fetch_by_group:
            std::sync::Mutex<HashMap<UnderlayMulticastIpv6, FetchOutcome>>,
        write_outcome: WriteOutcome,
        writes: std::sync::Mutex<
            Vec<(UnderlayMulticastIpv6, Vec<MulticastGroupMember>)>,
        >,
        listed: std::sync::Mutex<Option<ListedGroups>>,
    }

    impl MockDpd {
        fn new(fetch: FetchOutcome, write_outcome: WriteOutcome) -> Self {
            Self {
                fetch: std::sync::Mutex::new(fetch),
                fetch_by_group: std::sync::Mutex::new(HashMap::new()),
                write_outcome,
                writes: std::sync::Mutex::new(Vec::new()),
                listed: std::sync::Mutex::new(Some(ListedGroups::new())),
            }
        }

        fn set_listed(&self, listed: Option<ListedGroups>) {
            *self.listed.lock().unwrap() = listed;
        }

        fn writes(&self) -> Vec<Vec<MulticastGroupMember>> {
            self.group_writes()
                .into_iter()
                .map(|(_, members)| members)
                .collect()
        }

        fn group_writes(
            &self,
        ) -> Vec<(UnderlayMulticastIpv6, Vec<MulticastGroupMember>)> {
            self.writes.lock().unwrap().clone()
        }
    }

    impl GroupClient for MockDpd {
        async fn fetch_group(
            &self,
            _log: &Logger,
            group_ip: UnderlayMulticastIpv6,
        ) -> FetchOutcome {
            let outcome =
                self.fetch_by_group.lock().unwrap().get(&group_ip).cloned();
            outcome.unwrap_or_else(|| self.fetch.lock().unwrap().clone())
        }

        async fn write_members(
            &self,
            _log: &Logger,
            group_ip: UnderlayMulticastIpv6,
            tag: &MulticastTag,
            members: Vec<MulticastGroupMember>,
        ) -> WriteOutcome {
            self.writes
                .lock()
                .unwrap()
                .push((group_ip, members.clone()));

            if matches!(self.write_outcome, WriteOutcome::Updated) {
                self.fetch_by_group.lock().unwrap().insert(
                    group_ip,
                    FetchOutcome::Found(tag.clone(), members),
                );
            }
            self.write_outcome
        }

        async fn list_session_groups(
            &self,
            session_members: &Members,
            _log: &Logger,
        ) -> Option<Vec<UnderlayMulticastIpv6>> {
            self.listed.lock().unwrap().as_ref().map(|groups| {
                groups
                    .iter()
                    .filter(|(_, members)| {
                        members
                            .iter()
                            .any(|member| session_members.contains(member))
                    })
                    .map(|(group, _)| *group)
                    .collect()
            })
        }
    }

    fn found(members: Vec<MulticastGroupMember>) -> FetchOutcome {
        FetchOutcome::Found(MulticastTag::try_from("tag").unwrap(), members)
    }

    fn reconcile(
        group: UnderlayMulticastIpv6,
        ifnames: &[&str],
        session: &[&str],
        mock: &MockDpd,
    ) -> ReconcileOutcome {
        let log = Logger::root(slog::Discard, slog::o!());
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let ifnames = to_ifnames(ifnames);
        let session = resolved_members(session);

        rt.block_on(reconcile_group(
            group,
            &ifnames,
            &resolve_links(&ifnames, Some(&session), &mut HashSet::new(), &log),
            &session,
            mock,
            &log,
        ))
    }

    fn session_state(session: &[&str]) -> McastMembershipState {
        let log = Logger::root(slog::Discard, slog::o!());
        McastMembershipState::new(to_ifnames(session), &log)
    }

    fn run_sweep(
        state: &mut McastMembershipState,
        desired: &DesiredMemberInterfaces,
        mock: &MockDpd,
    ) {
        let log = Logger::root(slog::Discard, slog::o!());
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        rt.block_on(reconcile_membership(state, desired, None, mock, &log));
    }

    fn run_pending(
        state: &mut McastMembershipState,
        desired: &DesiredMemberInterfaces,
        mock: &MockDpd,
    ) {
        let log = Logger::root(slog::Discard, slog::o!());
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let none = BTreeSet::new();
        rt.block_on(reconcile_membership(
            state,
            desired,
            Some(&none),
            mock,
            &log,
        ));
    }

    #[test]
    fn full_sweep_retains_changed_groups_when_list_fails() {
        let group = underlay(1);
        let mock = MockDpd::new(
            found(vec![member("rear0", 0)]),
            WriteOutcome::Updated,
        );
        mock.set_listed(None);
        let mut state = session_state(&["tfportrear0_0"]);
        let log = Logger::root(slog::Discard, slog::o!());
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        let changed = BTreeSet::from([group]);
        rt.block_on(reconcile_membership(
            &mut state,
            &DesiredMemberInterfaces::new(),
            Some(&changed),
            &mock,
            &log,
        ));
        assert_eq!(mock.group_writes(), vec![(group, Vec::new())]);
    }

    #[test]
    fn failed_list_is_retried_on_next_pending_pass() {
        let stale = underlay(1);
        let later = underlay(2);
        let withdrawn = DesiredMemberInterfaces::new();
        let mock = MockDpd::new(
            found(vec![member("rear0", 0)]),
            WriteOutcome::Updated,
        );
        let mut state = session_state(&["tfportrear0_0"]);

        mock.set_listed(None);
        run_sweep(&mut state, &withdrawn, &mock);
        assert!(mock.writes().is_empty());

        mock.set_listed(Some(vec![(stale, vec![member("rear0", 0)])]));
        run_pending(&mut state, &withdrawn, &mock);
        assert_eq!(mock.group_writes(), vec![(stale, Vec::new())]);

        mock.set_listed(Some(vec![(later, vec![member("rear0", 0)])]));
        run_pending(&mut state, &withdrawn, &mock);
        assert_eq!(mock.group_writes(), vec![(stale, Vec::new())]);

        mock.set_listed(None);
        run_sweep(&mut state, &withdrawn, &mock);
        assert_eq!(mock.group_writes(), vec![(stale, Vec::new())]);

        mock.set_listed(Some(vec![(later, vec![member("rear0", 0)])]));
        run_pending(&mut state, &withdrawn, &mock);
        assert_eq!(
            mock.group_writes(),
            vec![(stale, Vec::new()), (later, Vec::new())]
        );
    }

    fn set(members: &[MulticastGroupMember]) -> Members {
        members.iter().cloned().collect()
    }

    #[test]
    fn group_drains_and_returns_across_sweeps() {
        let group = underlay(1);
        let active = desired([(group, "tfportrear0_0")]);
        let withdrawn = DesiredMemberInterfaces::new();
        let mock = MockDpd::new(
            found(vec![member("rear0", 0)]),
            WriteOutcome::Updated,
        );

        let mut state = session_state(&["tfportrear0_0"]);

        run_sweep(&mut state, &active, &mock);
        assert!(mock.writes().is_empty());

        mock.set_listed(Some(vec![(group, vec![member("rear0", 0)])]));
        run_sweep(&mut state, &withdrawn, &mock);
        assert_eq!(mock.writes(), vec![Vec::<MulticastGroupMember>::new()]);

        mock.set_listed(Some(vec![(group, Vec::new())]));
        run_sweep(&mut state, &active, &mock);
        assert!(state.pending.is_empty());
        assert_eq!(mock.writes(), vec![Vec::new(), vec![member("rear0", 0)]]);
    }

    #[test]
    fn existing_members_are_kept_on_addition() {
        let group = underlay(1);
        let mock = MockDpd::new(
            found(vec![member("rear1", 0), external("qsfp0", 0)]),
            WriteOutcome::Updated,
        );

        let session = ["tfportrear0_0"];
        assert_eq!(
            reconcile(group, &["tfportrear0_0"], &session, &mock),
            ReconcileOutcome::Confirmed
        );
        let writes = mock.writes();
        assert_eq!(writes.len(), 1);
        assert_eq!(
            set(&writes[0]),
            set(&[
                member("rear0", 0),
                member("rear1", 0),
                external("qsfp0", 0)
            ])
        );

        assert_eq!(
            reconcile(group, &["tfportrear0_0"], &session, &mock),
            ReconcileOutcome::Confirmed
        );
        assert_eq!(mock.writes().len(), 1);
    }

    fn list_response(
        group: UnderlayMulticastIpv6,
        members: &[MulticastGroupMember],
        unavailable: bool,
    ) -> Response<Full<Bytes>> {
        let (status, body) = if unavailable {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({
                    "message": "list unavailable",
                    "request_id": "test",
                }),
            )
        } else {
            (
                StatusCode::OK,
                serde_json::json!({
                    "items": [{
                        "kind": "underlay",
                        "group_ip": group,
                        "tag": "tag",
                        "external_group_id": 100,
                        "underlay_group_id": 101,
                        "members": members,
                    }],
                    "next_page": null,
                }),
            )
        };
        Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap()
    }

    #[tokio::test]
    async fn transport_failure_retries_removal() {
        read_failure_retries_removal(None).await;
    }

    #[tokio::test]
    async fn http_503_retries_removal() {
        read_failure_retries_removal(Some(StatusCode::SERVICE_UNAVAILABLE))
            .await;
    }

    async fn read_failure_retries_removal(failure_status: Option<StatusCode>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let log = Logger::root(slog::Discard, slog::o!());
        let client = Client::new(
            &format!("http://{}", listener.local_addr().unwrap()),
            ClientState {
                tag: DDM_DPD_TAG.into(),
                log: log.clone(),
            },
        )
        .unwrap();
        let group = underlay(1);
        let rear0 = member("rear0", 0);
        let rear0_stale = rear0.clone();
        let preserved = external("qsfp0", 0);
        let members =
            std::sync::Mutex::new(vec![rear0.clone(), preserved.clone()]);
        let unavailable = AtomicBool::new(false);
        let list_unavailable = AtomicBool::new(false);
        let failures = AtomicUsize::new(0);
        let writes = AtomicUsize::new(0);

        let server = async {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                if failure_status.is_none()
                    && unavailable.load(Ordering::Relaxed)
                {
                    failures.fetch_add(1, Ordering::Relaxed);
                    drop(socket);
                    continue;
                }

                let service = service_fn(|request: Request<Incoming>| async {
                    if request.uri().path() == "/multicast/groups" {
                        assert_eq!(request.method(), Method::GET);
                        return Ok::<_, Infallible>(list_response(
                            group,
                            &members.lock().unwrap(),
                            list_unavailable.load(Ordering::Relaxed),
                        ));
                    }
                    assert_eq!(
                        request.uri().path(),
                        format!("/multicast/underlay-groups/{group}")
                    );
                    if let Some(status) = failure_status
                        .filter(|_| unavailable.load(Ordering::Relaxed))
                    {
                        assert_eq!(request.method(), Method::GET);
                        failures.fetch_add(1, Ordering::Relaxed);
                        let body = serde_json::json!({
                            "message": "multicast group repair failed",
                            "request_id": "test",
                        });
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body.to_string())))
                                .unwrap(),
                        );
                    }
                    if request.method() == Method::PUT {
                        assert_eq!(request.uri().query(), Some("tag=tag"));
                        let body = request
                            .into_body()
                            .collect()
                            .await
                            .unwrap()
                            .to_bytes();
                        let update: MulticastGroupUpdateUnderlayEntry =
                            serde_json::from_slice(&body).unwrap();
                        *members.lock().unwrap() = update.members;
                        writes.fetch_add(1, Ordering::Relaxed);
                    } else {
                        assert_eq!(request.method(), Method::GET);
                    }
                    let body =
                        serde_json::to_vec(&MulticastGroupUnderlayResponse {
                            group_ip: group,
                            tag: "tag".into(),
                            external_group_id: 100,
                            underlay_group_id: 101,
                            members: members.lock().unwrap().clone(),
                        })
                        .unwrap();
                    Ok::<_, Infallible>(
                        Response::builder()
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                });
                http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(socket), service)
                    .await
                    .unwrap();
            }
        };

        let check = async {
            let imported = desired([(group, "tfportrear0_0")]);
            let withdrawn = DesiredMemberInterfaces::new();
            let mut state = session_state(&["tfportrear0_0"]);

            reconcile_membership(&mut state, &imported, None, &client, &log)
                .await;
            assert!(state.pending.is_empty());
            assert_eq!(writes.load(Ordering::Relaxed), 0);

            unavailable.store(true, Ordering::Relaxed);
            reconcile_membership(
                &mut state,
                &withdrawn,
                Some(&BTreeSet::from([group])),
                &client,
                &log,
            )
            .await;
            assert!(failures.load(Ordering::Relaxed) > 0);
            assert_eq!(state.pending, BTreeSet::from([group]));
            assert_eq!(
                set(&members.lock().unwrap()),
                set(&[rear0, preserved.clone()])
            );
            assert_eq!(writes.load(Ordering::Relaxed), 0);

            unavailable.store(false, Ordering::Relaxed);
            reconcile_membership(
                &mut state,
                &withdrawn,
                Some(&BTreeSet::new()),
                &client,
                &log,
            )
            .await;
            assert!(state.pending.is_empty());
            assert_eq!(
                set(&members.lock().unwrap()),
                set(std::slice::from_ref(&preserved))
            );
            assert_eq!(writes.load(Ordering::Relaxed), 1);

            *members.lock().unwrap() =
                vec![rear0_stale.clone(), preserved.clone()];
            list_unavailable.store(true, Ordering::Relaxed);
            reconcile_membership(&mut state, &withdrawn, None, &client, &log)
                .await;
            assert!(state.pending.is_empty());
            assert_eq!(writes.load(Ordering::Relaxed), 1);

            list_unavailable.store(false, Ordering::Relaxed);
            reconcile_membership(&mut state, &withdrawn, None, &client, &log)
                .await;
            assert!(state.pending.is_empty());
            assert_eq!(set(&members.lock().unwrap()), set(&[preserved]));
            assert_eq!(writes.load(Ordering::Relaxed), 2);
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                _ = server => panic!("test DPD server exited"),
                _ = check => {}
            }
        })
        .await
        .expect("removal did not recover after the read failure");
    }

    #[test]
    fn unresolved_interface_removes_session_member() {
        let group = underlay(1);
        let mock = MockDpd::new(
            found(vec![member("rear0", 0)]),
            WriteOutcome::Updated,
        );

        assert_eq!(
            reconcile(group, &["vioif0"], &["tfportrear0_0"], &mock),
            ReconcileOutcome::Confirmed
        );
        assert_eq!(mock.writes(), vec![Vec::<MulticastGroupMember>::new()]);
    }

    #[test]
    fn only_session_members_are_removed() {
        let group = underlay(1);
        let mock = MockDpd::new(
            found(vec![
                member("rear0", 0),
                member("rear1", 0),
                member("rear2", 0),
                external("qsfp0", 0),
            ]),
            WriteOutcome::Updated,
        );

        assert_eq!(
            reconcile(
                group,
                &["tfportrear0_0"],
                &["tfportrear0_0", "tfportrear1_0"],
                &mock,
            ),
            ReconcileOutcome::Confirmed
        );
        let writes = mock.writes();
        assert_eq!(writes.len(), 1);
        assert_eq!(
            set(&writes[0]),
            set(&[
                member("rear0", 0),
                member("rear2", 0),
                external("qsfp0", 0)
            ])
        );
    }

    fn external(port: &str, link: u8) -> MulticastGroupMember {
        MulticastGroupMember {
            port_id: PortId::Qsfp(
                dpd_client::types::Qsfp::try_from(port).unwrap(),
            ),
            link_id: LinkId(link),
            direction: Direction::External,
        }
    }

    #[test]
    fn group_outcomes_are_independent() {
        let retried = underlay(1);
        let missing = underlay(2);
        let readable = underlay(3);
        let imported = desired([
            (retried, "tfportrear0_0"),
            (missing, "tfportrear0_0"),
            (readable, "tfportrear2_0"),
        ]);
        let mock = MockDpd::new(found(Vec::new()), WriteOutcome::Updated);
        mock.fetch_by_group.lock().unwrap().extend([
            (retried, FetchOutcome::Failed),
            (missing, FetchOutcome::Missing),
            (readable, found(vec![member("rear1", 0)])),
        ]);

        let mut state = session_state(&["tfportrear0_0", "tfportrear2_0"]);
        run_sweep(&mut state, &imported, &mock);
        assert_eq!(state.pending, BTreeSet::from([retried, missing]));
        let writes = mock.group_writes();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, readable);
        assert_eq!(
            set(&writes[0].1),
            set(&[member("rear1", 0), member("rear2", 0)])
        );
    }

    fn partial_pass(
        state: &mut McastMembershipState,
        desired: &DesiredMemberInterfaces,
        groups: &[UnderlayMulticastIpv6],
        mock: &MockDpd,
    ) {
        let log = Logger::root(slog::Discard, slog::o!());
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let groups = groups.iter().copied().collect();
        rt.block_on(reconcile_groups(state, desired, &groups, mock, &log));
    }

    #[test]
    fn partial_pass_bypasses_other_groups() {
        let changed = underlay(1);
        let untouched = underlay(2);
        let mock = MockDpd::new(found(Vec::new()), WriteOutcome::Updated);
        let mut state = session_state(&["tfportrear0_0", "tfportrear1_0"]);

        partial_pass(
            &mut state,
            &desired([
                (changed, "tfportrear0_0"),
                (untouched, "tfportrear1_0"),
            ]),
            &[changed],
            &mock,
        );

        assert_eq!(
            mock.group_writes(),
            vec![(changed, vec![member("rear0", 0)])]
        );
    }

    #[test]
    fn missing_group_is_retried_on_next_partial_pass() {
        let group = underlay(1);
        let imported = desired([(group, "tfportrear0_0")]);
        let mock = MockDpd::new(FetchOutcome::Missing, WriteOutcome::Updated);
        let mut state = session_state(&["tfportrear0_0"]);

        partial_pass(&mut state, &imported, &[group], &mock);
        assert_eq!(state.pending, BTreeSet::from([group]));
        assert!(mock.writes().is_empty());

        *mock.fetch.lock().unwrap() = found(Vec::new());
        partial_pass(&mut state, &imported, &[], &mock);
        assert!(state.pending.is_empty());
        assert_eq!(mock.writes(), vec![vec![member("rear0", 0)]]);
    }

    #[test]
    fn group_without_resolvable_members_not_pending() {
        let existing = underlay(1);
        let missing = underlay(2);
        let imported =
            desired([(existing, "tfportqsfp0_0"), (missing, "vioif0")]);
        let mock = MockDpd::new(found(Vec::new()), WriteOutcome::Updated);
        mock.fetch_by_group
            .lock()
            .unwrap()
            .insert(missing, FetchOutcome::Missing);
        let mut state = session_state(&["tfportrear0_0"]);

        partial_pass(&mut state, &imported, &[existing, missing], &mock);
        assert!(state.pending.is_empty());
        assert!(mock.writes().is_empty());
    }

    #[test]
    fn import_on_non_session_rear_link_is_never_written() {
        let group = underlay(1);
        let imported = desired([(group, "tfportrear1_0")]);
        let mock = MockDpd::new(found(Vec::new()), WriteOutcome::Updated);
        let mut state = session_state(&["tfportrear0_0"]);

        partial_pass(&mut state, &imported, &[group], &mock);
        assert!(state.pending.is_empty());
        assert!(mock.writes().is_empty());
        assert_eq!(state.unresolved, HashSet::from([ifname("tfportrear1_0")]));
    }

    #[test]
    fn failed_removal_is_retried_on_next_partial_pass() {
        let group = underlay(1);
        let mut mock =
            MockDpd::new(found(vec![member("rear0", 0)]), WriteOutcome::Failed);
        let mut state = session_state(&["tfportrear0_0"]);
        let withdrawn = DesiredMemberInterfaces::new();

        partial_pass(&mut state, &withdrawn, &[group], &mock);
        assert_eq!(state.pending, BTreeSet::from([group]));

        mock.write_outcome = WriteOutcome::Updated;
        partial_pass(&mut state, &withdrawn, &[], &mock);
        assert!(state.pending.is_empty());
        assert_eq!(
            mock.writes(),
            vec![Vec::<MulticastGroupMember>::new(), Vec::new()]
        );
    }

    #[test]
    fn failed_read_is_retried_on_next_partial_pass() {
        let group = underlay(1);
        let imported = desired([(group, "tfportrear1_0")]);
        let mock = MockDpd::new(FetchOutcome::Failed, WriteOutcome::Updated);
        let mut state = session_state(&["tfportrear0_0", "tfportrear1_0"]);

        partial_pass(&mut state, &imported, &[group], &mock);
        assert_eq!(state.pending, BTreeSet::from([group]));
        assert!(mock.writes().is_empty());

        *mock.fetch.lock().unwrap() = found(vec![member("rear0", 0)]);
        partial_pass(&mut state, &imported, &[], &mock);
        assert!(state.pending.is_empty());
        assert_eq!(mock.writes(), vec![vec![member("rear1", 0)]]);
    }

    #[test]
    fn partial_pass_keeps_unresolved_interfaces_skipped() {
        let group = underlay(1);
        let skipped = underlay(2);
        let mock = MockDpd::new(found(Vec::new()), WriteOutcome::Updated);
        let mut state = session_state(&["tfportrear0_0"]);
        state.unresolved = HashSet::from([
            ifname("tfportrear0_0"),
            ifname("vioif9"),
            ifname("vioif7"),
        ]);

        partial_pass(
            &mut state,
            &desired([(group, "tfportrear0_0"), (skipped, "vioif9")]),
            &[group],
            &mock,
        );

        assert_eq!(state.unresolved, HashSet::from([ifname("vioif9")]));
    }
}
