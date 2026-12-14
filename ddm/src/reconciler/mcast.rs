// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The multicast half of the transit reconciler, which programs underlay
//! group membership in dendrite from imported multicast routes.

use std::collections::BTreeSet;
use std::net::SocketAddrV6;
use std::time::Duration;

use ddm_api_types_versions::latest::net::UnderlayMulticastIpv6;
use ddm_lower::InterfaceName;
use ddm_lower::dendrite::{
    DendriteBackend, DesiredMemberInterfaces, McastMembershipState,
};
use derive_more::Display;
use slog::Logger;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

use crate::db::{Db, MulticastData};
use crate::reconciler::{RECONCILE_INTERVAL, desired_mcast_interfaces};
use crate::{dbg, inf};

const LOG_TAG: &str = "transit_mcast_reconciler";

/// The delay between retries of pending groups.
///
/// Shorter than the full sweep's [`RECONCILE_INTERVAL`], as a group Nexus
/// creates after its imports have arrived doesn't trigger a
/// database notification.
const MCAST_PENDING_INTERVAL: Duration = Duration::from_secs(10);

/// The kind of membership pass a reconciler wakeup runs.
#[derive(Clone, Copy, Debug, Display)]
enum Pass {
    /// List `dpd` and sweep groups with imports or session members.
    Full,
    /// Retry pending groups only.
    Pending,
    /// Sweep the groups whose desired interfaces changed, plus pending groups.
    Changed,
}

/// A reconciler that programs `Underlay` members of underlay groups in
/// dendrite from imported multicast routes.
pub(crate) struct McastReconciler {
    db: Db,
    backend: DendriteBackend,
    state: McastMembershipState,
    last: DesiredMemberInterfaces,
    log: Logger,
}

impl McastReconciler {
    pub(crate) fn new(
        db: Db,
        dpd_addr: SocketAddrV6,
        session_links: Vec<InterfaceName>,
        log: &Logger,
    ) -> Self {
        Self {
            db,
            backend: DendriteBackend::new(dpd_addr, log),
            state: McastMembershipState::new(session_links, log),
            last: DesiredMemberInterfaces::new(),
            log: log.clone(),
        }
    }

    /// Run passes until the database is dropped. A full sweep runs at startup
    /// and at each [`RECONCILE_INTERVAL`]; pending groups are retried at
    /// each [`MCAST_PENDING_INTERVAL`], and a database change sweeps the
    /// changed set of groups.
    pub(crate) async fn run(mut self) {
        let mut rx = self.db.watch_mcast();
        let mut full = tokio::time::interval(RECONCILE_INTERVAL);
        full.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut retry = tokio::time::interval_at(
            tokio::time::Instant::now() + MCAST_PENDING_INTERVAL,
            MCAST_PENDING_INTERVAL,
        );
        retry.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            let pass = tokio::select! {
                _ = full.tick() => Pass::Full,
                _ = retry.tick() => if rx.has_changed().unwrap_or(false) {
                    Pass::Changed
                } else {
                    Pass::Pending
                },
                changed = rx.changed() => {
                    if changed.is_err() {
                        inf!(
                            self.log,
                            LOG_TAG,
                            "exiting due to db drop (shutdown)"
                        );
                        return;
                    }
                    Pass::Changed
                }
            };
            self.reconcile(&mut rx, pass).await;
            if matches!(pass, Pass::Full) {
                retry.reset();
            }
        }
    }

    /// Reconcile multicast membership for one `pass`.
    async fn reconcile(
        &mut self,
        rx: &mut watch::Receiver<MulticastData>,
        pass: Pass,
    ) {
        let changed = prepare_pass(pass, rx, &mut self.last);
        dbg!(
            self.log,
            LOG_TAG,
            "{} pass: {} desired groups, {} changed",
            pass,
            self.last.len(),
            changed.as_ref().map_or(0, BTreeSet::len),
        );
        self.backend
            .reconcile_mcast_membership(
                &mut self.state,
                &self.last,
                changed.as_ref(),
            )
            .await;
    }
}

fn prepare_pass(
    pass: Pass,
    rx: &mut watch::Receiver<MulticastData>,
    last: &mut DesiredMemberInterfaces,
) -> Option<BTreeSet<UnderlayMulticastIpv6>> {
    match pass {
        Pass::Pending => Some(BTreeSet::new()),
        Pass::Full | Pass::Changed => {
            let desired = desired_mcast_interfaces(&rx.borrow_and_update());
            let changed = matches!(pass, Pass::Changed)
                .then(|| changed_groups(&desired, last));
            *last = desired;
            changed
        }
    }
}

/// The groups whose desired interfaces differ between `desired` and `last`,
/// including groups present in only one of them.
fn changed_groups(
    desired: &DesiredMemberInterfaces,
    last: &DesiredMemberInterfaces,
) -> BTreeSet<UnderlayMulticastIpv6> {
    desired
        .keys()
        .chain(last.keys())
        .filter(|group| desired.get(group) != last.get(group))
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::Ipv6Addr;

    use ddm_api_types::db::MulticastRoute;
    use ddm_api_types::net::{
        ExternalMulticastIp, MulticastDestination, MulticastRouteKey,
    };

    use super::*;
    use crate::db::{MulticastImportSource, MulticastRibUpdate};

    fn underlay(last: u16) -> UnderlayMulticastIpv6 {
        UnderlayMulticastIpv6::new(Ipv6Addr::new(
            0xff04, 0, 0, 0, 0, 0, 0, last,
        ))
        .unwrap()
    }

    fn desired(
        entries: &[(UnderlayMulticastIpv6, &str)],
    ) -> DesiredMemberInterfaces {
        let mut desired = DesiredMemberInterfaces::new();
        for (group, ifname) in entries {
            desired
                .entry(*group)
                .or_default()
                .insert(InterfaceName::new(*ifname));
        }
        desired
    }

    #[test]
    fn pending_pass_leaves_import_notification_unread() {
        let db = Db::new();
        let mut rx = db.watch_mcast();
        let mut last = DesiredMemberInterfaces::new();
        let group = underlay(1);
        let addr =
            ExternalMulticastIp::new("233.252.0.1".parse().unwrap()).unwrap();
        let route = MulticastRoute {
            destination: MulticastDestination {
                key: MulticastRouteKey::any_source(addr).unwrap(),
                underlay_group: group,
            },
            nexthop: "fe80::1".parse().unwrap(),
            ifname: "tfportrear0_0".into(),
            path: vec!["peer".into()],
        };
        db.update_imported_mcast(
            MulticastRibUpdate {
                import: &HashSet::from([route]),
                remove: &HashSet::new(),
                source: MulticastImportSource::Push,
            },
            || true,
        )
        .unwrap();

        assert_eq!(
            prepare_pass(Pass::Pending, &mut rx, &mut last),
            Some(BTreeSet::new())
        );
        assert!(rx.has_changed().unwrap());
        assert!(last.is_empty());
        assert_eq!(
            prepare_pass(Pass::Changed, &mut rx, &mut last),
            Some(BTreeSet::from([group]))
        );
        assert_eq!(last, desired(&[(group, "tfportrear0_0")]));
    }

    #[test]
    fn changed_groups_covers_added_removed_and_modified() {
        let (same, modified, added, removed) =
            (underlay(1), underlay(2), underlay(3), underlay(4));
        let last = desired(&[
            (same, "tfportrear0_0"),
            (modified, "tfportrear0_0"),
            (removed, "tfportrear0_0"),
        ]);
        let current = desired(&[
            (same, "tfportrear0_0"),
            (modified, "tfportrear1_0"),
            (added, "tfportrear0_0"),
        ]);

        assert_eq!(
            changed_groups(&current, &last),
            BTreeSet::from([modified, added, removed])
        );
    }
}
