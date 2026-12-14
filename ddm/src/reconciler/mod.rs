// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Code shared by the [`crate::transit_reconciler`] and
//! [`crate::server_reconciler`] tasks, which converge the forwarding
//! dataplane onto the desired state held in the [`Db`] using the platform
//! backends in `ddm-lower`. They wake on every database change and on a
//! periodic timer, then apply the full desired state idempotently. The
//! transit reconciler's multicast half also retries pending groups on a
//! shorter timer.
//!
//! Each router kind has its own reconciler: transit routers program the
//! switch ASIC through dendrite and server routers program the illumos
//! kernel and OPTE. Tunnel routes only exist on servers, so only the server
//! reconciler handles them; transits keep tunnel routes in the RIB for
//! redistribution.

use crate::db::MulticastData;
use ddm_lower::dendrite::DesiredMemberInterfaces;
use ddm_lower::{InterfaceName, Route};
use derive_more::Display;
use std::collections::HashSet;
use std::time::Duration;

mod mcast;
mod server;
mod transit;

pub use self::server::ServerReconciler;
pub use self::transit::TransitReconciler;

/// The delay between reconciliation passes when the database is quiet.
///
/// The upstream reconcilers that feed this database (sled-agent, mg-lower) are
/// diff-based and make no writes in steady state. This timer is the only thing
/// that heals dataplane drift and retries failed applies.
pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);

/// The underlay routes implied by a [`DbData`] snapshot.
///
/// The db tracks imported routes per path, but the dataplane only knows
/// (destination, nexthop) vectors. The conversion drops the path and the set
/// collapses the duplicates.
pub(crate) fn desired_underlay(
    imported: &HashSet<crate::db::Route>,
) -> HashSet<Route> {
    imported
        .iter()
        .map(|r| Route {
            dest: r.destination.clear_host(),
            gw: r.nexthop,
            ifname: InterfaceName::new(r.ifname.clone()),
        })
        .collect()
}

/// The underlay groups and interfaces implied by a [`MulticastData`] snapshot.
///
/// Each imported route contributes the interface its advertising peer was
/// discovered on.
pub(crate) fn desired_mcast_interfaces(
    data: &MulticastData,
) -> DesiredMemberInterfaces {
    let mut desired = DesiredMemberInterfaces::new();
    for route in data.imported_mcast.routes() {
        desired
            .entry(route.destination.underlay_group)
            .or_default()
            .insert(InterfaceName::new(route.ifname.clone()));
    }
    desired
}

// Did the database change trigger a watch notification or did we reach a
// periodic timeout.
#[derive(Debug, Clone, Copy, Display)]
enum ReconcilerTrigger {
    WatchNotification,
    Timeout,
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::db::DbData;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_desired_underlay_collapses_paths() {
        let mut data = DbData::default();
        // Two imported routes that differ only in path map to the same
        // dataplane route.
        for path in [vec!["a".to_string()], vec!["b".to_string()]] {
            data.imported.insert(crate::db::Route {
                destination: "fd00:1::/64".parse().unwrap(),
                nexthop: "fe80::1".parse().unwrap(),
                ifname: "cxgbe0".to_string(),
                path,
            });
        }

        let desired = desired_underlay(&data.imported);
        let expected = HashSet::from([Route {
            dest: "fd00:1::/64".parse().unwrap(),
            gw: "fe80::1".parse().unwrap(),
            ifname: InterfaceName::new("cxgbe0"),
        }]);
        assert_eq!(desired, expected);
    }

    #[test]
    fn test_desired_underlay_clears_host_bits() {
        let mut data = DbData::default();
        for dest in ["fd80:252f:7f85:13f0::1/64", "fd80:252f:7f85:13f0::/64"] {
            data.imported.insert(crate::db::Route {
                destination: dest.parse().unwrap(),
                nexthop: "fe80::aa40:25ff:fe4d:1204".parse().unwrap(),
                ifname: "vioif1".to_string(),
                path: vec!["a".to_string()],
            });
        }

        let expected = HashSet::from([Route {
            dest: "fd80:252f:7f85:13f0::/64".parse().unwrap(),
            gw: "fe80::aa40:25ff:fe4d:1204".parse().unwrap(),
            ifname: InterfaceName::new("vioif1"),
        }]);
        assert_eq!(desired_underlay(&data.imported), expected);
    }
}
