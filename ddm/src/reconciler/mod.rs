// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Code shared by [`TransitReconciler`] and [`ServerReconciler`]. Both
//! subscribe to unicast updates via [`crate::db::Db::watch`]. On each
//! notification or timer tick, the reconciler uses its `ddm-lower` backend
//! to add missing routes and remove stale ones.
//!
//! Transit routers program underlay routes in the switch ASIC via Dendrite.
//! They retain learned tunnel origins for pull responses to other peers.
//! Server routers program underlay routes in the illumos kernel and tunnel
//! routes in OPTE.

use ddm_lower::{InterfaceName, Route};
use derive_more::Display;
use std::collections::HashSet;
use std::time::Duration;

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

/// The underlay routes implied by a [`crate::db::UnicastDbData`] snapshot.
///
/// The RIB tracks routes per path. We drop the path and clear the
/// destination's host bits, and then deduplicate by prefix, nexthop, and
/// interface.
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
    use crate::db::UnicastDbData;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_desired_underlay_collapses_paths() {
        let mut data = UnicastDbData::default();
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
        let mut data = UnicastDbData::default();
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
