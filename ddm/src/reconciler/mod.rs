// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Code shared by the [`crate::transit_reconciler`] and
//! [`crate::server_reconciler`] tasks, which converge the forwarding
//! dataplane onto the desired state held in the [`Db`] using the platform
//! backends in `ddm-lower`. They wake on every database change and on a
//! periodic timer, then apply the full desired state idempotently.
//!
//! Each router kind has its own reconciler: transit routers program the
//! switch ASIC through dendrite and server routers program the illumos
//! kernel and OPTE. Tunnel routes only exist on servers, so only the server
//! reconciler handles them; transits keep tunnel routes in the RIB for
//! redistribution.

use crate::db::DbData;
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

/// The underlay routes implied by a [`DbData`] snapshot.
///
/// The db tracks imported underlay and bootstrap routes per path, but the
/// dataplane only knows (destination, nexthop) vectors, and forwards both
/// kinds of route the same way. The conversion drops the path and kind, and
/// the set collapses the duplicates.
pub(crate) fn desired_underlay(data: &DbData) -> HashSet<Route> {
    data.imported_underlay
        .iter()
        .chain(&data.imported_bootstrap)
        .map(|r| Route {
            dest: r.destination.clear_host(),
            gw: r.nexthop,
            // An illumos address object is named <interface>/<tag>.
            ifname: InterfaceName::new(
                r.addrobj_name
                    .split_once('/')
                    .map_or(r.addrobj_name.as_str(), |(ifname, _)| ifname),
            ),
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
    use ddm_api_types::admin::PrefixKind;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_desired_underlay_collapses_paths() {
        let mut data = DbData::default();
        // Imported routes that differ only in path or kind map to the same
        // dataplane route, on the interface of their address object.
        let route = |path: &str, kind| crate::db::Route {
            destination: "fd00:1::/64".parse().unwrap(),
            nexthop: "fe80::1".parse().unwrap(),
            addrobj_name: "cxgbe0/ll".to_string(),
            path: vec![path.to_string()],
            kind,
        };
        data.imported_underlay
            .insert(route("a", PrefixKind::Underlay));
        data.imported_underlay
            .insert(route("b", PrefixKind::Underlay));
        data.imported_bootstrap
            .insert(route("a", PrefixKind::Bootstrap));

        let desired = desired_underlay(&data);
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
            data.imported_underlay.insert(crate::db::Route {
                destination: dest.parse().unwrap(),
                nexthop: "fe80::aa40:25ff:fe4d:1204".parse().unwrap(),
                addrobj_name: "vioif1/ll".to_string(),
                path: vec!["a".to_string()],
                kind: PrefixKind::Underlay,
            });
        }

        let expected = HashSet::from([Route {
            dest: "fd80:252f:7f85:13f0::/64".parse().unwrap(),
            gw: "fe80::aa40:25ff:fe4d:1204".parse().unwrap(),
            ifname: InterfaceName::new("vioif1"),
        }]);
        assert_eq!(desired_underlay(&data), expected);
    }
}
