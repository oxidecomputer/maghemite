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
//! redistribution. Likewise only servers give underlay routes a source address,
//! since only the illumos kernel takes one; dendrite has no such notion.

use derive_more::Display;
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

// Did the database change trigger a watch notification or did we reach a
// periodic timeout.
#[derive(Debug, Clone, Copy, Display)]
enum ReconcilerTrigger {
    WatchNotification,
    Timeout,
}

/// Fixtures shared by the reconcilers' tests.
#[cfg(test)]
mod test_util {
    use crate::db::{DbData, Vector};
    use ddm_api_types::admin::UnderlayIpv6Addr;
    use ddm_lower::{InterfaceName, Route};

    pub(super) const BOOTSTRAP_ADDR: &str = "fdb0::1";
    pub(super) const UNDERLAY_ADDR: &str = "fd00:1122:3344:101::1";

    pub(super) fn route(destination: &str, path: &str) -> crate::db::Route {
        crate::db::Route {
            vector: Vector {
                destination: destination.parse().unwrap(),
                nexthop: "fe80::1".parse().unwrap(),
                addrobj_name: "cxgbe0/ll".to_string(),
            },
            path: vec![path.to_string()],
        }
    }

    pub(super) fn dataplane(destination: &str, src: &str) -> Route {
        Route {
            src: Some(src.parse().unwrap()),
            ..sourceless(destination)
        }
    }

    pub(super) fn sourceless(destination: &str) -> Route {
        Route {
            dest: destination.parse().unwrap(),
            gw: "fe80::1".parse().unwrap(),
            ifname: InterfaceName::new("cxgbe0"),
            src: None,
        }
    }

    pub(super) fn data(underlay_addr: Option<&str>) -> DbData {
        let mut data = DbData::new(BOOTSTRAP_ADDR.parse().unwrap());
        data.underlay_addr =
            underlay_addr.map(|a| a.parse::<UnderlayIpv6Addr>().unwrap());
        data
    }
}
