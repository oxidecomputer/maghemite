// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::net::Ipv6Addr;

use crate::latest::db::MulticastRoute;
use crate::latest::net::MulticastDestination;

impl MulticastRoute {
    // A peer can announce a new path to the same destination on the same
    // link. We treat this as a change to the existing route (hence
    // `PartialEq` and `Hash` ignore `path`).
    fn identity(&self) -> (&MulticastDestination, &Ipv6Addr, &str) {
        (&self.destination, &self.nexthop, &self.ifname)
    }
}

impl PartialEq for MulticastRoute {
    fn eq(&self, other: &Self) -> bool {
        self.identity() == other.identity()
    }
}

impl Eq for MulticastRoute {}

impl std::hash::Hash for MulticastRoute {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.identity().hash(state);
    }
}

impl From<MulticastRoute> for MulticastDestination {
    fn from(x: MulticastRoute) -> Self {
        x.destination
    }
}

#[cfg(test)]
mod tests {
    use std::hash::{DefaultHasher, Hash, Hasher};
    use std::net::Ipv6Addr;

    use crate::latest::db::MulticastRoute;
    use crate::latest::net::{
        ExternalMulticastIp, MulticastDestination, MulticastRouteKey,
        UnderlayMulticastIpv6,
    };

    fn destination(group: &str) -> MulticastDestination {
        MulticastDestination {
            key: MulticastRouteKey::any_source(
                ExternalMulticastIp::new(group.parse().unwrap()).unwrap(),
            )
            .unwrap(),
            underlay_group: UnderlayMulticastIpv6::new(
                "ff04::1".parse().unwrap(),
            )
            .unwrap(),
        }
    }

    fn hash_of(route: &MulticastRoute) -> u64 {
        let mut hasher = DefaultHasher::new();
        route.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn route_identity_is_destination_nexthop_and_ifname() {
        let base = MulticastRoute {
            destination: destination("233.252.0.1"),
            nexthop: Ipv6Addr::LOCALHOST,
            ifname: "test0".into(),
            path: vec!["router-1".into()],
        };

        let mut other_path = base.clone();
        other_path.path = vec!["router-1".into(), "router-2".into()];
        assert_eq!(base, other_path);
        assert_eq!(hash_of(&base), hash_of(&other_path));

        let mut other_ifname = base.clone();
        other_ifname.ifname = "test1".into();

        let other_destination = MulticastRoute {
            destination: destination("233.252.0.2"),
            nexthop: Ipv6Addr::LOCALHOST,
            ifname: "test0".into(),
            path: vec![],
        };
        let other_nexthop = MulticastRoute {
            destination: destination("233.252.0.1"),
            nexthop: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            ifname: "test0".into(),
            path: vec![],
        };
        assert_ne!(base, other_destination);
        assert_ne!(base, other_nexthop);
        assert_ne!(base, other_ifname);
    }
}
