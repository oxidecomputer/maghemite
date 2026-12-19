// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::HashSet;

use ddm_protocol::v3::{MulticastPathVector, MulticastUpdate};

use crate::db::MulticastPathSnapshot;

pub(crate) fn refresh_multicast_update(
    mut update: MulticastUpdate,
    paths: &MulticastPathSnapshot,
    path_element: Option<&str>,
) -> MulticastUpdate {
    let dsts: HashSet<_> = update
        .announce
        .drain()
        .chain(update.withdraw.drain())
        .map(|pv| pv.destination)
        .collect();

    for dst in dsts {
        let Some(path) = paths.advertised_path(&dst) else {
            update.withdraw.insert(MulticastPathVector {
                destination: dst,
                path: Vec::new(),
            });
            continue;
        };
        let mut path = path.to_vec();
        if let Some(element) = path_element {
            path.push(element.to_owned());
        }
        update.announce.insert(MulticastPathVector {
            destination: dst,
            path,
        });
    }

    update
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::Ipv6Addr;

    use ddm_api_types::db::MulticastRoute;
    use ddm_api_types::net::{
        ExternalMulticastIp, MulticastRouteKey, UnderlayMulticastIpv6,
    };
    use ddm_protocol::v3::{
        MulticastDestination, MulticastPathVector, MulticastUpdate,
    };

    use super::refresh_multicast_update;
    use crate::db::{Db, MulticastPathSnapshot, MulticastPeer};

    const LOCAL: &str = "local";

    fn destination(group: &str, underlay: &str) -> MulticastDestination {
        MulticastDestination {
            key: MulticastRouteKey::any_source(
                ExternalMulticastIp::new(group.parse().unwrap()).unwrap(),
            )
            .unwrap(),
            underlay_group: UnderlayMulticastIpv6::new(
                underlay.parse().unwrap(),
            )
            .unwrap(),
        }
    }

    fn route(
        destination: MulticastDestination,
        last: u16,
        path: &[&str],
    ) -> MulticastRoute {
        MulticastRoute {
            destination,
            nexthop: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last),
            ifname: "test0".into(),
            path: path.iter().map(|id| id.to_string()).collect(),
        }
    }

    fn vector(
        destination: MulticastDestination,
        path: &[&str],
    ) -> MulticastPathVector {
        MulticastPathVector {
            destination,
            path: path.iter().map(|id| id.to_string()).collect(),
        }
    }

    fn import(db: &Db, routes: &HashSet<MulticastRoute>) {
        db.update_imported_mcast(routes, &HashSet::new());
    }

    fn path_snapshot(
        imported: HashSet<MulticastRoute>,
        originated: HashSet<MulticastDestination>,
    ) -> MulticastPathSnapshot {
        let db = Db::new();
        db.originate_mcast(&originated);
        import(&db, &imported);

        let dsts = imported
            .iter()
            .map(|route| &route.destination)
            .chain(&originated);
        db.snapshot_mcast_paths(dsts, MulticastPeer::NO_PEER)
    }

    #[test]
    fn local_destination_preferred_over_imported() {
        let d = destination("233.252.0.1", "ff04::1");
        let imported = HashSet::from([route(d, 2, &["remote"])]);
        let remaining = path_snapshot(imported, HashSet::from([d]));

        let update = refresh_multicast_update(
            MulticastUpdate::withdraw(HashSet::from([vector(
                d,
                &["withdrawn"],
            )])),
            &remaining,
            Some(LOCAL),
        );

        assert!(update.withdraw.is_empty());
        assert_eq!(update.announce, HashSet::from([vector(d, &[LOCAL])]));
    }

    #[test]
    fn server_refresh_sends_empty_paths() {
        let originated = destination("233.252.0.1", "ff04::1");
        let withdrawn = destination("233.252.0.2", "ff04::2");
        let db = Db::new();
        db.originate_mcast(&HashSet::from([originated, withdrawn]));
        let imported = HashSet::from([
            route(originated, 2, &["remote"]),
            route(withdrawn, 2, &["remote"]),
        ]);
        import(&db, &imported);
        db.withdraw_mcast(&HashSet::from([withdrawn]));
        assert_eq!(db.imported_mcast(), imported);

        let paths = db.snapshot_local_mcast_paths([&originated, &withdrawn]);

        let update = refresh_multicast_update(
            MulticastUpdate {
                announce: HashSet::from([vector(originated, &["stale"])]),
                withdraw: HashSet::from([vector(withdrawn, &["stale"])]),
            },
            &paths,
            None,
        );

        assert_eq!(update.announce, HashSet::from([vector(originated, &[])]));
        assert_eq!(update.withdraw, HashSet::from([vector(withdrawn, &[])]));
    }

    #[test]
    fn refresh_uses_current_paths() {
        let reachable = destination("233.252.0.1", "ff04::1");
        let withdrawn = destination("233.252.0.2", "ff04::2");
        let no_path = destination("233.252.0.3", "ff04::3");
        let paths = path_snapshot(
            HashSet::from([route(withdrawn, 2, &["remaining"])]),
            HashSet::from([reachable]),
        );

        let update = refresh_multicast_update(
            MulticastUpdate {
                announce: HashSet::from([
                    vector(reachable, &[LOCAL]),
                    vector(withdrawn, &["stale"]),
                    vector(no_path, &[LOCAL]),
                ]),
                withdraw: HashSet::from([vector(withdrawn, &[])]),
            },
            &paths,
            Some(LOCAL),
        );

        assert_eq!(
            update.announce,
            HashSet::from([
                vector(reachable, &[LOCAL]),
                vector(withdrawn, &["remaining", LOCAL]),
            ]),
        );
        assert_eq!(update.withdraw, HashSet::from([vector(no_path, &[])]));
    }

    #[test]
    fn withdraw_when_path_includes_peer() {
        let db = Db::new();
        let dst = destination("233.252.0.1", "ff04::1");
        let peer = MulticastPeer {
            router_id: "Q",
            ..MulticastPeer::NO_PEER
        };
        let announce = |path: &[&str]| {
            import(&db, &HashSet::from([route(dst, 1, path)]));
            let paths = db.snapshot_mcast_paths([&dst], peer);
            let update =
                MulticastUpdate::announce(HashSet::from([vector(dst, path)]));
            refresh_multicast_update(update, &paths, Some(LOCAL))
        };

        let init = announce(&["P"]);
        assert_eq!(init.announce, HashSet::from([vector(dst, &["P", LOCAL])]));
        assert!(init.withdraw.is_empty());

        let changed = announce(&["Q", "P"]);
        assert!(changed.announce.is_empty());
        assert_eq!(changed.withdraw, HashSet::from([vector(dst, &[])]));
    }

    #[test]
    fn replacement_excludes_the_target_peer() {
        let db = Db::new();

        let alternate = destination("233.252.0.1", "ff04::1");
        let target_only = destination("233.252.0.2", "ff04::2");
        import(
            &db,
            &HashSet::from([
                route(alternate, 1, &["target"]),
                route(alternate, 3, &["other"]),
                route(target_only, 1, &["target"]),
            ]),
        );
        let paths = db.snapshot_mcast_paths(
            [&alternate, &target_only],
            MulticastPeer {
                router_id: "target",
                ..MulticastPeer::NO_PEER
            },
        );

        let update = refresh_multicast_update(
            MulticastUpdate::withdraw(HashSet::from([
                vector(alternate, &["withdrawn"]),
                vector(target_only, &["withdrawn"]),
            ])),
            &paths,
            Some(LOCAL),
        );

        assert_eq!(
            update.announce,
            HashSet::from([vector(alternate, &["other", LOCAL])]),
        );
        assert_eq!(update.withdraw, HashSet::from([vector(target_only, &[])]),);
    }
}
