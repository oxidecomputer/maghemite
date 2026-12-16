// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::HashSet;

use ddm_protocol::v3::{
    MulticastDestination, MulticastPathVector, MulticastUpdate,
};

pub(crate) fn refresh_multicast_update(
    mut update: MulticastUpdate,
    paths: &crate::db::MulticastPathSnapshot,
    path_element: Option<&str>,
) -> MulticastUpdate {
    let advertised = |dst: &MulticastDestination| {
        let mut path = paths.advertised_path(dst)?.to_vec();
        if let Some(element) = path_element {
            path.push(element.to_owned());
        }
        Some(MulticastPathVector {
            destination: *dst,
            path,
        })
    };

    let withdrawing: HashSet<_> =
        update.withdraw.iter().map(|pv| pv.destination).collect();
    update.announce = std::mem::take(&mut update.announce)
        .into_iter()
        .filter(|pv| !withdrawing.contains(&pv.destination))
        .filter_map(|pv| advertised(&pv.destination))
        .collect();
    let withdrawals = std::mem::take(&mut update.withdraw);

    for withdrawal in withdrawals {
        match advertised(&withdrawal.destination) {
            Some(replacement) => {
                update.announce.insert(replacement);
            }
            None => {
                update.withdraw.insert(MulticastPathVector {
                    destination: withdrawal.destination,
                    path: Vec::new(),
                });
            }
        }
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

    use super::*;
    use crate::db::{
        Db, MulticastImportSource, MulticastPathSnapshot, MulticastPeer,
        MulticastRibUpdate,
    };

    const NO_PEER: MulticastPeer<'static> = MulticastPeer::NO_PEER;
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

    fn nexthop(last: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last)
    }

    fn route(
        destination: MulticastDestination,
        last: u16,
        path: &[&str],
    ) -> MulticastRoute {
        MulticastRoute {
            destination,
            nexthop: nexthop(last),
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
        let update = MulticastRibUpdate {
            import: routes,
            remove: &HashSet::new(),
            source: MulticastImportSource::Push,
        };
        db.update_imported_mcast(update, || true);
    }

    fn path_snapshot(
        imported: HashSet<MulticastRoute>,
        originated: HashSet<MulticastDestination>,
    ) -> MulticastPathSnapshot {
        let db = Db::new();
        if !originated.is_empty() {
            db.originate_mcast(&originated);
        }
        import(&db, &imported);

        let destinations = imported
            .iter()
            .map(|route| &route.destination)
            .chain(&originated);
        db.snapshot_mcast_paths(destinations, NO_PEER)
    }

    #[test]
    fn announces_remaining_path() {
        let d = destination("233.252.0.1", "ff04::1");
        let imported = HashSet::from([route(d, 2, &["remaining"])]);
        let remaining = path_snapshot(imported, HashSet::new());

        let update = refresh_multicast_update(
            MulticastUpdate::withdraw(HashSet::from([vector(
                d,
                &["withdrawn"],
            )])),
            &remaining,
            Some(LOCAL),
        );

        assert!(update.withdraw.is_empty());
        assert_eq!(
            update.announce,
            HashSet::from([vector(d, &["remaining", LOCAL])]),
        );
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
    fn server_origins_collapse_to_one_announcement() {
        let d = destination("233.252.0.2", "ff04::2");
        let paths = path_snapshot(
            HashSet::from([route(d, 3, &[]), route(d, 1, &[])]),
            HashSet::new(),
        );

        let update = refresh_multicast_update(
            MulticastUpdate::announce(HashSet::from([vector(d, &[])])),
            &paths,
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
        db.originate_mcast(&HashSet::from([originated]));
        import(&db, &HashSet::from([route(originated, 2, &["remote"])]));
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
    fn final_withdrawal_has_empty_path() {
        let d = destination("233.252.0.1", "ff04::1");
        let remaining = path_snapshot(HashSet::new(), HashSet::new());

        let update = refresh_multicast_update(
            MulticastUpdate::withdraw(HashSet::from([vector(
                d,
                &["withdrawn"],
            )])),
            &remaining,
            Some(LOCAL),
        );

        assert!(update.announce.is_empty());
        assert_eq!(update.withdraw, HashSet::from([vector(d, &[])]));
    }

    #[test]
    fn withdrawn_or_pathless_announcements_are_dropped() {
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
        assert!(update.withdraw.is_empty());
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
                ..NO_PEER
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
