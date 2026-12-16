// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;
use std::sync::Arc;

use ddm_api_types::db::MulticastRoute;
use ddm_protocol::v3::{
    MulticastDestination, MulticastPathVector, MulticastUpdate,
};
use slog::Logger;

use super::{ExchangeHandlerContext, send_update};
use crate::db::{MulticastImportSource, MulticastRibUpdate};
use crate::exchange::ExchangeError;
use crate::sm::{Config, PeerIdentity, SmContext};
use crate::{dbg, wrn};

pub(crate) fn announce_multicast(
    ctx: &SmContext,
    config: Config,
    groups: HashSet<MulticastPathVector>,
    peer: &PeerIdentity,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    let update = MulticastUpdate::announce(groups);
    send_update(ctx, config, update.into(), peer, rt, log)
}

pub(crate) fn withdraw_multicast(
    ctx: &SmContext,
    config: Config,
    groups: HashSet<MulticastPathVector>,
    peer: &PeerIdentity,
    rt: Arc<tokio::runtime::Handle>,
    log: Logger,
) -> Result<(), ExchangeError> {
    let update = MulticastUpdate::withdraw(groups);
    send_update(ctx, config, update.into(), peer, rt, log)
}

pub(super) fn collect_multicast(
    ctx: &ExchangeHandlerContext,
) -> HashSet<MulticastPathVector> {
    let db = &ctx.ctx.db;
    if let Some(router_id) = ctx.ctx.mcast_path_element() {
        // Servers announce groups with an empty path. We use the nexthop
        // and interface to exclude the requesting server's own routes.
        //
        // For example, if only servers B and C announce a group to transit
        // router T0, T0 keeps both nexthops. A pull by server A returns one path
        // for the group, [T0]. If B withdraws, A still gets [T0] and C
        // gets no route for the group.
        let peer = ctx.peer.mcast_peer(&ctx.ctx.config.if_name);
        db.snapshot_all_mcast_paths(peer)
            .into_iter()
            .map(|(destination, mut path)| {
                path.push(router_id.to_owned());
                MulticastPathVector { destination, path }
            })
            .collect()
    } else {
        db.originated_mcast()
            .into_iter()
            .map(|destination| MulticastPathVector {
                destination,
                path: Vec::new(),
            })
            .collect()
    }
}

pub(super) fn handle_multicast_update(
    update: &MulticastUpdate,
    ctx: &SmContext,
    peer: &PeerIdentity,
    source: MulticastImportSource,
    still_current: impl FnOnce() -> bool,
) -> Option<MulticastUpdate> {
    let (import, remove) = partition_multicast_update(
        update,
        &ctx.router_id,
        peer.addr,
        &ctx.config.if_name,
        &ctx.log,
    );

    let changes = ctx.db.update_imported_mcast(
        MulticastRibUpdate {
            import: &import,
            remove: &remove,
            source,
        },
        still_current,
    )?;

    Some(MulticastUpdate {
        announce: changes
            .imported
            .into_iter()
            .map(|route| MulticastPathVector {
                destination: route.destination,
                path: route.path,
            })
            .collect(),
        withdraw: changes
            .removed
            .into_iter()
            .map(|route| MulticastPathVector {
                destination: route.destination,
                path: Vec::new(),
            })
            .collect(),
    })
}

fn partition_multicast_update(
    update: &MulticastUpdate,
    router_id: &str,
    peer_addr: Ipv6Addr,
    if_name: &str,
    log: &Logger,
) -> (HashSet<MulticastRoute>, HashSet<MulticastRoute>) {
    let route = |dst: MulticastDestination, path: Vec<String>| MulticastRoute {
        destination: dst,
        nexthop: peer_addr,
        ifname: if_name.to_string(),
        path,
    };

    let sans_loops = update.break_loops(router_id);
    let mut announced: HashMap<MulticastDestination, &[String]> =
        HashMap::new();
    let mut dupes = 0;
    for pv in &sans_loops.announce {
        let path = pv.path.as_slice();
        match announced.entry(pv.destination) {
            Entry::Vacant(entry) => {
                entry.insert(path);
            }
            Entry::Occupied(mut entry) => {
                if path < *entry.get() {
                    entry.insert(path);
                }
                dupes += 1;
            }
        }
    }

    if dupes > 0 {
        wrn!(
            log,
            if_name,
            "keeping one path per group via {peer_addr}, dropped {dupes} \
             duplicate paths",
        );
    }

    let looped = update
        .announce
        .difference(&sans_loops.announce)
        .filter(|pv| !announced.contains_key(&pv.destination))
        .map(|pv| {
            dbg!(
                log,
                if_name,
                "loop detected: dropping multicast announcement for {} via \
                 {peer_addr} (path {:?})",
                pv.destination.key,
                pv.path,
            );
            pv.destination
        });
    let withdrawn = update.withdraw.iter().map(|pv| pv.destination);
    let removed_destinations: HashSet<_> = looped.chain(withdrawn).collect();

    let import = announced
        .into_iter()
        .filter(|(destination, _)| !removed_destinations.contains(destination))
        .map(|(destination, path)| route(destination, path.to_vec()))
        .collect();
    let remove = removed_destinations
        .into_iter()
        .map(|destination| route(destination, Vec::new()))
        .collect();

    (import, remove)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashSet};
    use std::net::Ipv6Addr;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::{Receiver, channel};
    use std::time::{Duration, Instant};

    use ddm_api_types::db::{MulticastRoute, RouterKind};
    use ddm_api_types::net::{
        ExternalMulticastIp, MulticastDestination, MulticastRouteKey,
        UnderlayMulticastIpv6,
    };
    use ddm_protocol::v3;
    use dropshot::ConfigDropshot;
    use dropshot::test_util::TestContext;
    use hyper::{Method, StatusCode};
    use slog::{Discard, Logger, o};
    use tokio::runtime::Runtime;
    use tokio::sync::Mutex;

    use super::super::{
        ExchangeHandlerContext, MAX_EXCHANGE_BODY_BYTES,
        PULL_MULTICAST_SECTIONS_QUERY, PullOutcome, PullQuery, PullSections,
        api_description, decode_v3_pull, handle_push, handle_update,
        import_pull, send_update_v3,
    };
    use super::{collect_multicast, partition_multicast_update};
    use crate::db::{Db, MulticastImportSource, MulticastRibUpdate};
    use crate::discovery::Version;
    use crate::exchange::{ExchangeError, refresh_multicast_update};
    use crate::sm::{
        Config, Event, ExchangeSession, Interface, InterfaceState, PeerEvent,
        PeerIdentity, SessionStats, SmContext,
    };

    const PEER: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
    const B_ADDR: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0xb);
    const C_ADDR: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0xc);
    const LOCAL: &str = "local";

    fn destination(last: u16) -> MulticastDestination {
        MulticastDestination {
            key: MulticastRouteKey::any_source(
                ExternalMulticastIp::new(
                    Ipv6Addr::new(0xff0e, 0, 0, 0, 0, 0, 0, last).into(),
                )
                .unwrap(),
            )
            .unwrap(),
            underlay_group: UnderlayMulticastIpv6::new(Ipv6Addr::new(
                0xff04, 0, 0, 0, 0, 0, 0, last,
            ))
            .unwrap(),
        }
    }

    fn vector(last: u16, path: &[&str]) -> v3::MulticastPathVector {
        v3::MulticastPathVector {
            destination: destination(last),
            path: path.iter().map(|id| id.to_string()).collect(),
        }
    }

    fn route(last: u16) -> MulticastRoute {
        MulticastRoute {
            destination: destination(last),
            nexthop: PEER,
            ifname: "test0".into(),
            path: Vec::new(),
        }
    }

    fn partition(
        update: &v3::MulticastUpdate,
    ) -> (HashSet<MulticastRoute>, HashSet<MulticastRoute>) {
        let log = Logger::root(Discard, o!());
        partition_multicast_update(update, LOCAL, PEER, "test0", &log)
    }

    #[test]
    fn clean_announce_imports() {
        let update =
            v3::MulticastUpdate::announce(HashSet::from([vector(1, &["a"])]));
        let (import, remove) = partition(&update);
        assert_eq!(import, HashSet::from([route(1)]));
        assert!(remove.is_empty());
        let imported = import.iter().next().unwrap();
        assert_eq!(imported.path, vec!["a".to_string()]);
        assert_eq!(imported.ifname, "test0");
    }

    #[test]
    fn looped_announce_removes() {
        let update = v3::MulticastUpdate::announce(HashSet::from([vector(
            1,
            &["a", LOCAL],
        )]));
        let (import, remove) = partition(&update);
        assert!(import.is_empty());
        assert_eq!(remove, HashSet::from([route(1)]));
        assert!(remove.iter().next().unwrap().path.is_empty());
    }

    #[test]
    fn clean_announcement_cancels_looped_removal() {
        let update = v3::MulticastUpdate::announce(HashSet::from([
            vector(1, &["a"]),
            vector(1, &["b"]),
        ]));
        let log = Logger::root(Discard, o!());
        for (local, clean) in [("a", "b"), ("b", "a")] {
            let (import, remove) =
                partition_multicast_update(&update, local, PEER, "test0", &log);
            assert_eq!(import, HashSet::from([route(1)]));
            assert!(remove.is_empty());
            assert_eq!(
                import.iter().next().unwrap().path,
                vec![clean.to_string()]
            );
        }
    }

    #[test]
    fn announce_and_withdraw_of_the_same_route_removes_it() {
        let update = v3::MulticastUpdate {
            announce: HashSet::from([vector(1, &["a"])]),
            withdraw: HashSet::from([vector(1, &["a"]), vector(2, &["a"])]),
        };
        let db = Db::new();
        let existing = HashSet::from([route(1)]);
        let push = |import, remove| MulticastRibUpdate {
            import,
            remove,
            source: MulticastImportSource::Push,
        };
        let empty = HashSet::new();
        db.update_imported_mcast(push(&existing, &empty), || true);

        let (import, remove) = partition(&update);
        let applied = db.update_imported_mcast(push(&import, &remove), || true);

        assert_eq!(applied.map(|changes| changes.removed), Some(existing));
        assert!(db.imported_mcast().is_empty());
        assert!(import.is_empty());
    }

    #[test]
    fn withdrawal_ignores_path() {
        let update = v3::MulticastUpdate::withdraw(HashSet::from([vector(
            1,
            &["a", LOCAL],
        )]));
        let (import, remove) = partition(&update);
        assert!(import.is_empty());
        assert_eq!(remove, HashSet::from([route(1)]));
        assert!(remove.iter().next().unwrap().path.is_empty());
    }

    #[test]
    fn invalid_multicast_entries_do_not_block_pulling() {
        let valid = vector(1, &["peer"]);
        let mut invalid = serde_json::to_value(&valid).unwrap();
        invalid["destination"]["key"]["v6"]["source"] = "10.0.0.1".into();
        assert!(
            serde_json::from_value::<v3::MulticastPathVector>(invalid.clone())
                .is_err()
        );

        let underlay = v3::PathVector {
            destination: "fd00:1::/64".parse().unwrap(),
            path: vec!["peer".into()],
        };
        let body = serde_json::json!({
            "underlay": [underlay],
            "multicast": [valid, invalid],
        });

        let (pr, dropped) =
            decode_v3_pull(&serde_json::to_vec(&body).unwrap()).unwrap();
        assert_eq!(dropped.len(), 1);
        assert_eq!(pr.underlay, Some(HashSet::from([underlay])));
        assert_eq!(pr.multicast, Some(HashSet::from([valid])));
    }

    #[test]
    fn pull_query_parses_sections() {
        let query: PullQuery =
            serde_urlencoded::from_str(PULL_MULTICAST_SECTIONS_QUERY).unwrap();
        assert_eq!(query.sections, PullSections::Multicast);

        let query: PullQuery = serde_urlencoded::from_str("").unwrap();
        assert_eq!(query.sections, PullSections::All);
    }

    type ExchangeServer = TestContext<Arc<Mutex<ExchangeHandlerContext>>>;

    struct ExchangeFixture {
        ctx: SmContext,
        events: Receiver<Event>,
    }

    impl ExchangeFixture {
        fn new(rt: &Runtime, kind: RouterKind) -> Self {
            let log = Logger::root(Discard, o!());
            let (tx, events) = channel();
            Self {
                ctx: SmContext {
                    config: Config {
                        if_index: 1,
                        if_name: "test0".into(),
                        aobj_name: "test0/v6".into(),
                        addr: Ipv6Addr::LOCALHOST,
                        solicit_interval: Duration::from_secs(1),
                        discovery_read_timeout: Duration::from_secs(1),
                        ip_addr_wait: Duration::from_secs(1),
                        expire_threshold: Duration::from_secs(3),
                        exchange_timeout: Duration::from_secs(5),
                        kind,
                        exchange_port: 0,
                        rack_id: None,
                        sled_id: None,
                    },
                    db: Db::new(),
                    tx,
                    event_channels: BTreeMap::new(),
                    rt: Arc::new(rt.handle().clone()),
                    router_id: LOCAL.into(),
                    iface: Interface::new(InterfaceState::default()),
                    stats: Arc::new(SessionStats::default()),
                    log,
                    discovery_stop: None,
                    first_run: true,
                },
                events,
            }
        }

        fn server(
            &self,
            session: Arc<ExchangeSession>,
            version: Version,
        ) -> ExchangeServer {
            let handler = ExchangeHandlerContext {
                ctx: self.ctx.clone(),
                peer: peer(version),
                session,
            };
            TestContext::new(
                api_description().unwrap(),
                Arc::new(Mutex::new(handler)),
                &ConfigDropshot {
                    default_request_body_max_bytes: MAX_EXCHANGE_BODY_BYTES,
                    ..Default::default()
                },
                None,
                self.ctx.log.clone(),
            )
        }
    }

    fn peer(version: Version) -> PeerIdentity {
        PeerIdentity {
            addr: PEER,
            hostname: "peer".into(),
            kind: RouterKind::Transit,
            version,
        }
    }

    fn publish(ctx: &SmContext) -> Arc<ExchangeSession> {
        let session = Arc::new(ExchangeSession::default());
        *ctx.iface.session() = Some(session.clone());
        session
    }

    fn expire(ctx: &SmContext, session: &ExchangeSession) {
        let mut current = ctx.iface.session();
        session.cancel();
        session.drain_updates();
        *current = None;
        ctx.db.remove_nexthop_routes(PEER);
        ctx.db.remove_nexthop_mcast(PEER, &ctx.config.if_name);
    }

    fn announcement() -> (v3::Update, MulticastRoute) {
        let vector = vector(1, &["peer"]);
        let route = MulticastRoute {
            path: vector.path.clone(),
            ..route(1)
        };
        (
            v3::MulticastUpdate::announce(HashSet::from([vector])).into(),
            route,
        )
    }

    fn withdrawal() -> v3::Update {
        v3::MulticastUpdate::withdraw(HashSet::from([vector(1, &[])])).into()
    }

    fn pull_snapshot(update: &v3::Update) -> v3::PullResponse {
        v3::PullResponse {
            underlay: None,
            tunnel: None,
            multicast: update.multicast.as_ref().map(|m| m.announce.clone()),
        }
    }

    fn push(ctx: &SmContext, session: &Arc<ExchangeSession>, u: &v3::Update) {
        handle_push(u, ctx, &peer(Version::V3), session);
    }

    fn pull(
        ctx: &SmContext,
        session: &Arc<ExchangeSession>,
        generation: u64,
        pr: v3::PullResponse,
    ) -> PullOutcome {
        import_pull(
            ctx,
            &peer(Version::V3),
            session,
            PullSections::Multicast,
            generation,
            pr,
        )
    }

    fn transit_with_subscribers(
        rt: &Runtime,
        router_id: &str,
    ) -> ExchangeHandlerContext {
        let mut ctx = ExchangeFixture::new(rt, RouterKind::Transit).ctx;
        ctx.router_id = router_id.into();
        ctx.config.if_name = "to_a".into();
        let routes =
            [("to_b", B_ADDR), ("to_c", C_ADDR)].map(|(ifname, nexthop)| {
                MulticastRoute {
                    ifname: ifname.into(),
                    nexthop,
                    ..route(1)
                }
            });
        ctx.db.update_imported_mcast(
            MulticastRibUpdate {
                import: &HashSet::from(routes),
                remove: &HashSet::new(),
                source: MulticastImportSource::Push,
            },
            || true,
        );
        ExchangeHandlerContext {
            session: publish(&ctx),
            ctx,
            peer: PeerIdentity {
                hostname: "A".into(),
                kind: RouterKind::Server,
                ..peer(Version::V3)
            },
        }
    }

    fn push_v3(rt: &Runtime, server: &ExchangeServer, update: &v3::Update) {
        rt.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(5),
                server.client_testctx.make_request(
                    Method::PUT,
                    "/v3/push",
                    Some(update),
                    StatusCode::NO_CONTENT,
                ),
            )
            .await
            .unwrap()
            .unwrap();
        });
    }

    #[test]
    fn pulls_keep_transit_roots_independent() {
        let rt = Runtime::new().unwrap();
        let t0 = transit_with_subscribers(&rt, "T0");
        let t1 = transit_with_subscribers(&rt, "T1");
        let mut t0_to_c = t0.clone();
        t0_to_c.ctx.config.if_name = "to_c".into();
        t0_to_c.peer.hostname = "C".into();
        t0_to_c.peer.addr = C_ADDR;
        let mut t0_to_readdressed_c = t0_to_c.clone();
        t0_to_readdressed_c.peer.addr = PEER;
        let a0 = ExchangeFixture::new(&rt, RouterKind::Server).ctx;
        let mut a1 = ExchangeFixture::new(&rt, RouterKind::Server).ctx;
        a1.db = a0.db.clone();
        a1.config.if_name = "test1".into();
        let s0 = publish(&a0);
        let s1 = publish(&a1);
        let snap = |transit| v3::PullResponse {
            multicast: Some(collect_multicast(transit)),
            ..Default::default()
        };
        let paths = || {
            a0.db
                .imported_mcast()
                .into_iter()
                .map(|route| (route.ifname, route.path))
                .collect::<BTreeMap<_, _>>()
        };

        let via_t0 = HashSet::from([vector(1, &["T0"])]);
        assert_eq!(collect_multicast(&t0), via_t0);
        assert_eq!(collect_multicast(&t0_to_c), via_t0);
        assert_eq!(pull(&a0, &s0, 0, snap(&t0)), PullOutcome::Done);
        assert_eq!(pull(&a1, &s1, 0, snap(&t1)), PullOutcome::Done);
        let both = BTreeMap::from([
            ("test0".into(), vec!["T0".into()]),
            ("test1".into(), vec!["T1".into()]),
        ]);
        assert_eq!(paths(), both);

        t0.ctx.db.remove_nexthop_mcast(B_ADDR, "to_b");
        assert_eq!(collect_multicast(&t0), via_t0);
        assert!(collect_multicast(&t0_to_c).is_empty());
        assert_eq!(collect_multicast(&t0_to_readdressed_c), via_t0);
        assert_eq!(pull(&a0, &s0, 0, snap(&t0)), PullOutcome::Done);
        assert_eq!(paths(), both);

        t0.ctx.db.remove_nexthop_mcast(C_ADDR, "to_c");
        assert_eq!(pull(&a0, &s0, 0, snap(&t0)), PullOutcome::Done);
        assert_eq!(
            paths(),
            BTreeMap::from([("test1".into(), vec!["T1".into()])])
        );
    }

    #[test]
    fn refresh_agrees_with_pull() {
        let rt = Runtime::new().unwrap();
        let t0 = transit_with_subscribers(&rt, "T0");
        let mut t0_to_c = t0.clone();
        t0_to_c.ctx.config.if_name = "to_c".into();
        t0_to_c.peer.hostname = "C".into();
        t0_to_c.peer.addr = C_ADDR;
        let refresh = |transit: &ExchangeHandlerContext, update| {
            let paths = transit.ctx.db.snapshot_mcast_paths(
                [&destination(1)],
                transit.peer.mcast_peer(&transit.ctx.config.if_name),
            );
            refresh_multicast_update(
                update,
                &paths,
                transit.ctx.mcast_path_element(),
            )
        };
        let announce =
            v3::MulticastUpdate::announce(HashSet::from([vector(1, &[])]));
        let withdraw =
            v3::MulticastUpdate::withdraw(HashSet::from([vector(1, &[])]));

        assert_eq!(refresh(&t0, announce).announce, collect_multicast(&t0));

        t0.ctx.db.remove_nexthop_mcast(B_ADDR, "to_b");
        let for_a = refresh(&t0, withdraw.clone());
        assert_eq!(for_a.announce, collect_multicast(&t0));
        assert!(for_a.withdraw.is_empty());
        let for_c = refresh(&t0_to_c, withdraw);
        assert!(collect_multicast(&t0_to_c).is_empty());
        assert!(for_c.announce.is_empty());
        assert_eq!(for_c.withdraw, HashSet::from([vector(1, &[])]));
    }

    #[test]
    fn v3_push_notifies_only_the_changed_watch() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let server = fixture.server(publish(ctx), Version::V3);

        // A multicast-only push shouldn't wake the unicast reconciler.
        let mut unicast = ctx.db.watch();
        let mut mcast = ctx.db.watch_mcast();

        let (announce, route) = announcement();
        push_v3(&rt, &server, &announce);
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([route]));
        assert!(mcast.has_changed().unwrap());
        assert!(!unicast.has_changed().unwrap());
        mcast.mark_unchanged();

        let prefix = v3::PathVector {
            destination: "fd00:1::/64".parse().unwrap(),
            path: vec!["peer".into()],
        };
        let underlay = v3::UnderlayUpdate::announce(HashSet::from([prefix]));
        push_v3(&rt, &server, &underlay.into());
        assert!(unicast.has_changed().unwrap());
        assert_eq!(unicast.borrow_and_update().imported.len(), 1);
        assert!(!mcast.has_changed().unwrap());

        push_v3(&rt, &server, &withdrawal());
        assert!(ctx.db.imported_mcast().is_empty());
        assert!(mcast.has_changed().unwrap());
        assert!(!unicast.has_changed().unwrap());

        rt.block_on(server.teardown());
    }

    #[test]
    fn stale_push_cannot_restore_multicast() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let old_session = publish(ctx);
        let old_server = fixture.server(old_session.clone(), Version::V3);
        let (update, route) = announcement();

        push_v3(&rt, &old_server, &update);
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([route.clone()]));

        expire(ctx, &old_session);
        assert!(ctx.db.imported_mcast().is_empty());
        push_v3(&rt, &old_server, &update);
        assert!(ctx.db.imported_mcast().is_empty());

        let fresh_session = publish(ctx);
        push_v3(&rt, &old_server, &update);
        assert!(ctx.db.imported_mcast().is_empty());

        let fresh_server = fixture.server(fresh_session, Version::V3);
        push_v3(&rt, &fresh_server, &update);
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([route]));

        rt.block_on(fresh_server.teardown());
        rt.block_on(old_server.teardown());
    }

    #[test]
    fn expired_session_rejects_updates() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        expire(ctx, &session);

        let underlay = v3::PathVector {
            destination: "fd00:1::/64".parse().unwrap(),
            path: vec!["peer".into()],
        };
        let tunnel = v3::TunnelOrigin {
            overlay_prefix: "203.0.113.0/24".parse().unwrap(),
            boundary_addr: "fd00:1701::a".parse().unwrap(),
            vni: 47,
            metric: 0,
        };
        let (mut update, _) = announcement();
        update.underlay =
            Some(v3::UnderlayUpdate::announce(HashSet::from([underlay])));
        update.tunnel =
            Some(v3::TunnelUpdate::announce(HashSet::from([tunnel])));

        assert!(!handle_update(
            &update,
            ctx,
            &peer(Version::V3),
            &session,
            MulticastImportSource::Push,
            || true,
        ));
        assert!(ctx.db.imported_from(PEER).is_empty());
        assert!(ctx.db.imported_tunnel().is_empty());
        assert!(ctx.db.imported_mcast().is_empty());
    }

    #[test]
    fn multicast_push_to_v2_session_is_rejected() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let session = publish(&fixture.ctx);
        let server = fixture.server(session, Version::V2);
        let (update, _) = announcement();

        let uri = format!("http://{}/v3/push", server.server.local_addr());
        let error = send_update_v3(
            &fixture.ctx,
            fixture.ctx.config.clone(),
            update,
            uri,
            fixture.ctx.rt.clone(),
            fixture.ctx.log.clone(),
        )
        .unwrap_err();
        assert!(matches!(error, ExchangeError::Http(StatusCode::CONFLICT)));
        assert_eq!(
            fixture.ctx.stats.update_send_fail.load(Ordering::Relaxed),
            1
        );
        assert!(fixture.ctx.db.imported_mcast().is_empty());

        rt.block_on(server.teardown());
    }

    #[test]
    fn oversized_underlay_push_is_rejected() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let server = fixture.server(session, Version::V3);
        let update =
            v3::UnderlayUpdate::announce(HashSet::from([v3::PathVector {
                destination: "fd00:1::/64".parse().unwrap(),
                path: vec!["x".repeat(MAX_EXCHANGE_BODY_BYTES)],
            }]))
            .into();

        let uri = format!("http://{}/v3/push", server.server.local_addr());
        let error = send_update_v3(
            ctx,
            ctx.config.clone(),
            update,
            uri,
            ctx.rt.clone(),
            ctx.log.clone(),
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                ExchangeError::Http(status)
                    if status.is_client_error()
                        && status != StatusCode::CONFLICT
            ),
            "{error:?}"
        );
        assert_eq!(ctx.stats.update_send_fail.load(Ordering::Relaxed), 1);
        assert!(ctx.db.imported_from(PEER).is_empty());

        rt.block_on(server.teardown());
    }

    #[test]
    fn oversized_multicast_push_is_rejected() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let server = fixture.server(session, Version::V3);
        let element = "x".repeat(MAX_EXCHANGE_BODY_BYTES);
        let update = v3::MulticastUpdate::announce(HashSet::from([vector(
            1,
            &[&element],
        )]))
        .into();

        let uri = format!("http://{}/v3/push", server.server.local_addr());
        let error = send_update_v3(
            ctx,
            ctx.config.clone(),
            update,
            uri,
            ctx.rt.clone(),
            ctx.log.clone(),
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                ExchangeError::Http(status)
                    if status.is_client_error()
                        && status != StatusCode::CONFLICT
            ),
            "{error:?}"
        );
        assert_eq!(ctx.stats.update_send_fail.load(Ordering::Relaxed), 1);
        assert!(ctx.db.imported_mcast().is_empty());

        rt.block_on(server.teardown());
    }

    #[test]
    fn v3_push_without_multicast_from_v2_session_imports_routes() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let session = publish(&fixture.ctx);
        let server = fixture.server(session, Version::V2);

        let underlay = v3::PathVector {
            destination: "fd00:2::/64".parse().unwrap(),
            path: vec!["peer".into()],
        };
        let tunnel = v3::TunnelOrigin {
            overlay_prefix: "203.0.113.0/24".parse().unwrap(),
            boundary_addr: "fd00:1701::a".parse().unwrap(),
            vni: 47,
            metric: 0,
        };
        let body = serde_json::json!({
            "underlay": v3::UnderlayUpdate::announce(HashSet::from([
                underlay.clone(),
            ])),
            "tunnel": v3::TunnelUpdate::announce(HashSet::from([tunnel])),
        });

        rt.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(5),
                server.client_testctx.make_request(
                    Method::PUT,
                    "/v3/push",
                    Some(body),
                    StatusCode::NO_CONTENT,
                ),
            )
            .await
            .unwrap()
            .unwrap();
        });

        let imported = fixture.ctx.db.imported_from(PEER);
        assert_eq!(
            imported
                .iter()
                .map(|route| route.destination)
                .collect::<Vec<_>>(),
            vec![underlay.destination],
        );
        let tunnels = fixture.ctx.db.imported_tunnel();
        assert_eq!(
            tunnels.iter().map(|route| route.origin).collect::<Vec<_>>(),
            vec![tunnel],
        );
        assert!(fixture.ctx.db.imported_mcast().is_empty());

        rt.block_on(server.teardown());
    }

    #[test]
    fn canceled_session_rejects_updates() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let server = fixture.server(session.clone(), Version::V3);
        let (update, _) = announcement();

        session.cancel();
        push_v3(&rt, &server, &update);
        assert!(ctx.db.imported_mcast().is_empty());

        rt.block_on(server.teardown());
    }

    #[test]
    fn push_during_pull_supersedes_the_pulled_multicast_snapshot() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let server = fixture.server(session.clone(), Version::V3);
        let (announce, _) = announcement();
        push_v3(&rt, &server, &announce);

        let generation = session.mcast_generation();
        push_v3(&rt, &server, &withdrawal());
        assert!(ctx.db.imported_mcast().is_empty());

        assert_eq!(
            pull(ctx, &session, generation, pull_snapshot(&announce)),
            PullOutcome::MulticastSuperseded,
        );
        assert!(ctx.db.imported_mcast().is_empty());

        rt.block_on(server.teardown());
    }

    #[test]
    fn push_withdrawal_of_absent_route_supersedes_pull() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, _) = announcement();

        let generation = session.mcast_generation();
        push(ctx, &session, &withdrawal());
        assert!(ctx.db.imported_mcast().is_empty());

        assert_eq!(
            pull(ctx, &session, generation, pull_snapshot(&announce)),
            PullOutcome::MulticastSuperseded,
        );
        assert!(ctx.db.imported_mcast().is_empty());
    }

    #[test]
    fn empty_push_does_not_supersede_pull() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, route) = announcement();

        let generation = session.mcast_generation();
        push(ctx, &session, &v3::MulticastUpdate::default().into());
        push(ctx, &session, &v3::Update::default());

        assert_eq!(
            pull(ctx, &session, generation, pull_snapshot(&announce)),
            PullOutcome::Done,
        );
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([route]));
    }

    #[test]
    fn unicast_push_does_not_supersede_pull() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, route) = announcement();

        let generation = session.mcast_generation();
        let underlay = v3::PathVector {
            destination: "fd00:1::/64".parse().unwrap(),
            path: vec!["peer".into()],
        };
        push(
            ctx,
            &session,
            &v3::UnderlayUpdate::announce(HashSet::from([underlay])).into(),
        );

        assert_eq!(
            pull(ctx, &session, generation, pull_snapshot(&announce)),
            PullOutcome::Done,
        );
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([route]));
    }

    #[test]
    fn push_path_change_supersedes_pull() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, _) = announcement();
        push(ctx, &session, &announce);

        let generation = session.mcast_generation();
        let new_path = vector(1, &["other", "peer"]);
        push(
            ctx,
            &session,
            &v3::MulticastUpdate::announce(HashSet::from([new_path.clone()]))
                .into(),
        );

        assert_eq!(
            pull(ctx, &session, generation, pull_snapshot(&announce)),
            PullOutcome::MulticastSuperseded,
        );
        let imported = ctx.db.imported_mcast();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported.iter().next().unwrap().path, new_path.path);
    }

    #[test]
    fn multicast_push_preserves_underlay_pull() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, _) = announcement();

        let generation = session.mcast_generation();
        push(ctx, &session, &withdrawal());

        let underlay = v3::PathVector {
            destination: "fd00:1::/64".parse().unwrap(),
            path: vec!["peer".into()],
        };
        let pr = v3::PullResponse {
            underlay: Some(HashSet::from([underlay])),
            ..pull_snapshot(&announce)
        };
        let outcome = import_pull(
            ctx,
            &peer(Version::V3),
            &session,
            PullSections::All,
            generation,
            pr,
        );

        assert_eq!(outcome, PullOutcome::MulticastSuperseded);
        assert_eq!(ctx.db.imported_from(PEER).len(), 1);
        assert!(ctx.db.imported_mcast().is_empty());
    }

    #[test]
    fn current_pull_replaces_the_peers_multicast_routes() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, _) = announcement();
        push(ctx, &session, &announce);

        let generation = session.mcast_generation();
        let pr = v3::PullResponse {
            multicast: Some(HashSet::new()),
            ..Default::default()
        };
        assert_eq!(pull(ctx, &session, generation, pr), PullOutcome::Done);
        assert!(ctx.db.imported_mcast().is_empty());
    }

    #[test]
    fn withdrawal_after_gen_check_removes_route() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, route) = announcement();
        let generation = session.mcast_generation();

        let (import, remove) = partition(&announce.multicast.clone().unwrap());
        let applied = std::thread::scope(|s| {
            let mut pusher = None;
            let applied = ctx.db.update_imported_mcast(
                MulticastRibUpdate {
                    import: &import,
                    remove: &remove,
                    source: MulticastImportSource::Pull {
                        nexthop: PEER,
                        ifname: &ctx.config.if_name,
                    },
                },
                || {
                    let current = session.mcast_generation() == generation;
                    pusher = Some(s.spawn(|| {
                        push(ctx, &session, &withdrawal());
                    }));
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while session.mcast_generation() == generation {
                        assert!(
                            Instant::now() < deadline,
                            "push never bumped the multicast generation",
                        );
                        std::thread::yield_now();
                    }
                    current
                },
            );
            pusher.unwrap().join().unwrap();
            applied
        });

        assert_eq!(
            applied.map(|changes| changes.removed),
            Some(HashSet::new())
        );
        assert!(!ctx.db.imported_mcast().contains(&route));
        assert_ne!(session.mcast_generation(), generation);
    }

    fn assert_redistributed(
        events: &Receiver<Event>,
        session: &Arc<ExchangeSession>,
        expected: &v3::MulticastUpdate,
    ) {
        let Ok(Event::Peer(PeerEvent::Redistribute { update, session: s })) =
            events.try_recv()
        else {
            panic!("expected a redistribute event");
        };
        assert!(Arc::ptr_eq(&s, session));
        let multicast = update.multicast.as_ref().unwrap();
        assert_eq!(multicast.announce, expected.announce);
        assert_eq!(multicast.withdraw, expected.withdraw);
        assert!(events.try_recv().is_err());
    }

    #[test]
    fn transit_push_redistributes_applied_multicast() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Transit);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, _) = announcement();
        push(ctx, &session, &announce);
        assert_redistributed(
            &fixture.events,
            &session,
            announce.multicast.as_ref().unwrap(),
        );

        let generation = session.mcast_generation();
        assert_eq!(
            pull(ctx, &session, generation, pull_snapshot(&announce)),
            PullOutcome::Done,
        );
        assert!(fixture.events.try_recv().is_err());
    }

    #[test]
    fn transit_pull_redistributes_before_same_push() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Transit);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, _) = announcement();

        for update in [announce, withdrawal()] {
            let generation = session.mcast_generation();
            assert_eq!(
                pull(ctx, &session, generation, pull_snapshot(&update)),
                PullOutcome::Done,
            );
            assert_redistributed(
                &fixture.events,
                &session,
                update.multicast.as_ref().unwrap(),
            );
            push(ctx, &session, &update);
            assert!(fixture.events.try_recv().is_err());
        }
    }

    #[test]
    fn duplicate_paths_redistribute_once() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Transit);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let snap = v3::PullResponse {
            multicast: Some(HashSet::from([
                vector(1, &["peer"]),
                vector(1, &["a", "peer"]),
            ])),
            ..Default::default()
        };

        assert_eq!(pull(ctx, &session, 0, snap.clone()), PullOutcome::Done);
        let expected = v3::MulticastUpdate::announce(HashSet::from([vector(
            1,
            &["a", "peer"],
        )]));
        assert_redistributed(&fixture.events, &session, &expected);

        assert_eq!(pull(ctx, &session, 0, snap), PullOutcome::Done);
        assert!(fixture.events.try_recv().is_err());
    }

    #[test]
    fn transit_redistributes_only_changed_multicast() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Transit);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let unchanged = vector(2, &["peer"]);
        let announce: v3::Update =
            v3::MulticastUpdate::announce(HashSet::from([
                vector(1, &["peer"]),
                unchanged.clone(),
            ]))
            .into();

        push(ctx, &session, &announce);
        assert_redistributed(
            &fixture.events,
            &session,
            announce.multicast.as_ref().unwrap(),
        );
        push(ctx, &session, &announce);
        assert!(fixture.events.try_recv().is_err());

        let rerouted = vector(1, &["far", "peer"]);
        let mixed: v3::Update = v3::MulticastUpdate::announce(HashSet::from([
            rerouted.clone(),
            unchanged,
        ]))
        .into();
        push(ctx, &session, &mixed);
        assert_redistributed(
            &fixture.events,
            &session,
            &v3::MulticastUpdate::announce(HashSet::from([rerouted])),
        );
        push(ctx, &session, &mixed);
        assert!(fixture.events.try_recv().is_err());

        let missing: v3::Update =
            v3::MulticastUpdate::withdraw(HashSet::from([vector(9, &[])]))
                .into();
        push(ctx, &session, &missing);
        assert!(fixture.events.try_recv().is_err());
    }
}
