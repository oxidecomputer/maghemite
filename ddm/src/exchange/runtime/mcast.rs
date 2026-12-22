// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Multicast sections within the DDM exchange (v3 sessions).
//!
//! If a peer announces several paths to the same destination within an update,
//! we retain the lexicographically first path that excludes our router ID.
//! If all paths include this ID, we treat the announcement as a withdrawal.
//!
//! Withdrawals take precedence when a peer announces and withdraws the same
//! destination in a single push.
//!
//! For a given destination, nexthop, and interface, a later announcement
//! can replace the stored path even if the new path sorts after it.
//!
//! When a peer requests a pull, a transit router selects an eligible path per
//! destination (see [`crate::db::MulticastPeer`]) and appends its own
//! router ID. A server answers with the groups it has originated, each
//! with an empty path.

use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;
use std::sync::Arc;

use ddm_api_types::db::MulticastRoute;
use ddm_protocol::v3::{
    MulticastDestination, MulticastPathVector, MulticastUpdate,
};
use slog::Logger;

use super::{ExchangeHandlerContext, send_update};
use crate::dbg;
use crate::exchange::ExchangeError;
use crate::sm::{Config, PeerIdentity, SmContext};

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
        // and interface to exclude routes learned from the requesting
        // server on this link.
        //
        // Suppose only servers B and C announce a group to transit router
        // T0. When server A pulls, T0 returns one path, [T0]. If B
        // withdraws, A still gets [T0]. T0 omits the group from its
        // response to C because C advertised the remaining route.
        //
        // See the `db::mcast` module docs for why server A gets the same path
        // regardless of which server T0 selects.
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
) -> Option<MulticastUpdate> {
    let (import, remove) = partition_multicast_update(
        update,
        &ctx.router_id,
        peer.addr,
        &ctx.config.if_name,
        &ctx.log,
    );

    let changes = ctx.db.update_imported_mcast(&import, &remove);
    if changes.is_empty() {
        return None;
    }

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
    for pv in &sans_loops.announce {
        let path = pv.path.as_slice();
        announced
            .entry(pv.destination)
            .and_modify(|best| *best = path.min(*best))
            .or_insert(path);
    }

    let mut removed_dsts: HashSet<_> =
        update.withdraw.iter().map(|pv| pv.destination).collect();
    for pv in update.announce.difference(&sans_loops.announce) {
        if announced.contains_key(&pv.destination) {
            continue;
        }
        dbg!(
            log,
            if_name,
            "loop detected: treating multicast announcement for {} via \
             {peer_addr} as a withdrawal (path {:?})",
            pv.destination.key,
            pv.path,
        );
        removed_dsts.insert(pv.destination);
    }

    let import = announced
        .into_iter()
        .filter(|(destination, _)| !removed_dsts.contains(destination))
        .map(|(destination, path)| route(destination, path.to_vec()))
        .collect();
    let remove = removed_dsts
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
    use std::sync::mpsc::{Receiver, TryRecvError, channel};
    use std::time::Duration;

    use ddm_api_types::db::{MulticastRoute, RouterKind};
    use ddm_api_types::net::{
        ExternalMulticastIp, MulticastDestination, MulticastRouteKey,
        UnderlayMulticastIpv6,
    };
    use ddm_protocol::v3;
    use dropshot::ConfigDropshot;
    use dropshot::test_util::{TestContext, read_json};
    use hyper::{Method, StatusCode};
    use slog::{Discard, Logger, o};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::runtime::Runtime;
    use tokio::sync::oneshot;

    use super::super::{
        ExchangeHandlerContext, MAX_EXCHANGE_BODY_BYTES, api_description,
        handle_pull, handle_push, send_update_common,
    };
    use super::{collect_multicast, partition_multicast_update};
    use crate::db::{Db, Route};
    use crate::defaults::{
        EXCHANGE_EVENT_TIMEOUT, EXCHANGE_INITIAL_PULL_ATTEMPTS,
        EXCHANGE_INITIAL_PULL_INTERVAL, EXCHANGE_PERIODIC_PULL_INTERVAL,
    };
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
    fn withdrawal_wins_over_announcement() {
        // Destination 1 is in both the announce and withdraw sets.
        let update = v3::MulticastUpdate {
            announce: HashSet::from([vector(1, &["a"])]),
            withdraw: HashSet::from([vector(1, &["a"]), vector(2, &["a"])]),
        };
        let db = Db::new();
        let existing = HashSet::from([route(1)]);
        db.update_imported_mcast(&existing, &HashSet::new());

        let (import, remove) = partition(&update);
        let applied = db.update_imported_mcast(&import, &remove);

        assert_eq!(applied.removed, existing);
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

    type ExchangeServer = TestContext<Arc<ExchangeHandlerContext>>;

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
                        if_index: 0,
                        if_name: "test0".into(),
                        aobj_name: "test0/v6".into(),
                        addr: Ipv6Addr::LOCALHOST,
                        solicit_interval: Duration::from_secs(1),
                        discovery_read_timeout: Duration::from_secs(1),
                        ip_addr_wait: Duration::from_secs(1),
                        expire_threshold: Duration::from_secs(3),
                        exchange_timeout: Duration::from_secs(5),
                        exchange_initial_pull_interval:
                            EXCHANGE_INITIAL_PULL_INTERVAL,
                        exchange_initial_pull_attempts:
                            EXCHANGE_INITIAL_PULL_ATTEMPTS,
                        exchange_periodic_pull_interval:
                            EXCHANGE_PERIODIC_PULL_INTERVAL,
                        exchange_event_timeout: EXCHANGE_EVENT_TIMEOUT,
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
                    pending_update: Default::default(),
                },
                events,
            }
        }

        fn server(
            &self,
            session: Arc<ExchangeSession>,
            peer: PeerIdentity,
        ) -> ExchangeServer {
            let handler = ExchangeHandlerContext {
                ctx: self.ctx.clone(),
                peer,
                session,
            };
            TestContext::new(
                api_description().unwrap(),
                Arc::new(handler),
                &ConfigDropshot {
                    bind_address: (Ipv6Addr::LOCALHOST, 0).into(),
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

    fn pull_response(update: &v3::Update) -> v3::PullResponse {
        v3::PullResponse {
            underlay: None,
            tunnel: None,
            multicast: update.multicast.as_ref().map(|m| m.announce.clone()),
        }
    }

    fn push(ctx: &SmContext, session: &Arc<ExchangeSession>, u: &v3::Update) {
        handle_push(u.clone(), ctx, &peer(Version::V3), session);
    }

    fn finish_pull(
        ctx: &SmContext,
        session: &Arc<ExchangeSession>,
        pr: v3::PullResponse,
    ) {
        handle_pull(pr, ctx, &peer(Version::V3), session);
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
        ctx.db
            .update_imported_mcast(&HashSet::from(routes), &HashSet::new());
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
        s0.begin_pull();
        s1.begin_pull();
        finish_pull(&a0, &s0, snap(&t0));
        finish_pull(&a1, &s1, snap(&t1));
        let both = BTreeMap::from([
            ("test0".into(), vec!["T0".into()]),
            ("test1".into(), vec!["T1".into()]),
        ]);
        assert_eq!(paths(), both);

        t0.ctx.db.remove_nexthop_mcast(B_ADDR, "to_b");
        assert_eq!(collect_multicast(&t0), via_t0);
        assert!(collect_multicast(&t0_to_c).is_empty());
        assert_eq!(collect_multicast(&t0_to_readdressed_c), via_t0);
        s0.begin_pull();
        finish_pull(&a0, &s0, snap(&t0));
        assert_eq!(paths(), both);

        t0.ctx.db.remove_nexthop_mcast(C_ADDR, "to_c");
        assert!(collect_multicast(&t0).is_empty());
        push(&a0, &s0, &withdrawal());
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

        let init = refresh(&t0, announce);
        assert_eq!(init.announce, HashSet::from([vector(1, &["T0"])]));
        assert!(init.withdraw.is_empty());
        assert_eq!(init.announce, collect_multicast(&t0));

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
        let server = fixture.server(publish(ctx), peer(Version::V3));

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
        let old_server = fixture.server(old_session.clone(), peer(Version::V3));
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

        let fresh_server = fixture.server(fresh_session, peer(Version::V3));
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

        push(ctx, &session, &update);
        assert!(ctx.db.imported_from(PEER).is_empty());
        assert!(ctx.db.imported_tunnel().is_empty());
        assert!(ctx.db.imported_mcast().is_empty());
    }

    fn rejected_push(
        ctx: &SmContext,
        server: &ExchangeServer,
        update: v3::Update,
    ) -> ExchangeError {
        let error = send_update_common(
            ctx,
            format!("http://{}/v3/push", server.server.local_addr()),
            serde_json::to_string(&update).unwrap(),
            ctx.config.clone(),
            ctx.rt.clone(),
            ctx.log.clone(),
        )
        .unwrap_err();
        assert_eq!(ctx.stats.update_send_fail.load(Ordering::Relaxed), 1);
        error
    }

    #[test]
    fn oversized_multicast_push_is_rejected() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let server = fixture.server(session, peer(Version::V3));
        let element = "x".repeat(MAX_EXCHANGE_BODY_BYTES);
        let update = v3::MulticastUpdate::announce(HashSet::from([vector(
            1,
            &[&element],
        )]))
        .into();

        let error = rejected_push(ctx, &server, update);
        assert!(
            matches!(
                error,
                ExchangeError::Http(status)
                    if status.is_client_error()
                        && status != StatusCode::CONFLICT
            ),
            "{error:?}"
        );
        assert!(ctx.db.imported_mcast().is_empty());

        rt.block_on(server.teardown());
    }

    #[test]
    fn multicast_exchange_during_v2_to_v3_upgrade() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let server = fixture.server(session.clone(), peer(Version::V2));
        ctx.db.originate_mcast(&HashSet::from([destination(2)]));

        let pull_json = |server: &ExchangeServer, path: &str| {
            rt.block_on(async {
                let mut resp = server
                    .client_testctx
                    .make_request_no_body(Method::GET, path, StatusCode::OK)
                    .await
                    .unwrap();
                read_json::<serde_json::Value>(&mut resp).await
            })
        };

        assert_eq!(
            pull_json(&server, "/v2/pull"),
            serde_json::json!({ "underlay": null, "tunnel": null }),
        );
        rt.block_on(server.client_testctx.make_request_error(
            Method::GET,
            "/v3/pull",
            StatusCode::CONFLICT,
        ));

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
        let update = v3::Update {
            underlay: Some(v3::UnderlayUpdate::announce(HashSet::from([
                underlay.clone(),
            ]))),
            tunnel: Some(v3::TunnelUpdate::announce(HashSet::from([tunnel]))),
            multicast: None,
        };
        push_v3(&rt, &server, &update);

        let imported = ctx.db.imported_from(PEER);
        assert_eq!(
            imported
                .iter()
                .map(|route| route.destination)
                .collect::<Vec<_>>(),
            vec![underlay.destination],
        );
        let tunnels = ctx.db.imported_tunnel();
        assert_eq!(
            tunnels.iter().map(|route| route.origin).collect::<Vec<_>>(),
            vec![tunnel],
        );
        let (announce, route) = announcement();
        assert!(matches!(
            rejected_push(ctx, &server, announce.clone()),
            ExchangeError::Http(StatusCode::CONFLICT)
        ));
        assert!(ctx.db.imported_mcast().is_empty());

        expire(ctx, &session);
        rt.block_on(server.teardown());
        let server = fixture.server(publish(ctx), peer(Version::V3));
        let pulled: v3::PullResponse =
            serde_json::from_value(pull_json(&server, "/v3/pull")).unwrap();
        assert_eq!(pulled.multicast, Some(HashSet::from([vector(2, &[])])));
        push_v3(&rt, &server, &announce);
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([route]));
        rt.block_on(server.teardown());
    }

    #[test]
    fn canceled_session_rejects_updates() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let server = fixture.server(session.clone(), peer(Version::V3));
        let (update, _) = announcement();

        session.cancel();
        push_v3(&rt, &server, &update);
        assert!(ctx.db.imported_mcast().is_empty());

        rt.block_on(server.teardown());
    }

    #[test]
    fn pull_does_not_reinstall_withdrawn_route() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let server = fixture.server(session.clone(), peer(Version::V3));
        let (announce, route) = announcement();
        session.begin_pull();
        finish_pull(ctx, &session, pull_response(&announce));
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([route]));

        session.begin_pull();
        push_v3(&rt, &server, &withdrawal());
        assert!(ctx.db.imported_mcast().is_empty());

        finish_pull(ctx, &session, pull_response(&announce));
        assert!(ctx.db.imported_mcast().is_empty());
        assert!(session.pending().is_none());

        rt.block_on(server.teardown());
    }

    async fn accept_pull(
        listener: &TcpListener,
        content_length: usize,
    ) -> TcpStream {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert_ne!(sock.read_buf(&mut request).await.unwrap(), 0);
        }
        assert!(request.starts_with(b"GET /v3/pull "));
        let hdr = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {content_length}\r\n\r\n"
        );
        sock.write_all(hdr.as_bytes()).await.unwrap();
        sock
    }

    /// Serve one pull request and pause halfway through the response body.
    /// The test waits on `paused_rx`, and then sends on `resume_tx` to let the
    /// peer finish.
    fn paused_pull_peer(
        rt: &Runtime,
        resp: &v3::PullResponse,
    ) -> (
        u16,
        oneshot::Receiver<()>,
        oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let body = serde_json::to_vec(resp).unwrap();
        let listener = rt.block_on(TcpListener::bind("[::1]:0")).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (paused_tx, paused_rx) = oneshot::channel();
        let (resume_tx, resume_rx) = oneshot::channel::<()>();
        let handle = rt.spawn(async move {
            let mut sock = accept_pull(&listener, body.len()).await;
            let (head, tail) = body.split_at(body.len() / 2);
            sock.write_all(head).await.unwrap();
            paused_tx.send(()).unwrap();
            resume_rx.await.unwrap();
            sock.write_all(tail).await.unwrap();
        });
        (port, paused_rx, resume_tx, handle)
    }

    #[test]
    fn retry_after_invalid_multicast() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let listener = rt.block_on(TcpListener::bind("[::1]:0")).unwrap();
        let mut fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        fixture.ctx.config.exchange_port =
            listener.local_addr().unwrap().port();
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let remote = PeerIdentity {
            addr: Ipv6Addr::LOCALHOST,
            ..peer(Version::V3)
        };
        let server = fixture.server(session.clone(), remote.clone());

        let mut resp = serde_json::json!({
            "underlay": [{"destination": "fd00:1::/64", "path": ["peer"]}],
            "tunnel": [{
                "overlay_prefix": "203.0.113.0/24",
                "boundary_addr": "fd00:1701::a",
                "vni": 47
            }],
            "multicast": [vector(1, &["peer"]), vector(2, &["via", "peer"])],
        });
        let valid = serde_json::to_vec(&resp).unwrap();
        resp["multicast"][1]["destination"]["underlay_group"] =
            "fd00::1".into();
        let invalid = serde_json::to_vec(&resp).unwrap();
        let remote_peer = rt.spawn({
            let ctx = ctx.clone();
            let remote = remote.clone();
            let session = session.clone();
            async move {
                let mut sock = accept_pull(&listener, invalid.len()).await;
                handle_push(withdrawal(), &ctx, &remote, &session);
                sock.write_all(&invalid).await.unwrap();

                let mut sock = accept_pull(&listener, valid.len()).await;
                sock.write_all(&valid).await.unwrap();
            }
        });

        assert!(matches!(
            crate::exchange::pull(ctx, &remote, &session),
            Err(ExchangeError::SerdeJson(e)) if e.is_data()
        ));
        assert!(ctx.db.imported().is_empty());
        assert!(ctx.db.imported_tunnel().is_empty());
        assert!(ctx.db.imported_mcast().is_empty());
        assert!(session.pending().is_none());

        let pushed = vector(2, &["peer"]);
        let announce = v3::MulticastUpdate::announce(HashSet::from([pushed]));
        push_v3(&rt, &server, &announce.into());
        assert_eq!(ctx.db.imported_mcast().len(), 1);

        crate::exchange::pull(ctx, &remote, &session).unwrap();
        rt.block_on(remote_peer).unwrap();
        assert!(session.pending().is_none());
        assert_eq!(ctx.db.imported_count_from(remote.addr), 1);
        assert_eq!(ctx.db.imported_tunnel_count_from(remote.addr), 1);
        let paths = ctx
            .db
            .imported_mcast()
            .into_iter()
            .map(|route| (route.destination, route.path))
            .collect::<HashSet<_>>();
        assert_eq!(
            paths,
            HashSet::from([
                (destination(1), vec!["peer".into()]),
                (destination(2), vec!["via".into(), "peer".into()]),
            ])
        );
        rt.block_on(server.teardown());
    }

    #[test]
    fn push_during_paused_pull() {
        let rt = Runtime::new().unwrap();
        let _guard = rt.enter();
        let snapshot = v3::PullResponse {
            multicast: Some(HashSet::from([
                vector(1, &["peer"]),
                vector(2, &["peer"]),
            ])),
            ..Default::default()
        };

        let (port, paused, resume, remote_peer) =
            paused_pull_peer(&rt, &snapshot);
        let mut fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        fixture.ctx.config.exchange_port = port;
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let remote = PeerIdentity {
            addr: Ipv6Addr::LOCALHOST,
            ..peer(Version::V3)
        };
        let server = fixture.server(session.clone(), remote.clone());
        let fetch = rt.spawn_blocking({
            let ctx = ctx.clone();
            let session = session.clone();
            move || crate::exchange::pull(&ctx, &remote, &session)
        });
        let timeout = Duration::from_secs(5);
        let pause = rt
            .block_on(tokio::time::timeout(timeout, paused))
            .expect("timed out waiting for the peer to pause the pull");
        if pause.is_err() {
            rt.block_on(remote_peer).unwrap();
            panic!("peer exited before pausing the pull");
        }

        // Withdraw destination 1 while the peer is paused. The pull
        // should import only destination 2.
        push_v3(&rt, &server, &withdrawal());

        resume.send(()).unwrap();
        rt.block_on(tokio::time::timeout(timeout, async {
            remote_peer.await.unwrap();
            fetch.await.unwrap().unwrap();
        }))
        .expect("timed out waiting for the pull to finish");

        let paths = ctx
            .db
            .imported_mcast()
            .into_iter()
            .map(|route| (route.destination, route.path))
            .collect::<HashSet<_>>();
        assert_eq!(
            paths,
            HashSet::from([(destination(2), vec!["peer".into()])])
        );
        assert!(session.pending().is_none());

        rt.block_on(server.teardown());
    }

    #[test]
    fn pull_overtakes_withdrawal() {
        let rt = Runtime::new().unwrap();
        let receiver = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &receiver.ctx;
        let session = publish(ctx);

        let advertiser = transit_with_subscribers(&rt, "peer");
        let db = &advertiser.ctx.db;
        db.remove_nexthop_mcast(B_ADDR, "to_b");
        let removed = db.remove_nexthop_mcast(C_ADDR, "to_c");
        assert!(collect_multicast(&advertiser).is_empty());
        let delayed_withdrawal = withdrawal();

        // C resubscribes while the withdrawal is in flight, so the
        // advertiser includes the group in its pull response.
        db.update_imported_mcast(&removed, &HashSet::new());
        let (reannounce, route) = announcement();
        session.begin_pull();
        let resp = v3::PullResponse {
            multicast: Some(collect_multicast(&advertiser)),
            ..Default::default()
        };

        // The pull response reaches us before the withdrawal. We apply
        // the withdrawal even though the response already reflects the
        // new subscription.
        let expected = HashSet::from([route]);
        finish_pull(ctx, &session, resp);
        assert_eq!(ctx.db.imported_mcast(), expected);

        push(ctx, &session, &delayed_withdrawal);
        assert!(ctx.db.imported_mcast().is_empty());

        push(ctx, &session, &reannounce);
        assert_eq!(ctx.db.imported_mcast(), expected);
    }

    #[test]
    fn pull_skips_over_withdrawn_destination() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Transit);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        session.begin_pull();

        // We get the withdrawal before we've imported the route, and we drop
        // destination 1 from the pull response.
        push(ctx, &session, &withdrawal());
        assert!(ctx.db.imported_mcast().is_empty());

        let other = vector(2, &["peer"]);
        let resp = v3::PullResponse {
            multicast: Some(HashSet::from([
                vector(1, &["peer"]),
                other.clone(),
            ])),
            ..Default::default()
        };
        finish_pull(ctx, &session, resp);
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([route(2)]));
        assert_redistributed(
            &fixture.events,
            &v3::MulticastUpdate::announce(HashSet::from([other])),
        );

        let (announce, first) = announcement();
        push(ctx, &session, &announce);
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([first, route(2)]));
        assert_redistributed(
            &fixture.events,
            announce.multicast.as_ref().unwrap(),
        );
    }

    #[test]
    fn empty_push_preserves_multicast_pull() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, route) = announcement();

        session.begin_pull();
        push(ctx, &session, &v3::MulticastUpdate::default().into());
        push(ctx, &session, &v3::Update::default());

        finish_pull(ctx, &session, pull_response(&announce));
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([route]));
    }

    #[test]
    fn unicast_push_preserves_multicast_pull() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Transit);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, route) = announcement();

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
        let mut resp = v3::PullResponse {
            underlay: Some(HashSet::from([underlay])),
            tunnel: Some(HashSet::from([tunnel])),
            multicast: None,
        };
        session.begin_pull();
        push(ctx, &session, &v3::Update::announce(resp.clone()));
        fixture.events.try_recv().unwrap();

        let watch = ctx.db.watch();
        let multicast = announce.multicast.unwrap();
        resp.multicast = Some(multicast.announce.clone());
        finish_pull(ctx, &session, resp);
        assert!(!watch.has_changed().unwrap());
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([route]));
        assert_redistributed(&fixture.events, &multicast);
    }

    #[test]
    fn pull_keeps_the_pushed_multicast_path() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, _) = announcement();
        push(ctx, &session, &announce);

        session.begin_pull();
        let new_path = vector(1, &["other", "peer"]);
        push(
            ctx,
            &session,
            &v3::MulticastUpdate::announce(HashSet::from([new_path.clone()]))
                .into(),
        );

        finish_pull(ctx, &session, pull_response(&announce));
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

        session.begin_pull();
        push(ctx, &session, &withdrawal());

        let underlay = v3::PathVector {
            destination: "fd00:1::/64".parse().unwrap(),
            path: vec!["peer".into()],
        };
        let pr = v3::PullResponse {
            underlay: Some(HashSet::from([underlay])),
            ..pull_response(&announce)
        };
        finish_pull(ctx, &session, pr);
        assert_eq!(ctx.db.imported_from(PEER).len(), 1);
        assert!(ctx.db.imported_mcast().is_empty());
    }

    #[test]
    fn pull_keeps_other_paths_to_the_same_prefix() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Transit);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let withdrawn = v3::PathVector {
            destination: "fd00:1::/64".parse().unwrap(),
            path: vec!["a".into(), "peer".into()],
        };
        let other = v3::PathVector {
            destination: withdrawn.destination,
            path: vec!["b".into(), "peer".into()],
        };
        let missing = v3::PathVector {
            destination: withdrawn.destination,
            path: vec!["c".into(), "peer".into()],
        };
        ctx.db.import(&HashSet::from([Route {
            destination: withdrawn.destination,
            path: withdrawn.path.clone(),
            nexthop: PEER,
            ifname: ctx.config.if_name.clone(),
        }]));
        let withdraw = v3::UnderlayUpdate::withdraw(HashSet::from([
            withdrawn.clone(),
            missing.clone(),
        ]));
        session.begin_pull();
        push(ctx, &session, &withdraw.into());
        assert!(ctx.db.imported_from(PEER).is_empty());
        let Ok(Event::Peer(PeerEvent::Redistribute(update))) =
            fixture.events.try_recv()
        else {
            panic!("expected a withdrawal");
        };
        let underlay = update.underlay.unwrap();
        assert!(underlay.announce.is_empty());
        assert_eq!(underlay.withdraw, HashSet::from([withdrawn.clone()]));
        assert!(matches!(
            fixture.events.try_recv(),
            Err(TryRecvError::Empty)
        ));

        let resp = v3::PullResponse {
            underlay: Some(HashSet::from([withdrawn, other.clone(), missing])),
            ..Default::default()
        };
        finish_pull(ctx, &session, resp);
        let routes = ctx.db.imported_from(PEER);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes.iter().next().unwrap().path, other.path);
        let Ok(Event::Peer(PeerEvent::Redistribute(update))) =
            fixture.events.try_recv()
        else {
            panic!("expected a redistribute event");
        };
        let underlay = update.underlay.unwrap();
        assert_eq!(underlay.announce, HashSet::from([other]));
        assert!(underlay.withdraw.is_empty());
        assert!(matches!(
            fixture.events.try_recv(),
            Err(TryRecvError::Empty)
        ));
    }

    #[test]
    fn pull_keeps_other_tunnel_origins() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        // Same overlay prefix, different boundary address.
        let withdrawn = v3::TunnelOrigin {
            overlay_prefix: "203.0.113.0/24".parse().unwrap(),
            boundary_addr: "fd00:1701::a".parse().unwrap(),
            vni: 47,
            metric: 0,
        };
        let other = v3::TunnelOrigin {
            boundary_addr: "fd00:1701::b".parse().unwrap(),
            ..withdrawn
        };
        let withdraw = v3::TunnelUpdate::withdraw(HashSet::from([withdrawn]));
        session.begin_pull();
        push(ctx, &session, &withdraw.into());
        let resp = v3::PullResponse {
            tunnel: Some(HashSet::from([withdrawn, other])),
            ..Default::default()
        };
        finish_pull(ctx, &session, resp);
        let routes = ctx.db.imported_tunnel();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes.iter().next().unwrap().origin, other);
    }

    #[test]
    fn pull_keeps_omitted_multicast_routes() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Transit);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, first) = announcement();
        session.begin_pull();
        finish_pull(ctx, &session, pull_response(&announce));
        assert_redistributed(
            &fixture.events,
            announce.multicast.as_ref().unwrap(),
        );

        session.begin_pull();
        let second = HashSet::from([vector(2, &[])]);
        let resp = v3::PullResponse {
            multicast: Some(second.clone()),
            ..Default::default()
        };
        finish_pull(ctx, &session, resp);
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([first, route(2)]));
        assert_redistributed(
            &fixture.events,
            &v3::MulticastUpdate::announce(second),
        );

        let withdraw = withdrawal();
        push(ctx, &session, &withdraw);
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([route(2)]));
        assert_redistributed(
            &fixture.events,
            withdraw.multicast.as_ref().unwrap(),
        );
    }

    #[test]
    fn empty_pull_clears_pushed_keys() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Server);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, route) = announcement();
        session.begin_pull();
        push(ctx, &session, &announce);

        let pr = v3::PullResponse {
            multicast: Some(HashSet::new()),
            ..Default::default()
        };
        finish_pull(ctx, &session, pr);
        assert!(session.pending().is_none());
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([route.clone()]));

        push(ctx, &session, &withdrawal());
        assert!(ctx.db.imported_mcast().is_empty());
        session.begin_pull();
        finish_pull(ctx, &session, pull_response(&announce));
        assert_eq!(ctx.db.imported_mcast(), HashSet::from([route]));
    }

    fn assert_redistributed(
        events: &Receiver<Event>,
        expected: &v3::MulticastUpdate,
    ) {
        let Ok(Event::Peer(PeerEvent::Redistribute(update))) =
            events.try_recv()
        else {
            panic!("expected a redistribute event");
        };
        assert!(update.underlay.is_none());
        assert!(update.tunnel.is_none());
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
        session.begin_pull();
        push(ctx, &session, &announce);
        assert_redistributed(
            &fixture.events,
            announce.multicast.as_ref().unwrap(),
        );

        finish_pull(ctx, &session, pull_response(&announce));
        assert!(fixture.events.try_recv().is_err());
    }

    #[test]
    fn transit_pull_redistributes_before_same_push() {
        let rt = Runtime::new().unwrap();
        let fixture = ExchangeFixture::new(&rt, RouterKind::Transit);
        let ctx = &fixture.ctx;
        let session = publish(ctx);
        let (announce, _) = announcement();

        session.begin_pull();
        finish_pull(ctx, &session, pull_response(&announce));
        assert_redistributed(
            &fixture.events,
            announce.multicast.as_ref().unwrap(),
        );
        push(ctx, &session, &announce);
        assert!(fixture.events.try_recv().is_err());

        let withdraw = withdrawal();
        push(ctx, &session, &withdraw);
        assert_redistributed(
            &fixture.events,
            withdraw.multicast.as_ref().unwrap(),
        );
        assert!(ctx.db.imported_mcast().is_empty());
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

        session.begin_pull();
        finish_pull(ctx, &session, snap.clone());
        let expected = v3::MulticastUpdate::announce(HashSet::from([vector(
            1,
            &["a", "peer"],
        )]));
        assert_redistributed(&fixture.events, &expected);

        session.begin_pull();
        finish_pull(ctx, &session, snap);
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
