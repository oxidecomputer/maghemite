use std::{
    collections::{HashMap, HashSet},
    net::Ipv6Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use ddm_api_types_versions::latest::net::TunnelOrigin;
use dpd_client::types::{
    Ipv4Route, Ipv6Route, LinkId, LinkState, PortId, PortMedia, PortPrbsMode,
    PortSpeed, Route,
};
use mg_api_types::rdb::path::Path;
use mg_common::stats::MgLowerStats;
use mg_common::wait_for;
use oxnet::{IpNet, Ipv4Net, Ipv6Net};
use rdb::types::{RouterInfo, RouterUuid};
use rdb::{DEFAULT_ROUTER_ID, Rib, RouterDb, StaticRouteKey};

use crate::dendrite::get_routes_for_prefix;
use crate::platform::test::{TestDdm, TestDpd, TestSwitchZone};

#[tokio::test]
async fn sync_prefix_test() {
    let rt = Arc::new(tokio::runtime::Handle::current());
    let (tx, done) = std::sync::mpsc::channel::<()>();

    std::thread::spawn(move || {
        let dpd = TestDpd::default();
        let ddm = TestDdm::default();
        let sw = TestSwitchZone {
            routes: HashMap::default(),
            default_ifname: Some(String::from("tfportqsfp0_0")),
            default_gw: "1.2.3.4".parse().unwrap(),
        };
        let tep: Ipv6Addr = "fd00:a:b:c::d".parse().unwrap();

        let mut rib = Rib::default();

        test_setup(tep, &dpd, &ddm, &mut rib);

        // extra prefix should get picked up by tunnel routing
        rib.insert(
            "4.0.0.0/24".parse::<Ipv4Net>().unwrap().into(),
            vec![Path {
                nexthop: "3.0.0.1".parse().unwrap(),
                nexthop_interface: None,
                shutdown: false,
                rib_priority: 10,
                bgp: None,
                vlan_id: None,
            }]
            .into_iter()
            .collect(),
        );

        let log = util::test::logger();

        crate::sync_prefix(
            DEFAULT_ROUTER_ID,
            tep,
            &rib,
            &"4.0.0.0/24".parse::<Ipv4Net>().unwrap().into(),
            &dpd,
            &ddm,
            &sw,
            &log,
            &rt,
        )
        .expect("sync prefix run");

        // There are four lights!
        assert_eq!(ddm.tunnel_originated.lock().unwrap().len(), 4);
        assert_eq!(dpd.v4_routes.lock().unwrap().len(), 4);

        tx.send(()).unwrap();
    });

    done.recv().unwrap();
}

#[tokio::test]
async fn sync_link_down_test() {
    let rt = Arc::new(tokio::runtime::Handle::current());
    let (tx, done) = std::sync::mpsc::channel::<()>();

    std::thread::spawn(move || {
        let dpd = TestDpd::default();
        let ddm = TestDdm::default();
        let sw = TestSwitchZone {
            routes: vec![(
                "3.0.0.1/32".parse().unwrap(),
                (
                    Some(String::from("tfportqsfp1_0")),
                    "3.0.0.254".parse().unwrap(),
                ),
            )]
            .into_iter()
            .collect(),
            default_ifname: Some(String::from("tfportqsfp0_0")),
            default_gw: "1.2.3.4".parse().unwrap(),
        };
        let tep: Ipv6Addr = "fd00:a:b:c::d".parse().unwrap();

        let log = util::test::logger();
        let mut rib = Rib::default();

        test_setup(tep, &dpd, &ddm, &mut rib);

        let do_sync = || {
            crate::sync_prefix(
                DEFAULT_ROUTER_ID,
                tep,
                &rib,
                &"3.0.0.0/24".parse::<Ipv4Net>().unwrap().into(),
                &dpd,
                &ddm,
                &sw,
                &log,
                &rt,
            )
            .expect("sync prefix run");
        };

        // Should be 3 routes with all links up
        do_sync();
        assert_eq!(ddm.tunnel_originated.lock().unwrap().len(), 3);
        assert_eq!(dpd.v4_routes.lock().unwrap().len(), 3);

        // Take down a link and sync
        // One route should be gone with a link down
        dpd.links.lock().unwrap().get_mut(1).unwrap().link_state =
            LinkState::Down;
        do_sync();
        assert_eq!(ddm.tunnel_originated.lock().unwrap().len(), 2);
        assert_eq!(dpd.v4_routes.lock().unwrap().len(), 2);

        // Bring link back up and sync
        // One route should be back to 3 routes
        dpd.links.lock().unwrap().get_mut(1).unwrap().link_state =
            LinkState::Up;
        do_sync();
        assert_eq!(ddm.tunnel_originated.lock().unwrap().len(), 3);
        assert_eq!(dpd.v4_routes.lock().unwrap().len(), 3);

        tx.send(()).unwrap();
    });

    // There are two lights?
    done.recv().unwrap();
}

fn test_setup(tep: Ipv6Addr, dpd: &TestDpd, ddm: &TestDdm, rib: &mut Rib) {
    // Set up dpd links
    dpd.links.lock().unwrap().push(dpd_client::types::Link {
        address: dpd_client::types::MacAddr {
            a: [1, 1, 1, 1, 1, 1],
        },
        asic_id: 3,
        autoneg: false,
        enabled: true,
        fec: None,
        fsm_state: String::default(),
        ipv6_enabled: false,
        kr: false,
        link_id: LinkId(0),
        link_state: LinkState::Up,
        media: PortMedia::Optical,
        port_id: PortId::Qsfp("qsfp0".parse().unwrap()),
        prbs: PortPrbsMode::Mission,
        presence: true,
        speed: PortSpeed::Speed100G,
        tofino_connector: 5,
    });
    dpd.links.lock().unwrap().push(dpd_client::types::Link {
        address: dpd_client::types::MacAddr {
            a: [2, 2, 2, 2, 2, 2],
        },
        asic_id: 4,
        autoneg: false,
        enabled: true,
        fec: None,
        fsm_state: String::default(),
        ipv6_enabled: false,
        kr: false,
        link_id: LinkId(0),
        link_state: LinkState::Up,
        media: PortMedia::Optical,
        port_id: PortId::Qsfp("qsfp1".parse().unwrap()),
        prbs: PortPrbsMode::Mission,
        presence: true,
        speed: PortSpeed::Speed100G,
        tofino_connector: 6,
    });

    // Add three initial prefixes to dpd
    dpd.v4_routes.lock().unwrap().insert(
        (DEFAULT_ROUTER_ID, "1.0.0.0/24".parse().unwrap()),
        vec![dpd_client::types::Route::V4(Ipv4Route {
            link_id: LinkId(0),
            port_id: PortId::Qsfp("qsfp0".parse().unwrap()),
            tag: String::from("mg_lower_test"),
            tgt_ip: "1.0.0.1".parse().unwrap(),
            vlan_id: None,
        })],
    );
    dpd.v4_routes.lock().unwrap().insert(
        (DEFAULT_ROUTER_ID, "2.0.0.0/24".parse().unwrap()),
        vec![dpd_client::types::Route::V4(Ipv4Route {
            link_id: LinkId(0),
            port_id: PortId::Qsfp("qsfp0".parse().unwrap()),
            tag: String::from("mg_lower_test"),
            tgt_ip: "2.0.0.1".parse().unwrap(),
            vlan_id: None,
        })],
    );
    dpd.v4_routes.lock().unwrap().insert(
        (DEFAULT_ROUTER_ID, "3.0.0.0/24".parse().unwrap()),
        vec![dpd_client::types::Route::V4(Ipv4Route {
            link_id: LinkId(0),
            port_id: PortId::Qsfp("qsfp1".parse().unwrap()),
            tag: String::from("mg_lower_test"),
            tgt_ip: "3.0.0.1".parse().unwrap(),
            vlan_id: None,
        })],
    );

    // Add three initial prefixes to ddm
    ddm.tunnel_originated.lock().unwrap().push(TunnelOrigin {
        boundary_addr: tep,
        metric: 0,
        overlay_prefix: "1.0.0.0/24".parse().unwrap(),
        vni: 1701,
        router_id: None,
    });
    ddm.tunnel_originated.lock().unwrap().push(TunnelOrigin {
        boundary_addr: tep,
        metric: 0,
        overlay_prefix: "2.0.0.0/24".parse().unwrap(),
        vni: 1701,
        router_id: None,
    });
    ddm.tunnel_originated.lock().unwrap().push(TunnelOrigin {
        boundary_addr: tep,
        metric: 0,
        overlay_prefix: "3.0.0.0/24".parse().unwrap(),
        vni: 1701,
        router_id: None,
    });

    // Add three initial prefixes to rib
    rib.insert(
        "1.0.0.0/24".parse::<Ipv4Net>().unwrap().into(),
        vec![Path {
            nexthop: "1.0.0.1".parse().unwrap(),
            nexthop_interface: None,
            shutdown: false,
            rib_priority: 10,
            bgp: None,
            vlan_id: None,
        }]
        .into_iter()
        .collect(),
    );
    rib.insert(
        "2.0.0.0/24".parse::<Ipv4Net>().unwrap().into(),
        vec![Path {
            nexthop: "2.0.0.1".parse().unwrap(),
            nexthop_interface: None,
            shutdown: false,
            rib_priority: 10,
            bgp: None,
            vlan_id: None,
        }]
        .into_iter()
        .collect(),
    );
    rib.insert(
        "3.0.0.0/24".parse::<Ipv4Net>().unwrap().into(),
        vec![Path {
            nexthop: "3.0.0.1".parse().unwrap(),
            nexthop_interface: None,
            shutdown: false,
            rib_priority: 10,
            bgp: None,
            vlan_id: None,
        }]
        .into_iter()
        .collect(),
    );
}

/// Set up the minimal link state that v4-over-v6 tests need.
/// All tests use qsfp0/link 0 as the port backing the v6 nexthop.
fn v4_over_v6_link_setup(dpd: &TestDpd) {
    dpd.links.lock().unwrap().push(dpd_client::types::Link {
        address: dpd_client::types::MacAddr {
            a: [1, 1, 1, 1, 1, 1],
        },
        asic_id: 3,
        autoneg: false,
        enabled: true,
        fec: None,
        fsm_state: String::default(),
        ipv6_enabled: false,
        kr: false,
        link_id: LinkId(0),
        link_state: LinkState::Up,
        media: PortMedia::Optical,
        port_id: PortId::Qsfp("qsfp0".parse().unwrap()),
        prbs: PortPrbsMode::Mission,
        presence: true,
        speed: PortSpeed::Speed100G,
        tofino_connector: 5,
    });
}

/// Bug 1 + Bug 2: `get_routes_for_prefix` drops `Route::V6` entries that
/// are stored under an IPv4 prefix, so the caller never sees v4-over-v6
/// routes that are actually installed on the ASIC.
#[tokio::test]
async fn sync_v4_over_v6_readback() {
    let rt = Arc::new(tokio::runtime::Handle::current());
    let (tx, done) = std::sync::mpsc::channel::<()>();

    std::thread::spawn(move || {
        let dpd = TestDpd::default();
        v4_over_v6_link_setup(&dpd);

        // Pre-populate dpd with a Route::V6 entry for an IPv4 prefix,
        // exactly as `route_ipv4_over_ipv6_add` would store it.
        dpd.v4_routes.lock().unwrap().insert(
            (DEFAULT_ROUTER_ID, "5.0.0.0/24".parse().unwrap()),
            vec![Route::V6(Ipv6Route {
                link_id: LinkId(0),
                port_id: PortId::Qsfp("qsfp0".parse().unwrap()),
                tag: String::from("mg-lower"),
                tgt_ip: "fe80::1".parse().unwrap(),
                vlan_id: None,
            })],
        );

        let log = util::test::logger();
        let prefix: IpNet = "5.0.0.0/24".parse::<Ipv4Net>().unwrap().into();

        let result = get_routes_for_prefix(
            DEFAULT_ROUTER_ID,
            &dpd,
            &prefix,
            rt.clone(),
            log.clone(),
        )
        .expect("get_routes_for_prefix should not error");

        // The route we just inserted must be visible.  With the current
        // bugs the result is empty because Route::V6 is dropped.
        assert_eq!(
            result.len(),
            1,
            "v4-over-v6 route should appear in dpd_current, got {} entries",
            result.len()
        );

        tx.send(()).unwrap();
    });

    done.recv().unwrap();
}

/// Symptom of Bug 1 + 2: because `get_routes_for_prefix` never returns the
/// v4-over-v6 route, every `sync_prefix` call sees it as missing and adds
/// it again, causing the ASIC route count to grow without bound.
#[tokio::test]
async fn sync_v4_over_v6_idempotent() {
    let rt = Arc::new(tokio::runtime::Handle::current());
    let (tx, done) = std::sync::mpsc::channel::<()>();

    std::thread::spawn(move || {
        let dpd = TestDpd::default();
        let ddm = TestDdm::default();
        let sw = TestSwitchZone {
            routes: HashMap::default(),
            default_ifname: Some(String::from("tfportqsfp0_0")),
            default_gw: "1.2.3.4".parse().unwrap(),
        };
        let tep: Ipv6Addr = "fd00:a:b:c::d".parse().unwrap();
        v4_over_v6_link_setup(&dpd);

        // RIB contains one v4-over-v6 path for 5.0.0.0/24.
        let mut rib = Rib::default();
        rib.insert(
            "5.0.0.0/24".parse::<Ipv4Net>().unwrap().into(),
            vec![Path {
                nexthop: "fe80::1".parse().unwrap(),
                nexthop_interface: Some(String::from("tfportqsfp0_0")),
                shutdown: false,
                rib_priority: 10,
                bgp: None,
                vlan_id: None,
            }]
            .into_iter()
            .collect(),
        );

        // Need a ddm tunnel entry so the overlay bookkeeping is satisfied.
        ddm.tunnel_originated.lock().unwrap().push(TunnelOrigin {
            boundary_addr: tep,
            metric: 0,
            overlay_prefix: "5.0.0.0/24".parse().unwrap(),
            vni: 1701,
            router_id: None,
        });

        let log = util::test::logger();
        let prefix: IpNet = "5.0.0.0/24".parse::<Ipv4Net>().unwrap().into();

        // First sync — installs the route.
        crate::sync_prefix(
            DEFAULT_ROUTER_ID,
            tep,
            &rib,
            &prefix,
            &dpd,
            &ddm,
            &sw,
            &log,
            &rt,
        )
        .expect("first sync_prefix");

        let count_after_first = dpd
            .v4_routes
            .lock()
            .unwrap()
            .get(&(DEFAULT_ROUTER_ID, "5.0.0.0/24".parse().unwrap()))
            .map(|v| v.len())
            .unwrap_or(0);
        assert_eq!(count_after_first, 1, "first sync should install 1 route");

        // Second sync — should be a no-op; route is already on the ASIC.
        crate::sync_prefix(
            DEFAULT_ROUTER_ID,
            tep,
            &rib,
            &prefix,
            &dpd,
            &ddm,
            &sw,
            &log,
            &rt,
        )
        .expect("second sync_prefix");

        let count_after_second = dpd
            .v4_routes
            .lock()
            .unwrap()
            .get(&(DEFAULT_ROUTER_ID, "5.0.0.0/24".parse().unwrap()))
            .map(|v| v.len())
            .unwrap_or(0);
        assert_eq!(
            count_after_second, 1,
            "second sync should not add a duplicate; got {} routes",
            count_after_second
        );

        tx.send(()).unwrap();
    });

    done.recv().unwrap();
}

/// Bug 3 (compounded by Bug 1): a v4-over-v6 route that is no longer in
/// the RIB should be deleted from the ASIC.  The current code cannot
/// delete it because (a) `get_routes_for_prefix` never reads it back, so
/// it never appears in `dpd_current`, and (b) even if it did, the delete
/// loop in `update_dendrite` skips `IpAddr::V6` nexthops.
#[tokio::test]
async fn sync_v4_over_v6_removal() {
    let rt = Arc::new(tokio::runtime::Handle::current());
    let (tx, done) = std::sync::mpsc::channel::<()>();

    std::thread::spawn(move || {
        let dpd = TestDpd::default();
        let ddm = TestDdm::default();
        let sw = TestSwitchZone {
            routes: HashMap::default(),
            default_ifname: Some(String::from("tfportqsfp0_0")),
            default_gw: "1.2.3.4".parse().unwrap(),
        };
        let tep: Ipv6Addr = "fd00:a:b:c::d".parse().unwrap();
        v4_over_v6_link_setup(&dpd);

        // Pre-populate dpd with a v4-over-v6 route (as if a prior sync
        // installed it).
        dpd.v4_routes.lock().unwrap().insert(
            (DEFAULT_ROUTER_ID, "5.0.0.0/24".parse().unwrap()),
            vec![Route::V6(Ipv6Route {
                link_id: LinkId(0),
                port_id: PortId::Qsfp("qsfp0".parse().unwrap()),
                tag: String::from("mg-lower"),
                tgt_ip: "fe80::1".parse().unwrap(),
                vlan_id: None,
            })],
        );

        // RIB is empty for this prefix — the route should be withdrawn.
        let rib = Rib::default();

        let log = util::test::logger();
        let prefix: IpNet = "5.0.0.0/24".parse::<Ipv4Net>().unwrap().into();

        crate::sync_prefix(
            DEFAULT_ROUTER_ID,
            tep,
            &rib,
            &prefix,
            &dpd,
            &ddm,
            &sw,
            &log,
            &rt,
        )
        .expect("sync_prefix");

        // The v4-over-v6 route should have been removed.
        let remaining = dpd
            .v4_routes
            .lock()
            .unwrap()
            .get(&(DEFAULT_ROUTER_ID, "5.0.0.0/24".parse().unwrap()))
            .map(|v| v.len())
            .unwrap_or(0);
        assert_eq!(
            remaining, 0,
            "stale v4-over-v6 route should be deleted, but {} remain",
            remaining
        );

        tx.send(()).unwrap();
    });

    done.recv().unwrap();
}

/// Mixed-AF test: a prefix has both a standard v4 route and a v4-over-v6
/// route, both present in the RIB.  After `sync_prefix` the ASIC should
/// hold exactly 2 routes — one V4, one V6.  The v4-over-v6 bugs must not
/// cause extra additions or corrupt the standard v4 route.
#[tokio::test]
async fn sync_mixed_v4_and_v4_over_v6() {
    let rt = Arc::new(tokio::runtime::Handle::current());
    let (tx, done) = std::sync::mpsc::channel::<()>();

    std::thread::spawn(move || {
        let dpd = TestDpd::default();
        let ddm = TestDdm::default();
        let sw = TestSwitchZone {
            routes: HashMap::default(),
            default_ifname: Some(String::from("tfportqsfp0_0")),
            default_gw: "1.2.3.4".parse().unwrap(),
        };
        let tep: Ipv6Addr = "fd00:a:b:c::d".parse().unwrap();
        v4_over_v6_link_setup(&dpd);

        // Pre-populate dpd with both a V4 and a V6 route under the same
        // IPv4 prefix.
        dpd.v4_routes.lock().unwrap().insert(
            (DEFAULT_ROUTER_ID, "5.0.0.0/24".parse().unwrap()),
            vec![
                Route::V4(Ipv4Route {
                    link_id: LinkId(0),
                    port_id: PortId::Qsfp("qsfp0".parse().unwrap()),
                    tag: String::from("mg-lower"),
                    tgt_ip: "10.0.0.1".parse().unwrap(),
                    vlan_id: None,
                }),
                Route::V6(Ipv6Route {
                    link_id: LinkId(0),
                    port_id: PortId::Qsfp("qsfp0".parse().unwrap()),
                    tag: String::from("mg-lower"),
                    tgt_ip: "fe80::1".parse().unwrap(),
                    vlan_id: None,
                }),
            ],
        );

        // RIB has matching paths for both routes.
        let mut rib = Rib::default();
        rib.insert(
            "5.0.0.0/24".parse::<Ipv4Net>().unwrap().into(),
            vec![
                Path {
                    nexthop: "10.0.0.1".parse().unwrap(),
                    nexthop_interface: None,
                    shutdown: false,
                    rib_priority: 10,
                    bgp: None,
                    vlan_id: None,
                },
                Path {
                    nexthop: "fe80::1".parse().unwrap(),
                    nexthop_interface: Some(String::from("tfportqsfp0_0")),
                    shutdown: false,
                    rib_priority: 10,
                    bgp: None,
                    vlan_id: None,
                },
            ]
            .into_iter()
            .collect(),
        );

        // DDM tunnel entry for the prefix.
        ddm.tunnel_originated.lock().unwrap().push(TunnelOrigin {
            boundary_addr: tep,
            metric: 0,
            overlay_prefix: "5.0.0.0/24".parse().unwrap(),
            vni: 1701,
            router_id: None,
        });

        let log = util::test::logger();
        let prefix: IpNet = "5.0.0.0/24".parse::<Ipv4Net>().unwrap().into();

        crate::sync_prefix(
            DEFAULT_ROUTER_ID,
            tep,
            &rib,
            &prefix,
            &dpd,
            &ddm,
            &sw,
            &log,
            &rt,
        )
        .expect("sync_prefix");

        // Should still be exactly 2 routes — one V4, one V6.
        let count = dpd
            .v4_routes
            .lock()
            .unwrap()
            .get(&(DEFAULT_ROUTER_ID, "5.0.0.0/24".parse().unwrap()))
            .map(|v| v.len())
            .unwrap_or(0);
        assert_eq!(
            count, 2,
            "mixed prefix should have exactly 2 routes after sync, got {}",
            count
        );

        tx.send(()).unwrap();
    });

    done.recv().unwrap();
}

/// Stopping a router removes what dpd and ddm hold for it and nothing of
/// another router.
#[tokio::test]
async fn routers_are_isolated_in_the_switch() {
    let rt = Arc::new(tokio::runtime::Handle::current());
    let (tx, done) = std::sync::mpsc::channel::<()>();

    std::thread::spawn(move || {
        let dpd = Arc::new(TestDpd::default());
        v4_over_v6_link_setup(&dpd);
        let ddm = Arc::new(TestDdm::default());
        let db = rdb::test::get_test_db(
            "mg_lower_routers_are_isolated",
            util::test::logger(),
        )
        .expect("create test db");
        let r1 =
            router_with_route(db.db(), "r1", "fd00:0:0:1::1", "1.0.0.0/24");
        let r2 =
            router_with_route(db.db(), "r2", "fd00:0:0:2::1", "2.0.0.0/24");
        let state = |router: &RouterDb| router_state(&dpd, &ddm, router);

        let lower1 = Lower::start(&r1, &dpd, &ddm, &rt);
        let lower2 = Lower::start(&r2, &dpd, &ddm, &rt);
        wait_for!(
            state(&r1) == synced(&r1, "1.0.0.0/24")
                && state(&r2) == synced(&r2, "2.0.0.0/24"),
            "both routers should sync"
        );

        lower1.stop();
        assert_eq!(state(&r1), RouterState::default());
        assert_eq!(state(&r2), synced(&r2, "2.0.0.0/24"));

        lower2.stop();
        tx.send(()).unwrap();
    });

    done.recv().unwrap();
}

/// A router is deleted from dpd even when ddm fails to withdraw its TEP
/// prefix.
#[tokio::test]
async fn router_is_removed_when_ddm_fails() {
    let rt = Arc::new(tokio::runtime::Handle::current());
    let (tx, done) = std::sync::mpsc::channel::<()>();

    std::thread::spawn(move || {
        let dpd = Arc::new(TestDpd::default());
        v4_over_v6_link_setup(&dpd);
        let ddm = Arc::new(TestDdm::default());
        let db = rdb::test::get_test_db(
            "mg_lower_router_is_removed_when_ddm_fails",
            util::test::logger(),
        )
        .expect("create test db");
        let r1 =
            router_with_route(db.db(), "r1", "fd00:0:0:1::1", "1.0.0.0/24");

        let lower = Lower::start(&r1, &dpd, &ddm, &rt);
        wait_for!(
            router_state(&dpd, &ddm, &r1) == synced(&r1, "1.0.0.0/24"),
            "router should sync"
        );

        ddm.fail_withdraw_prefixes.store(true, Ordering::Relaxed);
        lower.stop();
        assert_eq!(router_state(&dpd, &ddm, &r1).endpoint, None);

        tx.send(()).unwrap();
    });

    done.recv().unwrap();
}

/// A router that dpd still has under an old TEP is replaced, and the old TEP
/// prefix is withdrawn from ddm.
#[tokio::test]
async fn leftover_router_with_old_tep_is_replaced() {
    let rt = Arc::new(tokio::runtime::Handle::current());
    let (tx, done) = std::sync::mpsc::channel::<()>();

    std::thread::spawn(move || {
        let dpd = Arc::new(TestDpd::default());
        v4_over_v6_link_setup(&dpd);
        let ddm = Arc::new(TestDdm::default());
        let db = rdb::test::get_test_db(
            "mg_lower_leftover_router",
            util::test::logger(),
        )
        .expect("create test db");
        let r1 =
            router_with_route(db.db(), "r1", "fd00:0:0:1::1", "1.0.0.0/24");

        // dpd has the router under an old TEP with a route, and ddm
        // advertises the old TEP prefix.
        let old_tep: Ipv6Addr = "fd00:0:0:9::1".parse().unwrap();
        dpd.endpoints.lock().unwrap().insert(r1.id(), old_tep);
        dpd.v4_routes
            .lock()
            .unwrap()
            .insert((r1.id(), "9.0.0.0/24".parse().unwrap()), Vec::new());
        ddm.originated.lock().unwrap().push(tep_prefix(old_tep));

        let lower = Lower::start(&r1, &dpd, &ddm, &rt);
        wait_for!(
            router_state(&dpd, &ddm, &r1) == synced(&r1, "1.0.0.0/24")
                && !ddm
                    .originated
                    .lock()
                    .unwrap()
                    .contains(&tep_prefix(old_tep)),
            "router should be replaced and synced"
        );

        lower.stop();
        tx.send(()).unwrap();
    });

    done.recv().unwrap();
}

/// Create a router with one static route.
fn router_with_route(
    db: &rdb::Db,
    name: &str,
    tep: &str,
    prefix: &str,
) -> RouterDb {
    let router = db
        .create_router(RouterInfo {
            id: RouterUuid::new_random(),
            name: name.to_string(),
            tep: tep.parse().unwrap(),
        })
        .expect("create router");
    router
        .add_static_routes(&[StaticRouteKey {
            prefix: prefix.parse().unwrap(),
            nexthop: "10.0.0.1".parse().unwrap(),
            vlan_id: None,
            rib_priority: 10,
        }])
        .expect("add static route");
    router
}

fn tep_prefix(tep: Ipv6Addr) -> Ipv6Net {
    Ipv6Net::new(tep, 64).unwrap()
}

/// What dpd and ddm hold for one router.
#[derive(Debug, Default, PartialEq)]
struct RouterState {
    endpoint: Option<Ipv6Addr>,
    routes: HashSet<Ipv4Net>,
    /// The boundary address of each of the router's tunnel origins.
    tunnel_origins: HashMap<IpNet, Ipv6Addr>,
    tep_prefix_advertised: bool,
}

fn router_state(
    dpd: &TestDpd,
    ddm: &TestDdm,
    router: &RouterDb,
) -> RouterState {
    let id = router.id();
    RouterState {
        endpoint: dpd.endpoints.lock().unwrap().get(&id).copied(),
        routes: dpd
            .v4_routes
            .lock()
            .unwrap()
            .keys()
            .filter(|(owner, _)| *owner == id)
            .map(|(_, prefix)| *prefix)
            .collect(),
        tunnel_origins: ddm
            .tunnel_originated
            .lock()
            .unwrap()
            .iter()
            .filter(|origin| origin.router_id == Some(id.0))
            .map(|origin| (origin.overlay_prefix, origin.boundary_addr))
            .collect(),
        tep_prefix_advertised: ddm
            .originated
            .lock()
            .unwrap()
            .contains(&tep_prefix(router.tep())),
    }
}

/// What dpd and ddm hold for a router whose only route is to `prefix`.
fn synced(router: &RouterDb, prefix: &str) -> RouterState {
    let prefix: Ipv4Net = prefix.parse().unwrap();
    RouterState {
        endpoint: Some(router.tep()),
        routes: HashSet::from([prefix]),
        tunnel_origins: HashMap::from([(prefix.into(), router.tep())]),
        tep_prefix_advertised: true,
    }
}

/// An mg-lower loop running for one router.
struct Lower {
    shutdown: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

impl Lower {
    fn start(
        router: &RouterDb,
        dpd: &Arc<TestDpd>,
        ddm: &Arc<TestDdm>,
        rt: &Arc<tokio::runtime::Handle>,
    ) -> Self {
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = shutdown.clone();
        let (router, dpd, ddm, rt) =
            (router.clone(), dpd.clone(), ddm.clone(), rt.clone());
        let thread = std::thread::spawn(move || {
            let sw = TestSwitchZone {
                routes: HashMap::default(),
                default_ifname: Some(String::from("tfportqsfp0_0")),
                default_gw: "1.2.3.4".parse().unwrap(),
            };
            crate::run(
                router,
                util::test::logger(),
                Arc::new(MgLowerStats::default()),
                rt,
                flag,
                &*dpd,
                &*ddm,
                &sw,
            );
        });
        Self { shutdown, thread }
    }

    /// Stop the loop and wait for it to remove the router.
    fn stop(self) {
        self.shutdown.store(true, Ordering::Relaxed);
        self.thread.join().expect("join mg-lower");
    }
}
