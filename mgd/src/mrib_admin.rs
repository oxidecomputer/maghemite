// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::sync::Arc;

use dropshot::{
    HttpError, HttpResponseDeleted, HttpResponseOk,
    HttpResponseUpdatedNoContent, Query, RequestContext, TypedBody,
};
use mg_api_types::mrib::{
    MribAddStaticRequest, MribDeleteStaticGroupRequest,
    MribDeleteStaticRequest, MribQuery, MulticastRoute,
    MulticastSourceProtocol,
};
use rdb::Db;

use crate::admin::HandlerContext;

fn query_mrib(db: &Db, query: MribQuery) -> Vec<MulticastRoute> {
    db.get_mcast_routes(query.family())
        .into_values()
        .filter(|route| query.matches(&route.key))
        .collect()
}

pub async fn get_mrib(
    rqctx: RequestContext<Arc<HandlerContext>>,
    query: Query<MribQuery>,
) -> Result<HttpResponseOk<Vec<MulticastRoute>>, HttpError> {
    let routes = query_mrib(&rqctx.context().db, query.into_inner());
    Ok(HttpResponseOk(routes))
}

pub async fn static_add_mcast_route(
    rqctx: RequestContext<Arc<HandlerContext>>,
    request: TypedBody<MribAddStaticRequest>,
) -> Result<HttpResponseUpdatedNoContent, HttpError> {
    let ctx = rqctx.context();
    ctx.db
        .add_mcast_routes(request.into_inner().routes.into_iter().map(
            |input| {
                MulticastRoute::new(
                    input.key,
                    input.underlay_group,
                    MulticastSourceProtocol::Static {
                        group_id: input.group_id,
                    },
                )
            },
        ));
    Ok(HttpResponseUpdatedNoContent())
}

pub async fn static_remove_mcast_route(
    rqctx: RequestContext<Arc<HandlerContext>>,
    request: TypedBody<MribDeleteStaticRequest>,
) -> Result<HttpResponseDeleted, HttpError> {
    let request = request.into_inner();
    rqctx
        .context()
        .db
        .remove_group_mcast_routes(request.group_id, &request.keys);
    Ok(HttpResponseDeleted())
}

pub async fn static_remove_mcast_group(
    rqctx: RequestContext<Arc<HandlerContext>>,
    request: TypedBody<MribDeleteStaticGroupRequest>,
) -> Result<HttpResponseDeleted, HttpError> {
    rqctx
        .context()
        .db
        .remove_mcast_groups(&request.into_inner().groups);
    Ok(HttpResponseDeleted())
}

pub async fn static_list_mcast_routes(
    rqctx: RequestContext<Arc<HandlerContext>>,
) -> Result<HttpResponseOk<Vec<MulticastRoute>>, HttpError> {
    let ctx = rqctx.context();
    Ok(HttpResponseOk(ctx.db.get_static_mcast_routes()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use mg_api_types::mrib::{
        ExternalMulticastIp, MribQueryError, MulticastRouteError,
        MulticastRouteKey, StaticMulticastGroupKey, StaticMulticastRoute,
        UnderlayMulticastIpv6,
    };
    use mg_api_types::rdb::rib::AddressFamily;

    use super::*;
    use crate::test::{TestServer, raw_status, test_db};

    fn underlay_group() -> UnderlayMulticastIpv6 {
        UnderlayMulticastIpv6::new(Ipv6Addr::new(0xff04, 0, 0, 0, 0, 0, 0, 1))
            .expect("valid test underlay address")
    }

    fn query(
        group: Option<ExternalMulticastIp>,
        source: Option<IpAddr>,
    ) -> MribQuery {
        MribQuery::new(group, source, None).expect("valid query")
    }

    fn add_route(db: &Db, key: MulticastRouteKey) -> MulticastRouteKey {
        db.add_mcast_routes([MulticastRoute::new(
            key,
            underlay_group(),
            MulticastSourceProtocol::Static {
                group_id: uuid::Uuid::from_u128(1),
            },
        )]);
        key
    }

    fn keys(db: &Db, mrib_query: MribQuery) -> BTreeSet<MulticastRouteKey> {
        query_mrib(db, mrib_query)
            .into_iter()
            .map(|route| route.key)
            .collect()
    }

    async fn list_static(
        client: &mg_admin_client::Client,
    ) -> Vec<MulticastRoute> {
        client
            .static_list_mcast_routes()
            .await
            .expect("list static routes")
            .into_inner()
    }

    async fn add_static(
        client: &mg_admin_client::Client,
        keys: &[MulticastRouteKey],
        group_id: uuid::Uuid,
    ) {
        client
            .static_add_mcast_route(&MribAddStaticRequest {
                routes: keys
                    .iter()
                    .map(|&key| StaticMulticastRoute {
                        key,
                        underlay_group: underlay_group(),
                        group_id,
                    })
                    .collect(),
            })
            .await
            .expect("add routes");
    }

    fn routes(
        keys: &[MulticastRouteKey],
        group_id: uuid::Uuid,
    ) -> Vec<MulticastRoute> {
        let mut routes: Vec<MulticastRoute> = keys
            .iter()
            .map(|&key| {
                MulticastRoute::new(
                    key,
                    underlay_group(),
                    MulticastSourceProtocol::Static { group_id },
                )
            })
            .collect();
        routes.sort_by_key(|route| route.key);
        routes
    }

    fn group(addr: &str) -> ExternalMulticastIp {
        ExternalMulticastIp::new(addr.parse().unwrap()).expect("valid mcast")
    }

    fn add_any_source(
        db: &Db,
        group: ExternalMulticastIp,
    ) -> MulticastRouteKey {
        add_route(db, MulticastRouteKey::any_source(group).expect("valid key"))
    }

    #[test]
    fn group_filter_miss_is_empty() {
        let (db, _log) = test_db("mrib_admin_miss");
        add_any_source(&db, group("239.1.1.1"));
        let other = group("239.9.9.9");
        assert!(keys(&db, query(Some(other), None)).is_empty());
    }

    #[test]
    fn filters_match_independently() {
        let (db, _log) = test_db("mrib_admin_filters_independent");
        let asm_group = group("239.1.1.1");
        let other_group = group("239.2.2.2");
        let source = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

        let any_key = add_any_source(&db, asm_group);
        let sg_key = add_route(
            &db,
            MulticastRouteKey::new(Some(source), other_group).expect("key"),
        );

        assert_eq!(
            keys(&db, query(Some(asm_group), None)),
            BTreeSet::from([any_key])
        );
        assert_eq!(
            keys(&db, query(Some(other_group), Some(source))),
            BTreeSet::from([sg_key])
        );
        assert_eq!(
            keys(&db, query(None, Some(source))),
            BTreeSet::from([sg_key])
        );
        assert!(keys(&db, query(Some(asm_group), Some(source))).is_empty());
        assert_eq!(
            keys(&db, query(None, None)),
            BTreeSet::from([any_key, sg_key])
        );
    }

    #[test]
    fn query_rejects_impossible_combinations() {
        let v4_group = group("239.1.1.1");
        let v6_group = group("ff0e::1");
        let v4_source = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let v6_source =
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let mcast_source = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 5));
        let v4 = Some(AddressFamily::Ipv4);
        let v6 = Some(AddressFamily::Ipv6);

        for (group_filter, source, af, want) in [
            (
                Some(v6_group),
                None,
                v4,
                MribQueryError::AddressFamilyMismatch {
                    addr: v6_group.ip(),
                    address_family: AddressFamily::Ipv4,
                },
            ),
            (
                None,
                Some(v4_source),
                v6,
                MribQueryError::AddressFamilyMismatch {
                    addr: v4_source,
                    address_family: AddressFamily::Ipv6,
                },
            ),
            (
                Some(v4_group),
                Some(v6_source),
                None,
                MribQueryError::Route(
                    MulticastRouteError::SourceFamilyMismatch {
                        source_ip: v6_source,
                        group: v4_group.ip(),
                    },
                ),
            ),
        ] {
            assert_eq!(
                MribQuery::new(group_filter, source, af),
                Err(want),
                "({group_filter:?}, {source:?}, {af:?}) should be rejected"
            );
        }
        let res = MribQuery::new(None, Some(mcast_source), None);
        assert!(
            matches!(
                res,
                Err(MribQueryError::Route(MulticastRouteError::InvalidSource(
                    _
                )))
            ),
            "{res:?}"
        );
        for (group_filter, source, af) in [
            (Some(v4_group), Some(v4_source), v4),
            (None, Some(v6_source), v6),
            (Some(v6_group), None, None),
        ] {
            assert!(
                MribQuery::new(group_filter, source, af).is_ok(),
                "({group_filter:?}, {source:?}, {af:?}) should be accepted"
            );
        }
    }

    #[test]
    fn family_derives_from_group_or_source() {
        let v6_source =
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let family = |group_filter, source, af| {
            MribQuery::new(group_filter, source, af)
                .expect("valid query")
                .family()
        };

        assert_eq!(
            family(Some(group("239.1.1.1")), None, None),
            Some(AddressFamily::Ipv4)
        );
        assert_eq!(
            family(Some(group("ff0e::1")), None, None),
            Some(AddressFamily::Ipv6)
        );
        assert_eq!(
            family(None, Some(v6_source), None),
            Some(AddressFamily::Ipv6)
        );
        assert_eq!(family(None, None, None), None);
        assert_eq!(
            family(Some(group("239.1.1.1")), None, Some(AddressFamily::Ipv4)),
            Some(AddressFamily::Ipv4)
        );
    }

    #[test]
    fn list_applies_ip_family_filter() {
        let (db, _log) = test_db("mrib_admin_filters");
        add_any_source(&db, group("239.1.1.1"));

        let list = |address_family| {
            let q = MribQuery::new(None, None, address_family)
                .expect("valid query");
            keys(&db, q).len()
        };
        assert_eq!(list(None), 1);
        assert_eq!(list(Some(AddressFamily::Ipv4)), 1);
        assert_eq!(list(Some(AddressFamily::Ipv6)), 0);
    }

    #[tokio::test]
    async fn http_static_route_lifecycle() {
        let server = TestServer::start("mrib_admin_http_lifecycle");
        let client = &server.client;
        let any_group = group("239.1.1.1");
        let any_key = MulticastRouteKey::any_source(any_group).expect("key");
        let sg_group = group("ff0e::1");
        let source = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let sg_key =
            MulticastRouteKey::new(Some(source), sg_group).expect("key");
        let group_id = uuid::Uuid::new_v4();
        let both = routes(&[any_key, sg_key], group_id);

        add_static(client, &[any_key, sg_key], group_id).await;
        assert_eq!(list_static(client).await, both);

        let got = client
            .get_mrib(None, Some(&sg_group), Some(&source))
            .await
            .expect("filter (S,G)")
            .into_inner();
        assert_eq!(got, routes(&[sg_key], group_id));

        client
            .static_remove_mcast_route(&MribDeleteStaticRequest {
                keys: vec![any_key, sg_key],
                group_id: uuid::Uuid::new_v4(),
            })
            .await
            .expect("remove routes for another group");
        assert_eq!(
            list_static(client).await,
            both,
            "a remove for another group must not touch these routes"
        );

        client
            .static_remove_mcast_route(&MribDeleteStaticRequest {
                keys: vec![any_key, sg_key],
                group_id,
            })
            .await
            .expect("remove routes");
        let remaining = client
            .get_mrib(None, None, None)
            .await
            .expect("list routes")
            .into_inner();
        assert!(remaining.is_empty());

        server.shutdown().await;
    }

    #[tokio::test]
    async fn http_static_group_remove() {
        let server = TestServer::start("mrib_admin_http_group_remove");
        let client = &server.client;
        let mcast_group = group("239.1.1.1");
        let source = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let removed = [None, Some(source)]
            .map(|s| MulticastRouteKey::new(s, mcast_group).expect("key"));
        let kept = [MulticastRouteKey::new(Some(source), group("239.2.2.2"))
            .expect("key")];
        let group_id = uuid::Uuid::new_v4();

        add_static(client, &removed, group_id).await;
        add_static(client, &kept, group_id).await;

        let request = |group_id| MribDeleteStaticGroupRequest {
            groups: vec![StaticMulticastGroupKey {
                group: mcast_group,
                group_id,
            }],
        };

        client
            .static_remove_mcast_group(&request(uuid::Uuid::new_v4()))
            .await
            .expect("remove another group");
        assert_eq!(
            list_static(client).await,
            routes(&[removed.as_slice(), &kept].concat(), group_id),
            "another group's remove kept the routes"
        );

        client
            .static_remove_mcast_group(&request(group_id))
            .await
            .expect("remove group");
        assert_eq!(
            list_static(client).await,
            routes(&kept, group_id),
            "routes on another G stay"
        );

        server.shutdown().await;
    }

    #[tokio::test]
    async fn http_rejects_invalid_requests() {
        let server = TestServer::start("mrib_admin_http_invalid");
        let client = &server.client;
        let get = http::Method::GET;

        for (query, want) in [
            ("group=10.0.0.1", 400),
            ("group=ff04::1", 400),
            ("group=239.1.1.1&source=2001:db8::1", 400),
            ("address_family=ipv4&group=ff0e::1", 400),
            ("address_family=ipv6&source=10.0.0.1", 400),
            ("source=224.0.0.5", 400),
            ("group=232.1.1.1", 200),
            ("group=239.1.1.1", 200),
            ("source=10.0.0.1", 200),
            ("address_family=ipv4&group=239.1.1.1&source=10.0.0.1", 200),
        ] {
            let path = format!("/mrib/status?{query}");
            assert_eq!(
                raw_status(client, get.clone(), &path, None).await,
                want,
                "{query}"
            );
        }

        let ssm_without_source = concat!(
            r#"{"routes":[{"key":{"v4":{"group":"232.1.1.1","source":null}},"#,
            r#""underlay_group":"ff04::1","#,
            r#""group_id":"00000000-0000-4000-8000-000000000001"}]}"#,
        );
        let bad_underlay = concat!(
            r#"{"routes":[{"key":{"v4":{"group":"239.1.1.1","source":null}},"#,
            r#""underlay_group":"ff05::1","#,
            r#""group_id":"00000000-0000-4000-8000-000000000001"}]}"#,
        );
        for body in [ssm_without_source, bad_underlay] {
            assert_eq!(
                raw_status(
                    client,
                    http::Method::PUT,
                    "/static/mroute",
                    Some(body)
                )
                .await,
                400,
                "{body}"
            );
        }

        let listed = client
            .static_list_mcast_routes()
            .await
            .expect("list static routes")
            .into_inner();
        assert!(listed.is_empty());

        server.shutdown().await;
    }
}
