// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use crate::admin::HandlerContext;
use crate::validation::{validate_prefixes_v4, validate_prefixes_v6};
use dropshot::{
    HttpError, HttpResponseDeleted, HttpResponseOk,
    HttpResponseUpdatedNoContent, RequestContext, TypedBody,
};
use mg_api_types::rdb::rib::AddressFamily;
use mg_api_types::rib::GetRibResult;
use mg_api_types::static_routes::{
    AddStaticRoute4Request, AddStaticRoute6Request, DeleteStaticRoute4Request,
    DeleteStaticRoute6Request, StaticRoute4, StaticRoute6,
};
use mg_api_types::switch::SwitchIdentifiers;
use rdb::{Db, StaticRouteKey};
use std::{collections::BTreeMap, sync::Arc};

/// Validated static routes from a PUT with their host bits cleared.
#[derive(Debug)]
struct StaticRoutesToAdd(Vec<StaticRouteKey>);

impl TryFrom<Vec<StaticRoute4>> for StaticRoutesToAdd {
    type Error = HttpError;

    fn try_from(routes: Vec<StaticRoute4>) -> Result<Self, Self::Error> {
        routes
            .into_iter()
            .map(|route| {
                validate_prefixes_v4(std::slice::from_ref(&route.prefix))?;
                Ok(StaticRouteKey::with_host_cleared(route))
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

impl TryFrom<Vec<StaticRoute6>> for StaticRoutesToAdd {
    type Error = HttpError;

    fn try_from(routes: Vec<StaticRoute6>) -> Result<Self, Self::Error> {
        routes
            .into_iter()
            .map(|route| {
                validate_prefixes_v6(std::slice::from_ref(&route.prefix))?;
                Ok(StaticRouteKey::with_host_cleared(route))
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

impl StaticRoutesToAdd {
    fn add(self, db: &Db) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        db.add_static_routes(&self.0)
            .map_err(|e| HttpError::for_internal_error(e.to_string()))?;
        Ok(HttpResponseUpdatedNoContent())
    }
}

/// Static routes from a DELETE.
///
/// Entries with their host bits set are omitted (not rejected).
#[derive(Debug)]
struct StaticRoutesToRemove(Vec<StaticRouteKey>);

impl From<Vec<StaticRoute4>> for StaticRoutesToRemove {
    fn from(routes: Vec<StaticRoute4>) -> Self {
        Self(
            routes
                .into_iter()
                .filter(|route| route.prefix.is_network_address())
                .map(StaticRouteKey::with_host_cleared)
                .collect(),
        )
    }
}

impl From<Vec<StaticRoute6>> for StaticRoutesToRemove {
    fn from(routes: Vec<StaticRoute6>) -> Self {
        Self(
            routes
                .into_iter()
                .filter(|route| route.prefix.is_network_address())
                .map(StaticRouteKey::with_host_cleared)
                .collect(),
        )
    }
}

impl StaticRoutesToRemove {
    fn remove(self, db: &Db) -> Result<HttpResponseDeleted, HttpError> {
        db.remove_static_routes(&self.0)
            .map_err(|e| HttpError::for_internal_error(e.to_string()))?;
        Ok(HttpResponseDeleted())
    }
}

pub async fn static_add_v4_route(
    ctx: RequestContext<Arc<HandlerContext>>,
    request: TypedBody<AddStaticRoute4Request>,
) -> Result<HttpResponseUpdatedNoContent, HttpError> {
    StaticRoutesToAdd::try_from(request.into_inner().routes.list)?
        .add(&ctx.context().db)
}

pub async fn static_remove_v4_route(
    ctx: RequestContext<Arc<HandlerContext>>,
    request: TypedBody<DeleteStaticRoute4Request>,
) -> Result<HttpResponseDeleted, HttpError> {
    let routes = request.into_inner().routes.list;
    for route in routes.iter().filter(|r| !r.prefix.is_network_address()) {
        slog::warn!(
            ctx.log,
            "skipping static route removal with host bits set";
            "prefix" => %route.prefix
        );
    }
    StaticRoutesToRemove::from(routes).remove(&ctx.context().db)
}

pub async fn static_list_v4_routes(
    ctx: RequestContext<Arc<HandlerContext>>,
) -> Result<HttpResponseOk<GetRibResult>, HttpError> {
    let static_db = ctx
        .context()
        .db
        .get_static(Some(AddressFamily::Ipv4))
        .map_err(|e| HttpError::for_internal_error(e.to_string()))?;

    let mut static_rib: GetRibResult = BTreeMap::new();
    for srk in static_db {
        let key = srk.prefix.net().to_string();
        let paths = static_rib.entry(key).or_default();
        paths.insert(srk.into());
    }

    Ok(HttpResponseOk(static_rib))
}

pub async fn static_add_v6_route(
    ctx: RequestContext<Arc<HandlerContext>>,
    request: TypedBody<AddStaticRoute6Request>,
) -> Result<HttpResponseUpdatedNoContent, HttpError> {
    StaticRoutesToAdd::try_from(request.into_inner().routes.list)?
        .add(&ctx.context().db)
}

pub async fn static_remove_v6_route(
    ctx: RequestContext<Arc<HandlerContext>>,
    request: TypedBody<DeleteStaticRoute6Request>,
) -> Result<HttpResponseDeleted, HttpError> {
    let routes = request.into_inner().routes.list;
    for route in routes.iter().filter(|r| !r.prefix.is_network_address()) {
        slog::warn!(
            ctx.log,
            "skipping static route removal with host bits set";
            "prefix" => %route.prefix
        );
    }
    StaticRoutesToRemove::from(routes).remove(&ctx.context().db)
}

pub async fn static_list_v6_routes(
    ctx: RequestContext<Arc<HandlerContext>>,
) -> Result<HttpResponseOk<GetRibResult>, HttpError> {
    let static_db = ctx
        .context()
        .db
        .get_static(Some(AddressFamily::Ipv6))
        .map_err(|e| HttpError::for_internal_error(e.to_string()))?;

    let mut static_rib: GetRibResult = BTreeMap::new();
    for srk in static_db {
        let key = srk.prefix.net().to_string();
        let paths = static_rib.entry(key).or_default();
        paths.insert(srk.into());
    }

    Ok(HttpResponseOk(static_rib))
}

pub(crate) async fn switch_identifiers(
    ctx: RequestContext<Arc<HandlerContext>>,
) -> Result<HttpResponseOk<SwitchIdentifiers>, HttpError> {
    let slot = ctx.context().db.slot();
    Ok(HttpResponseOk(SwitchIdentifiers { slot }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route4(prefix: &str) -> StaticRoute4 {
        StaticRoute4 {
            prefix: prefix.parse().unwrap(),
            nexthop: "198.51.100.1".parse().unwrap(),
            vlan_id: None,
            rib_priority: 1,
        }
    }

    fn route6(prefix: &str) -> StaticRoute6 {
        StaticRoute6 {
            prefix: prefix.parse().unwrap(),
            nexthop: "2001:db8:ffff::1".parse().unwrap(),
            vlan_id: None,
            rib_priority: 1,
        }
    }

    #[test]
    fn test_static_route_keys_v4() {
        let routes =
            StaticRoutesToAdd::try_from(vec![route4("192.0.2.0/24")]).unwrap();
        assert_eq!(
            routes.0[0].prefix.net(),
            "192.0.2.0/24".parse::<oxnet::IpNet>().unwrap()
        );

        let err = StaticRoutesToAdd::try_from(vec![route4("192.0.2.17/24")])
            .unwrap_err();
        assert_eq!(err.status_code, http::StatusCode::BAD_REQUEST);
        assert!(err.external_message.contains("192.0.2.17/24"));
    }

    #[test]
    fn test_static_route_keys_v6() {
        let routes =
            StaticRoutesToAdd::try_from(vec![route6("2001:db8::/64")]).unwrap();
        assert_eq!(
            routes.0[0].prefix.net(),
            "2001:db8::/64".parse::<oxnet::IpNet>().unwrap()
        );

        let err = StaticRoutesToAdd::try_from(vec![route6("2001:db8::1/64")])
            .unwrap_err();
        assert_eq!(err.status_code, http::StatusCode::BAD_REQUEST);
        assert!(err.external_message.contains("2001:db8::1/64"));
    }

    #[test]
    fn test_static_remove_skips_host_bit_aliases() {
        let log = mg_common::log::init_file_logger("static_remove.log");
        let db =
            rdb::test::get_test_db("static_remove_host_bits", log).unwrap();
        StaticRoutesToAdd::try_from(vec![
            route4("192.0.2.0/24"),
            route4("198.51.100.0/24"),
        ])
        .unwrap()
        .add(&db)
        .unwrap();
        StaticRoutesToAdd::try_from(vec![
            route6("2001:db8::/64"),
            route6("2001:db8:1::/64"),
        ])
        .unwrap()
        .add(&db)
        .unwrap();

        StaticRoutesToRemove::from(vec![
            route4("192.0.2.17/24"),
            route4("198.51.100.0/24"),
        ])
        .remove(&db)
        .expect("a mixed IPv4 batch is accepted");
        StaticRoutesToRemove::from(vec![
            route6("2001:db8::1/64"),
            route6("2001:db8:1::/64"),
        ])
        .remove(&db)
        .expect("a mixed IPv6 batch is accepted");

        let remaining: std::collections::BTreeSet<oxnet::IpNet> = db
            .get_static(None)
            .unwrap()
            .into_iter()
            .map(|key| key.prefix.net())
            .collect();
        assert_eq!(
            remaining,
            std::collections::BTreeSet::from([
                "192.0.2.0/24".parse().unwrap(),
                "2001:db8::/64".parse().unwrap(),
            ])
        );
    }
}
