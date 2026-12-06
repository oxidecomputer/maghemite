// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Property-based tests for MRIB types.
//!
//! Dendrite tests the address-validation rules. These properties cover
//! Maghemite's wrappers and route keys, including their JSON representation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dpd_types_versions::latest::mcast::is_ssm_address;
use proptest::prelude::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use test_strategy::proptest;

use crate::latest::mrib::{
    ExternalMulticastIp, ExternalMulticastIpFamily, ExternalMulticastIpv4,
    ExternalMulticastIpv6, MribQuery, MribQueryError, MulticastRouteError,
    MulticastRouteKey, UnicastAddrV4, UnicastAddrV6,
};

/// Property: `MulticastRouteKey::new` rebuilds a key from its accessors, and
/// the key sustains across a JSON round trip
#[proptest]
fn prop_route_key_parts_roundtrip(key: MulticastRouteKey) {
    prop_assert_eq!(MulticastRouteKey::new(key.source(), key.group()), Ok(key));
    prop_assert_eq!(json_roundtrip(&key)?, key);
}

/// Property: `source_specific_v4` agrees with `new` (covers ASM and SSM)
#[proptest]
fn prop_route_key_sg_valid_v4(
    src: UnicastAddrV4,
    group: ExternalMulticastIpv4,
) {
    prop_assert_eq!(
        MulticastRouteKey::new(Some(IpAddr::from(src)), group.into()),
        Ok(MulticastRouteKey::source_specific_v4(src, group))
    );
}

/// Property: `source_specific_v6` agrees with `new` (covers ASM and SSM)
#[proptest]
fn prop_route_key_sg_valid_v6(
    src: UnicastAddrV6,
    group: ExternalMulticastIpv6,
) {
    prop_assert_eq!(
        MulticastRouteKey::new(Some(IpAddr::from(src)), group.into()),
        Ok(MulticastRouteKey::source_specific_v6(src, group))
    );
}

fn outcome<T, E>(res: &Result<T, E>) -> Result<(), &E> {
    res.as_ref().map(drop)
}

/// Serialize to JSON and deserialize back.
fn json_roundtrip<T: Serialize + DeserializeOwned>(
    value: &T,
) -> Result<T, serde_json::Error> {
    serde_json::from_str(&serde_json::to_string(value)?)
}

/// Generate candidate route key sources of either IP address family,
/// including invalid sources.
fn route_key_source_candidate_strategy() -> impl Strategy<Value = IpAddr> {
    // 224.0.0.0/4, multicast
    let invalid_v4 = (0xe000_0000u32..=0xefff_ffff).prop_map(Ipv4Addr::from);

    // `ff00::/8`, multicast
    let invalid_v6 = any::<u128>()
        .prop_map(|bits| Ipv6Addr::from((0xffu128 << 120) | (bits >> 8)));

    prop_oneof![
        3 => any::<UnicastAddrV4>().prop_map_into::<IpAddr>(),
        1 => invalid_v4.prop_map_into::<IpAddr>(),
        3 => any::<UnicastAddrV6>().prop_map_into::<IpAddr>(),
        1 => invalid_v6.prop_map_into::<IpAddr>(),
    ]
}

fn route_key_group_strategy() -> impl Strategy<Value = ExternalMulticastIp> {
    prop_oneof![
        any::<ExternalMulticastIpv4>().prop_map_into::<ExternalMulticastIp>(),
        any::<ExternalMulticastIpv6>().prop_map_into::<ExternalMulticastIp>(),
    ]
}

/// Spec for route key construction.
///
/// A missing source is rejected for SSM groups (RFC 4607 §2), whereas a
/// present source is checked against the group's IP address family and then
/// against the source rules.
fn spec_route_key(
    source: Option<IpAddr>,
    group: ExternalMulticastIp,
) -> Result<(), MulticastRouteError> {
    let Some(src) = source else {
        if is_ssm_address(group.ip()) {
            return Err(MulticastRouteError::SsmRequiresSource {
                group: group.ip(),
            });
        }
        return Ok(());
    };
    if src.is_ipv4() != group.ip().is_ipv4() {
        return Err(MulticastRouteError::SourceFamilyMismatch {
            source_ip: src,
            group: group.ip(),
        });
    }
    match src {
        IpAddr::V4(s) => drop(UnicastAddrV4::new(s)?),
        IpAddr::V6(s) => drop(UnicastAddrV6::new(s)?),
    }
    Ok(())
}

/// Property: `MulticastRouteKey::new` and deserialization provide the same
/// outcome as `spec_route_key`
#[proptest]
fn prop_key_construction_matches_spec(
    #[strategy(proptest::option::of(route_key_source_candidate_strategy()))]
    source: Option<IpAddr>,
    #[strategy(route_key_group_strategy())] group: ExternalMulticastIp,
) {
    let ip = group.ip();
    let want = spec_route_key(source, group);
    let got = MulticastRouteKey::new(source, group);
    prop_assert_eq!(outcome(&got), outcome(&want), "({:?},{})", source, group);

    let fields = serde_json::json!({ "source": source, "group": ip });
    let json = match group.family() {
        ExternalMulticastIpFamily::V4(_) => serde_json::json!({ "v4": fields }),
        ExternalMulticastIpFamily::V6(_) => serde_json::json!({ "v6": fields }),
    };
    let decoded = serde_json::from_value::<MulticastRouteKey>(json.clone());
    prop_assert_eq!(decoded.ok(), got.ok(), "{}", json);
}

/// Property: `MribQuery::new` and `MulticastRouteKey::new` return the same
/// error for the same source and group (in the same order)
#[proptest]
fn prop_query_and_key_agree_on_source_errors(
    #[strategy(route_key_source_candidate_strategy())] source: IpAddr,
    #[strategy(route_key_group_strategy())] group: ExternalMulticastIp,
) {
    let key = MulticastRouteKey::new(Some(source), group).map(drop);
    let query = MribQuery::new(Some(group), Some(source), None, None).map(drop);
    prop_assert_eq!(
        query,
        key.map_err(MribQueryError::Route),
        "({},{})",
        source,
        group
    );
}
