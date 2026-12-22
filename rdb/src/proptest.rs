// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Property tests for prefixes and BGP configuration.
//!
//! BGP wire-format tests live in `bgp/src/proptest.rs`.

use crate::rib::{RibPrefix, RibPrefixV4, RibPrefixV6};
use crate::types::StaticRouteKey;
use mg_api_types::rdb::neighbor::{BgpNeighborInfo, BgpNeighborParameters};
use mg_api_types_versions::v1::rdb::prefix::{Prefix4, Prefix6};
use mg_api_types_versions::v4::bgp::policy::{
    ImportExportPolicy4, ImportExportPolicy6,
};
use mg_api_types_versions::v11::static_routes::{StaticRoute4, StaticRoute6};
use oxnet::{IpNet, Ipv4Net, Ipv6Net};
use proptest::{prelude::*, strategy::Just};
use std::cmp::Ordering;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

// Strategy for generating valid (normalized) IPv4 prefixes
fn ipv4_prefix_strategy() -> impl Strategy<Value = Ipv4Net> {
    (any::<u32>(), 0u8..=32u8).prop_map(|(addr_bits, length)| {
        let net = Ipv4Net::new_unchecked(Ipv4Addr::from(addr_bits), length);
        Ipv4Net::new_unchecked(net.prefix(), length)
    })
}

// Strategy for generating valid (normalized) IPv6 prefixes
fn ipv6_prefix_strategy() -> impl Strategy<Value = Ipv6Net> {
    (any::<u128>(), 0u8..=128u8).prop_map(|(addr_bits, length)| {
        let net = Ipv6Net::new_unchecked(Ipv6Addr::from(addr_bits), length);
        Ipv6Net::new_unchecked(net.prefix(), length)
    })
}

// Strategy for generating IPv4 prefixes WITH host bits set (unnormalized)
fn ipv4_prefix_with_host_bits_strategy() -> impl Strategy<Value = Ipv4Net> {
    (any::<u32>(), 1u8..=31u8).prop_map(|(addr_bits, length)| {
        // new_unchecked preserves host bits
        Ipv4Net::new_unchecked(Ipv4Addr::from(addr_bits), length)
    })
}

// Strategy for generating IPv6 prefixes WITH host bits set (unnormalized)
fn ipv6_prefix_with_host_bits_strategy() -> impl Strategy<Value = Ipv6Net> {
    (any::<u128>(), 1u8..=127u8).prop_map(|(addr_bits, length)| {
        Ipv6Net::new_unchecked(Ipv6Addr::from(addr_bits), length)
    })
}

type LegacyStaticRoute = (IpNet, IpAddr, Option<u16>, u8);

// Strategy for generating legacy static route fields, with host bits set as
// older sled rows may have stored them
fn legacy_static_route_strategy() -> impl Strategy<Value = LegacyStaticRoute> {
    (
        prop_oneof![
            (
                ipv4_prefix_with_host_bits_strategy().prop_map(IpNet::V4),
                prop_oneof![
                    any::<u32>().prop_map(|v| IpAddr::V4(Ipv4Addr::from(v))),
                    any::<u128>().prop_map(|v| IpAddr::V6(Ipv6Addr::from(v))),
                ],
            ),
            (
                ipv6_prefix_with_host_bits_strategy().prop_map(IpNet::V6),
                any::<u128>().prop_map(|v| IpAddr::V6(Ipv6Addr::from(v))),
            ),
        ],
        any::<Option<u16>>(),
        any::<u8>(),
    )
        .prop_map(|((prefix, nexthop), vlan_id, rib_priority)| {
            (prefix, nexthop, vlan_id, rib_priority)
        })
}

fn legacy_static_route_json(route: &LegacyStaticRoute) -> String {
    let (prefix, nexthop, vlan_id, rib_priority) = route;
    let vlan_id = serde_json::to_string(vlan_id).unwrap();
    format!(
        r#"{{"prefix":"{prefix}","nexthop":"{nexthop}","vlan_id":{vlan_id},"rib_priority":{rib_priority}}}"#
    )
}

fn static_route_key_from_legacy(route: &LegacyStaticRoute) -> StaticRouteKey {
    let json = legacy_static_route_json(route);
    match route.0 {
        IpNet::V4(_) => StaticRouteKey::with_host_cleared(
            serde_json::from_str::<StaticRoute4>(&json).unwrap(),
        ),
        IpNet::V6(_) => StaticRouteKey::with_host_cleared(
            serde_json::from_str::<StaticRoute6>(&json).unwrap(),
        ),
    }
}

fn ip_net_with_host_bits_strategy() -> impl Strategy<Value = IpNet> {
    prop_oneof![
        (any::<u32>(), 0u8..=32u8).prop_map(|(addr_bits, width)| {
            IpNet::V4(Ipv4Net::new_unchecked(Ipv4Addr::from(addr_bits), width))
        }),
        (any::<u128>(), 0u8..=128u8).prop_map(|(addr_bits, width)| {
            IpNet::V6(Ipv6Net::new_unchecked(Ipv6Addr::from(addr_bits), width))
        }),
    ]
}

fn ipv4_net_with_host(addr: u32, host: u32, width: u8) -> Ipv4Net {
    let mask = u32::MAX.checked_shl(u32::from(32 - width)).unwrap_or(0);
    let addr = (addr & mask) | (host & !mask);
    Ipv4Net::new_unchecked(Ipv4Addr::from(addr), width)
}

fn ipv6_net_with_host(addr: u128, host: u128, width: u8) -> Ipv6Net {
    let mask = u128::MAX.checked_shl(u32::from(128 - width)).unwrap_or(0);
    let addr = (addr & mask) | (host & !mask);
    Ipv6Net::new_unchecked(Ipv6Addr::from(addr), width)
}

fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

// Strategy for generating valid SocketAddr for BGP neighbor configuration
fn socket_addr_strategy() -> impl Strategy<Value = SocketAddr> {
    prop_oneof![
        (any::<u32>(), any::<u16>()).prop_map(|(addr_bits, port)| {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(addr_bits)), port)
        }),
        (any::<u128>(), any::<u16>()).prop_map(|(addr_bits, port)| {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(addr_bits)), port)
        }),
    ]
}

// Strategy for generating valid v1 Prefix4 (for policy types)
fn v1_prefix4_strategy() -> impl Strategy<Value = Prefix4> {
    (any::<u32>(), 0u8..=32u8).prop_map(|(addr_bits, length)| {
        Prefix4::new(Ipv4Addr::from(addr_bits), length)
    })
}

// Strategy for generating valid v1 Prefix6 (for policy types)
fn v1_prefix6_strategy() -> impl Strategy<Value = Prefix6> {
    (any::<u128>(), 0u8..=128u8).prop_map(|(addr_bits, length)| {
        Prefix6::new(Ipv6Addr::from(addr_bits), length)
    })
}

// Strategy for generating IPv4 import/export policies
fn ipv4_policy_strategy() -> impl Strategy<Value = ImportExportPolicy4> {
    prop_oneof![
        Just(ImportExportPolicy4::NoFiltering),
        // Empty Allow set (tests serialization of empty BTreeSet)
        Just(ImportExportPolicy4::Allow(std::collections::BTreeSet::new())),
        // Allow with one IPv4 prefix
        v1_prefix4_strategy().prop_map(|prefix| {
            let mut set = std::collections::BTreeSet::new();
            set.insert(prefix);
            ImportExportPolicy4::Allow(set)
        }),
        // Allow with multiple IPv4 prefixes
        prop::collection::vec(v1_prefix4_strategy(), 1..5).prop_map(
            |prefixes| {
                let set: std::collections::BTreeSet<_> =
                    prefixes.into_iter().collect();
                ImportExportPolicy4::Allow(set)
            }
        ),
    ]
}

// Strategy for generating IPv6 import/export policies
fn ipv6_policy_strategy() -> impl Strategy<Value = ImportExportPolicy6> {
    prop_oneof![
        Just(ImportExportPolicy6::NoFiltering),
        // Empty Allow set (tests serialization of empty BTreeSet)
        Just(ImportExportPolicy6::Allow(std::collections::BTreeSet::new())),
        // Allow with one IPv6 prefix
        v1_prefix6_strategy().prop_map(|prefix| {
            let mut set = std::collections::BTreeSet::new();
            set.insert(prefix);
            ImportExportPolicy6::Allow(set)
        }),
        // Allow with multiple IPv6 prefixes
        prop::collection::vec(v1_prefix6_strategy(), 1..5).prop_map(
            |prefixes| {
                let set: std::collections::BTreeSet<_> =
                    prefixes.into_iter().collect();
                ImportExportPolicy6::Allow(set)
            }
        ),
    ]
}

// Strategy for generating valid BgpNeighborInfo
// Focuses on testing critical fields: nexthop4, nexthop6, and policy variants.
// Uses sensible defaults for non-critical fields (primitives already well-tested by serde).
fn bgp_neighbor_info_strategy() -> impl Strategy<Value = BgpNeighborInfo> {
    (
        any::<u32>(),            // asn (random)
        any::<String>(), // name (random - tests any JSON-serializable string)
        socket_addr_strategy(), // host (random)
        any::<Option<IpAddr>>(), // nexthop4 (random - critical field)
        any::<Option<IpAddr>>(), // nexthop6 (random - critical field)
        ipv4_policy_strategy(), // allow_import4 (NoFiltering/Allow variants)
        ipv4_policy_strategy(), // allow_export4 (NoFiltering/Allow variants)
        ipv6_policy_strategy(), // allow_import6 (NoFiltering/Allow variants)
        ipv6_policy_strategy(), // allow_export6 (NoFiltering/Allow variants)
    )
        .prop_map(
            |(
                asn,
                name,
                host,
                nexthop4,
                nexthop6,
                allow_import4,
                allow_export4,
                allow_import6,
                allow_export6,
            )| {
                BgpNeighborInfo {
                    asn,
                    name,
                    host,
                    group: "test".into(),
                    parameters: BgpNeighborParameters {
                        hold_time: 90,
                        idle_hold_time: 60,
                        delay_open: 0,
                        connect_retry: 30,
                        keepalive: 30,
                        resolution: 1000,
                        passive: false,
                        remote_asn: Some(65001),
                        min_ttl: Some(1),
                        md5_auth_key: Some("password".to_string()),
                        multi_exit_discriminator: Some(100),
                        communities: vec![],
                        local_pref: Some(100),
                        enforce_first_as: false,
                        ipv4_enabled: true,
                        ipv6_enabled: true,
                        allow_import4,
                        allow_export4,
                        allow_import6,
                        allow_export6,
                        nexthop4,
                        nexthop6,
                        vlan_id: Some(1),
                        src_addr: None,
                        src_port: None,
                    },
                }
            },
        )
}

proptest! {
    /// Property: normalized IPv4 prefix has network address (no host bits)
    #[test]
    fn prop_ipv4_normalized_is_network_address(prefix in ipv4_prefix_strategy()) {
        prop_assert!(
            prefix.is_network_address(),
            "Normalized IPv4 prefix {prefix} should be a network address"
        );
    }

    /// Property: normalized IPv6 prefix has network address (no host bits)
    #[test]
    fn prop_ipv6_normalized_is_network_address(prefix in ipv6_prefix_strategy()) {
        prop_assert!(
            prefix.is_network_address(),
            "Normalized IPv6 prefix {prefix} should be a network address"
        );
    }

    /// Property: IPv4 prefix is always a subnet of itself
    #[test]
    fn prop_ipv4_subnet_of_self(prefix in ipv4_prefix_strategy()) {
        prop_assert!(
            prefix.is_subnet_of(&prefix),
            "IPv4 prefix {prefix} should be a subnet of itself"
        );
    }

    /// Property: IPv6 prefix is always a subnet of itself
    #[test]
    fn prop_ipv6_subnet_of_self(prefix in ipv6_prefix_strategy()) {
        prop_assert!(
            prefix.is_subnet_of(&prefix),
            "IPv6 prefix {prefix} should be a subnet of itself"
        );
    }

    /// Property: IPv4 default route (0.0.0.0/0) contains all IPv4 prefixes
    #[test]
    fn prop_ipv4_default_contains_all(prefix in ipv4_prefix_strategy()) {
        let default = Ipv4Net::new_unchecked(Ipv4Addr::new(0, 0, 0, 0), 0);
        prop_assert!(
            prefix.is_subnet_of(&default),
            "IPv4 prefix {prefix} should be a subnet of default route"
        );
    }

    /// Property: IPv6 default route (::/0) contains all IPv6 prefixes
    #[test]
    fn prop_ipv6_default_contains_all(prefix in ipv6_prefix_strategy()) {
        let default = Ipv6Net::new_unchecked(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 0);
        prop_assert!(
            prefix.is_subnet_of(&default),
            "IPv6 prefix {prefix} should be a subnet of default route"
        );
    }

    /// Property: After normalization, prefix is a network address
    #[test]
    fn prop_static_route_key_normalized_is_network_address(route in legacy_static_route_strategy()) {
        let normalized = static_route_key_from_legacy(&route);

        prop_assert!(
            normalized.prefix.net().is_network_address(),
            "Normalized StaticRouteKey should have no host bits set"
        );
    }

    /// Property: Normalization preserves prefix length
    #[test]
    fn prop_static_route_key_normalization_preserves_length(route in legacy_static_route_strategy()) {
        let original_length = route.0.width();

        let normalized = static_route_key_from_legacy(&route);

        prop_assert_eq!(
            original_length, normalized.prefix.net().width(),
            "Normalization should preserve prefix length"
        );
    }

    /// Property: Normalization preserves nexthop, vlan_id, and rib_priority
    #[test]
    fn prop_static_route_key_normalization_preserves_fields(route in legacy_static_route_strategy()) {
        let (_, nexthop, vlan_id, rib_priority) = route;
        let normalized = static_route_key_from_legacy(&route);

        prop_assert_eq!(
            nexthop, normalized.nexthop,
            "Normalization should preserve nexthop"
        );
        prop_assert_eq!(
            vlan_id, normalized.vlan_id,
            "Normalization should preserve vlan_id"
        );
        prop_assert_eq!(
            rib_priority, normalized.rib_priority,
            "Normalization should preserve rib_priority"
        );
    }

    /// Property: Two routes with the same normalized prefix and same fields are equal
    #[test]
    fn prop_static_route_key_deduplication(
        addr in any::<u32>(),
        host1 in any::<u32>(),
        flip in any::<u32>(),
        length in 0u8..=31u8,
        nexthop in any::<u32>(),
        vlan_id in any::<Option<u16>>(),
        rib_priority in any::<u8>(),
    ) {
        let host2 = host1 ^ (1 << (flip % u32::from(32 - length)));
        let net1 = ipv4_net_with_host(addr, host1, length);
        let net2 = ipv4_net_with_host(addr, host2, length);
        prop_assert_ne!(net1, net2);

        let nexthop = IpAddr::V4(Ipv4Addr::from(nexthop));
        let route1 =
            static_route_key_from_legacy(&(net1.into(), nexthop, vlan_id, rib_priority));
        let route2 =
            static_route_key_from_legacy(&(net2.into(), nexthop, vlan_id, rib_priority));

        prop_assert_eq!(
            route1, route2,
            "Routes with same normalized prefix and same nexthop/vlan/priority should be equal"
        );
        let key1 = route1.sled_key().unwrap();
        let key2 = route2.sled_key().unwrap();
        prop_assert_eq!(&key1, &key2);
        prop_assert_eq!(
            key1,
            legacy_static_route_json(
                &(net1.clear_host().into(), nexthop, vlan_id, rib_priority)
            )
        );
    }

    /// Property: StaticRouteKey normalization maintains Ord ordering consistency
    /// (normalized routes can be safely used in BTreeSet)
    #[test]
    fn prop_static_route_key_ord_consistency(route1 in legacy_static_route_strategy(), route2 in legacy_static_route_strategy()) {
        let norm1 = static_route_key_from_legacy(&route1);
        let norm2 = static_route_key_from_legacy(&route2);
        prop_assert_eq!(norm1.cmp(&norm2).is_eq(), norm1 == norm2);
    }

    #[test]
    fn prop_static_route_key_compares_vlan_and_priority(
        route in legacy_static_route_strategy(),
        vlan_id in any::<Option<u16>>(),
        rib_priority in any::<u8>(),
    ) {
        let key = static_route_key_from_legacy(&route);
        for other in [
            StaticRouteKey { vlan_id, ..key },
            StaticRouteKey { rib_priority, ..key },
        ] {
            let same = (key.vlan_id, key.rib_priority)
                == (other.vlan_id, other.rib_priority);
            prop_assert_eq!(key == other, same);
            prop_assert_eq!(key.cmp(&other).is_eq(), same);
        }
    }

    /// Property: BgpNeighborInfo survives JSON serialization/deserialization round-trip
    /// This ensures that the nexthop4 and nexthop6 fields (and all other fields) are
    /// correctly preserved when encoding to database and retrieving back.
    #[test]
    fn prop_bgp_neighbor_info_serialization_roundtrip(neighbor in bgp_neighbor_info_strategy()) {
        // Serialize to JSON (simulating database storage)
        let json = serde_json::to_string(&neighbor)
            .expect("Failed to serialize BgpNeighborInfo to JSON");

        // Deserialize from JSON (simulating database retrieval)
        let deserialized: BgpNeighborInfo = serde_json::from_str(&json)
            .expect("Failed to deserialize BgpNeighborInfo from JSON");

        // All fields should match after round-trip
        prop_assert_eq!(
            deserialized.asn, neighbor.asn,
            "ASN should survive serialization round-trip"
        );
        prop_assert_eq!(
            deserialized.name, neighbor.name,
            "Name should survive serialization round-trip"
        );
        prop_assert_eq!(
            deserialized.host, neighbor.host,
            "Host should survive serialization round-trip"
        );
        prop_assert_eq!(
            deserialized.parameters.nexthop4, neighbor.parameters.nexthop4,
            "IPv4 nexthop should survive serialization round-trip"
        );
        prop_assert_eq!(
            deserialized.parameters.nexthop6, neighbor.parameters.nexthop6,
            "IPv6 nexthop should survive serialization round-trip"
        );
        prop_assert_eq!(
            deserialized.parameters.ipv4_enabled, neighbor.parameters.ipv4_enabled,
            "IPv4 enabled flag should survive serialization round-trip"
        );
        prop_assert_eq!(
            deserialized.parameters.ipv6_enabled, neighbor.parameters.ipv6_enabled,
            "IPv6 enabled flag should survive serialization round-trip"
        );
        prop_assert_eq!(
            deserialized.parameters.multi_exit_discriminator, neighbor.parameters.multi_exit_discriminator,
            "MED should survive serialization round-trip"
        );
        prop_assert_eq!(
            deserialized.parameters.local_pref, neighbor.parameters.local_pref,
            "Local preference should survive serialization round-trip"
        );
        prop_assert_eq!(
            deserialized.parameters.remote_asn, neighbor.parameters.remote_asn,
            "Remote ASN should survive serialization round-trip"
        );
        prop_assert_eq!(
            deserialized.parameters.allow_import4, neighbor.parameters.allow_import4,
            "IPv4 import policy should survive serialization round-trip"
        );
        prop_assert_eq!(
            deserialized.parameters.allow_export4, neighbor.parameters.allow_export4,
            "IPv4 export policy should survive serialization round-trip"
        );
        prop_assert_eq!(
            deserialized.parameters.allow_import6, neighbor.parameters.allow_import6,
            "IPv6 import policy should survive serialization round-trip"
        );
        prop_assert_eq!(
            deserialized.parameters.allow_export6, neighbor.parameters.allow_export6,
            "IPv6 export policy should survive serialization round-trip"
        );
    }

    #[test]
    fn prop_rib_prefix4_ignores_host_bits(
        addr in any::<u32>(),
        host1 in any::<u32>(),
        host2 in any::<u32>(),
        width in 0u8..=32u8,
    ) {
        let net1 = ipv4_net_with_host(addr, host1, width);
        let net2 = ipv4_net_with_host(addr, host2, width);
        let p1 = RibPrefixV4::with_host_cleared(net1);
        let p2 = RibPrefixV4::with_host_cleared(net2);
        prop_assert_eq!(p1, p2);
        prop_assert_eq!(p1.cmp(&p2), Ordering::Equal);
        prop_assert_eq!(hash_of(&p1), hash_of(&p2));
        prop_assert_eq!(p1.net(), net1.clear_host());
        prop_assert_eq!(p1.net(), p2.net());

        let f1 = RibPrefix::with_host_cleared(net1.into());
        let f2 = RibPrefix::with_host_cleared(net2.into());
        prop_assert_eq!(f1, f2);
        prop_assert_eq!(f1.cmp(&f2), Ordering::Equal);
        prop_assert_eq!(hash_of(&f1), hash_of(&f2));
    }

    #[test]
    fn prop_rib_prefix6_ignores_host_bits(
        addr in any::<u128>(),
        host1 in any::<u128>(),
        host2 in any::<u128>(),
        width in 0u8..=128u8,
    ) {
        let net1 = ipv6_net_with_host(addr, host1, width);
        let net2 = ipv6_net_with_host(addr, host2, width);
        let p1 = RibPrefixV6::with_host_cleared(net1);
        let p2 = RibPrefixV6::with_host_cleared(net2);
        prop_assert_eq!(p1, p2);
        prop_assert_eq!(p1.cmp(&p2), Ordering::Equal);
        prop_assert_eq!(hash_of(&p1), hash_of(&p2));
        prop_assert_eq!(p1.net(), net1.clear_host());
        prop_assert_eq!(p1.net(), p2.net());

        let f1 = RibPrefix::with_host_cleared(net1.into());
        let f2 = RibPrefix::with_host_cleared(net2.into());
        prop_assert_eq!(f1, f2);
        prop_assert_eq!(f1.cmp(&f2), Ordering::Equal);
        prop_assert_eq!(hash_of(&f1), hash_of(&f2));
    }

    #[test]
    fn prop_rib_prefix_ord_matches_cleared_net(
        net1 in ip_net_with_host_bits_strategy(),
        net2 in ip_net_with_host_bits_strategy(),
    ) {
        let cleared1 = net1.clear_host();
        let cleared2 = net2.clear_host();
        let f1 = RibPrefix::with_host_cleared(net1);
        let f2 = RibPrefix::with_host_cleared(net2);
        prop_assert_eq!(f1.cmp(&f2), cleared1.cmp(&cleared2));
        prop_assert_eq!(f1 == f2, cleared1 == cleared2);
        prop_assert_eq!(f1.net(), cleared1);
        if let (IpNet::V4(a), IpNet::V4(b)) = (net1, net2) {
            prop_assert_eq!(
                RibPrefixV4::with_host_cleared(a)
                    .cmp(&RibPrefixV4::with_host_cleared(b)),
                a.clear_host().cmp(&b.clear_host())
            );
        }
        if let (IpNet::V6(a), IpNet::V6(b)) = (net1, net2) {
            prop_assert_eq!(
                RibPrefixV6::with_host_cleared(a)
                    .cmp(&RibPrefixV6::with_host_cleared(b)),
                a.clear_host().cmp(&b.clear_host())
            );
        }
    }
}
