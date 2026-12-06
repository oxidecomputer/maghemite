// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Per-IP-family multicast route keys, for `(S,G)` and `(*,G)` routes.
//!
//! Access for these keys is controlled by the module boundary, forcing
//! `mrib` code to construct them through `new`, which runs the SSM source
//! check predicate, or through `source_specific`, which always sets a
//! source and needs no SSM source check.

use schemars::JsonSchema;
use serde::Serialize;

use super::{
    ExternalMulticastIpv4, ExternalMulticastIpv6, MulticastRouteError,
    UnicastAddrV4, UnicastAddrV6, require_ssm_source,
};
use crate::validated::validated;

validated! {
    /// IPv4 multicast route key with type-enforced IP address family
    /// matching.
    ///
    /// SSM groups require a source.
    #[derive(
        Debug,
        Copy,
        Clone,
        Eq,
        PartialEq,
        PartialOrd,
        Ord,
        Hash,
        Serialize,
        JsonSchema,
    )]
    pub struct MulticastRouteKeyV4 {
        /// Multicast group address.
        group: ExternalMulticastIpv4,
        /// Source address (is omitted for `(*,G)` routes). Requests may also
        /// send `null` directly.
        // Omitting it matches `MulticastRoute::group_id`.
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<UnicastAddrV4>,
    }

    type Error = MulticastRouteError;
    impl Arbitrary = strategies::v4_fields;

    fn ssm_has_source(key) {
        require_ssm_source(key.group.into(), key.source.is_some())
    }
}

impl MulticastRouteKeyV4 {
    pub(super) const fn source_specific(
        source: UnicastAddrV4,
        group: ExternalMulticastIpv4,
    ) -> Self {
        Self {
            group,
            source: Some(source),
        }
    }
}

validated! {
    /// IPv6 multicast route key with type-enforced IP address family
    /// matching.
    ///
    /// SSM groups require a source.
    #[derive(
        Debug,
        Copy,
        Clone,
        Eq,
        PartialEq,
        PartialOrd,
        Ord,
        Hash,
        Serialize,
        JsonSchema,
    )]
    pub struct MulticastRouteKeyV6 {
        /// Multicast group address.
        group: ExternalMulticastIpv6,
        /// Source address (is omitted for `(*,G)` routes). Requests may also
        /// send `null` directly.
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<UnicastAddrV6>,
    }

    type Error = MulticastRouteError;
    impl Arbitrary = strategies::v6_fields;

    fn ssm_has_source(key) {
        require_ssm_source(key.group.into(), key.source.is_some())
    }
}

impl MulticastRouteKeyV6 {
    pub(super) const fn source_specific(
        source: UnicastAddrV6,
        group: ExternalMulticastIpv6,
    ) -> Self {
        Self {
            group,
            source: Some(source),
        }
    }
}

#[cfg(test)]
mod strategies {
    use proptest::prelude::*;

    use super::super::{
        ExternalMulticastIp, ExternalMulticastIpv4, ExternalMulticastIpv6,
        UnicastAddrV4, UnicastAddrV6,
    };

    pub(super) fn v4_fields()
    -> impl Strategy<Value = (ExternalMulticastIpv4, Option<UnicastAddrV4>)>
    {
        any::<ExternalMulticastIpv4>().prop_flat_map(|group| {
            let source = if ExternalMulticastIp::from(group).is_ssm() {
                any::<UnicastAddrV4>().prop_map(Some).boxed()
            } else {
                proptest::option::of(any::<UnicastAddrV4>()).boxed()
            };
            (Just(group), source)
        })
    }

    pub(super) fn v6_fields()
    -> impl Strategy<Value = (ExternalMulticastIpv6, Option<UnicastAddrV6>)>
    {
        any::<ExternalMulticastIpv6>().prop_flat_map(|group| {
            let source = if ExternalMulticastIp::from(group).is_ssm() {
                any::<UnicastAddrV6>().prop_map(Some).boxed()
            } else {
                proptest::option::of(any::<UnicastAddrV6>()).boxed()
            };
            (Just(group), source)
        })
    }
}
