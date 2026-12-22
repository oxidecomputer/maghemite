// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Re-exports of the latest versions of types.

pub mod admin {
    pub use crate::v1::admin::EnableStatsRequest;
    pub use crate::v1::admin::ExpirePathParams;
    pub use crate::v1::admin::PrefixMap;

    pub use crate::v5::admin::StatsProducer;
}

pub mod db {
    pub use crate::v1::db::RouterKind;
    pub use crate::v1::db::TunnelRoute;

    pub use crate::v5::db::Peer;
    pub use crate::v5::db::PeerInfo;
    pub use crate::v5::db::PeerStatus;

    pub use crate::v6::db::MulticastRoute;
}

pub mod exchange {
    pub use crate::v1::exchange::PathVector;
}

pub mod net {
    pub use crate::v1::net::TunnelOrigin;

    pub use crate::v6::net::ExternalMulticastIp;
    pub use crate::v6::net::ExternalMulticastIpError;
    pub use crate::v6::net::MulticastDestination;
    pub use crate::v6::net::MulticastRouteError;
    pub use crate::v6::net::MulticastRouteKey;
    pub use crate::v6::net::UnderlayMulticastError;
    pub use crate::v6::net::UnderlayMulticastIpv6;
}

pub mod external_peers {
    pub use crate::v3::external_peers::ExternalPeers;
}
