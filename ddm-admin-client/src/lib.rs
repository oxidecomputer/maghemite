// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

progenitor::generate_api!(
    spec = "../openapi/ddm-admin/ddm-admin-latest.json",
    inner_type = slog::Logger,
    hooks = Expected,
    crates = {
        "oxnet" = "0.1.0",
    },
    replace = {
        TunnelOrigin = ddm_api_types_versions::latest::net::TunnelOrigin,
        Peer = ddm_api_types_versions::latest::db::Peer,
        PeerInfo = ddm_api_types_versions::latest::db::PeerInfo,
        StatsProducer = ddm_api_types_versions::latest::admin::StatsProducer,
        PeerStatus = ddm_api_types_versions::latest::db::PeerStatus,
        Duration = std::time::Duration,
        ExternalPeers = ddm_api_types_versions::latest::external_peers::ExternalPeers,
        RackPrefix = ddm_api_types_versions::latest::admin::RackPrefix,
        LearnedPrefix = ddm_api_types_versions::latest::admin::LearnedPrefix,
        OriginatedPrefix = ddm_api_types_versions::latest::admin::OriginatedPrefix,
        PrefixKind = ddm_api_types_versions::latest::admin::PrefixKind,
        UnderlayIpv6Addr = ddm_api_types_versions::latest::admin::UnderlayIpv6Addr,
    }
);

progenitor_extras::slog_hooks::impl_slog_client_hooks!(Client);

/// Return the default port on which the ddmd admin API listens for clients.
pub const fn default_port() -> u16 {
    ddm_api_types::DEFAULT_ADMIN_PORT
}
