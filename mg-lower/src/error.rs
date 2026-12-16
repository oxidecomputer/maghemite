// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("dpd error {0}")]
    Dpd(#[from] dpd_client::Error<dpd_client::types::Error>),

    #[error("ddm error {0}")]
    Ddm(#[from] ddm_admin_client::Error<ddm_admin_client::types::Error>),

    #[error(transparent)]
    Tfport(#[from] mg_common::tfport::TfportError),

    #[error("{ifname} resolves to {port_id}, expected a qsfp port")]
    NotQsfpPort {
        ifname: String,
        port_id: dpd_client::types::PortId,
    },

    #[error("no nexthop route {0}")]
    NoNexthopRoute(String),

    #[error("route lookup error {0}")]
    SysRoute(#[from] crate::platform::SysRouteError),

    #[error("address family mismatch: {0}")]
    AddressFamilyMismatch(String),
}
