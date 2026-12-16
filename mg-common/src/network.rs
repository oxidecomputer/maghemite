// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Network validation functionality shared across maghemite crates.

use thiserror::Error;

#[derive(Error, Debug, Clone)]
pub enum VlanError {
    #[error("Invalid VLAN ID {}, must be in the range 1..=4094", .0)]
    InvalidVlan(u16),
}

// TODO: replace with oxnet's validated `VlanId` newtype
// (oxidecomputer/oxnet#85). This is copied from dendrite's
// `common::network::validate_vlan`, which has the same note.
pub fn validate_vlan(id: impl Into<u16>) -> Result<(), VlanError> {
    let id: u16 = id.into();
    if !(1..=4094).contains(&id) {
        Err(VlanError::InvalidVlan(id))
    } else {
        Ok(())
    }
}
