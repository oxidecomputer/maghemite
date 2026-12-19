// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Version `MULTICAST_GROUPS` of the DDM Admin API.
//!
//! Adds endpoints for advertising and withdrawing multicast groups and listings
//! for originated groups and the multicast routes learned from peers.

pub mod db;
pub mod net;
