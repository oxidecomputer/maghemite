// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::net::SocketAddr;

use anyhow::anyhow;
use smf::PropertyGroup;
use uuid::Uuid;

pub fn get_string_prop(
    name: &str,
    pg: &PropertyGroup<'_>,
) -> anyhow::Result<String> {
    let prop = pg
        .get_property(name)
        .map_err(|e| anyhow!("smf get-prop {name}: {e}"))?
        .ok_or_else(|| anyhow!("smf property {name} does not exist"))?;

    let value = prop
        .value()
        .map_err(|e| anyhow!("smf prop value {name}: {e}"))?
        .ok_or_else(|| anyhow!("smf property {name} has no value"))?;

    value
        .as_string()
        .map_err(|e| anyhow!("smf prop value {name} as string: {e}"))
}

pub fn get_string_list_prop(
    name: &str,
    pg: &PropertyGroup<'_>,
) -> anyhow::Result<Vec<String>> {
    let prop = pg
        .get_property(name)
        .map_err(|e| anyhow!("smf get-prop {name}: {e}"))?
        .ok_or_else(|| anyhow!("smf property {name} does not exist"))?;

    let values = prop
        .values()
        .map_err(|e| anyhow!("smf prop value {name}: {e}"))?;

    let mut result = Vec::new();

    for v in values {
        result.push(
            v.as_ref()
                .map_err(|e| {
                    anyhow!("smf prop value item {v:?} in {name}: {e}")
                })?
                .as_string()
                .map_err(|e| {
                    anyhow!(
                        "smf prop value item {v:?} in {name} as string: {e}"
                    )
                })?,
        );
    }

    Ok(result)
}

const LISTEN_ADDRESS_PROP: &str = "address";
const EMPTY_VALUE: &str = "unknown";

pub fn is_smf_active() -> bool {
    std::env::var_os("SMF_FMRI").is_some()
}

pub fn get_listen_addresses(
    pg: &PropertyGroup<'_>,
) -> anyhow::Result<Vec<SocketAddr>> {
    get_string_list_prop(LISTEN_ADDRESS_PROP, pg)?
        .into_iter()
        .filter(|v| v != EMPTY_VALUE)
        .map(|v| {
            v.parse()
                .map_err(|e| anyhow!("parse listen address {v}: {e}"))
        })
        .collect()
}

pub fn get_listen_addresses_from_smf() -> anyhow::Result<Vec<SocketAddr>> {
    let scf = smf::Scf::new().map_err(|e| anyhow!("create scf handle: {e}"))?;
    let instance = scf
        .get_self_instance()
        .map_err(|e| anyhow!("get smf instance: {e}"))?;
    let snapshot = instance
        .get_running_snapshot()
        .map_err(|e| anyhow!("get smf instance running snapshot: {e}"))?;
    let pg = snapshot
        .get_pg("config")
        .map_err(|e| anyhow!("get smf config property group: {e}"))?
        .ok_or_else(|| anyhow!("smf config property group does not exist"))?;
    get_listen_addresses(&pg)
}

pub struct StatsServerProps {
    pub rack_uuid: Uuid,
    pub sled_uuid: Uuid,
}

pub fn get_stats_server_props(
    pg: PropertyGroup<'_>,
) -> anyhow::Result<StatsServerProps> {
    let rack_uuid = get_string_prop("rack_uuid", &pg)?;
    let sled_uuid = get_string_prop("sled_uuid", &pg)?;

    Ok(StatsServerProps {
        rack_uuid: rack_uuid
            .parse()
            .map_err(|e| anyhow!("parse rack uuid {rack_uuid}: {e}"))?,
        sled_uuid: sled_uuid
            .parse()
            .map_err(|e| anyhow!("parse rack uuid {rack_uuid}: {e}"))?,
    })
}
