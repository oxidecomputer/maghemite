// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Test utilities for rdb tests.

#[cfg(test)]
use crate::types::{
    MulticastRoute, MulticastRouteKey, MulticastSourceProtocol,
    UnderlayMulticastIpv6,
};
use crate::{Db, error::Error};
use client_common::eprintln_nopipe;
use slog::Logger;
#[cfg(test)]
use std::net::Ipv6Addr;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};

/// Create an underlay multicast group address for tests.
#[cfg(test)]
pub(crate) fn underlay_group() -> UnderlayMulticastIpv6 {
    UnderlayMulticastIpv6::new(Ipv6Addr::new(0xff04, 0, 0, 0, 0, 0, 0, 1))
        .expect("valid test underlay address")
}

#[cfg(test)]
pub(crate) const TEST_GROUP_ID: uuid::Uuid = uuid::Uuid::from_u128(1);

#[cfg(test)]
pub(crate) fn grouped_route(key: MulticastRouteKey) -> MulticastRoute {
    MulticastRoute::new(
        key,
        underlay_group(),
        MulticastSourceProtocol::Static {
            group_id: TEST_GROUP_ID,
        },
    )
}

/// A test database wrapper that automatically cleans up the database directory
/// when dropped, but only if the test succeeded.
///
/// If the test panics (fails), the database is left in /tmp for debugging.
/// This allows you to examine the database state after a test failure.
///
/// The wrapper implements `Deref` and `DerefMut`, so you can use it exactly
/// like a regular `Db`.
///
/// Cloning a `TestDb` clones the underlying `Db` (which is cheap since `Db`
/// uses `Arc` internally) but shares the same database path. Only the last
/// `TestDb` instance to be dropped will clean up the database.
#[derive(Clone)]
pub struct TestDb {
    db: Db,
    path: String,
}

impl TestDb {
    /// Get the underlying Db reference
    pub fn db(&self) -> &Db {
        &self.db
    }

    /// Get the database path
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl Deref for TestDb {
    type Target = Db;

    fn deref(&self) -> &Self::Target {
        &self.db
    }
}

impl DerefMut for TestDb {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.db
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        // Only clean up if the test succeeded (thread is not panicking)
        // This leaves the database available for debugging after failures
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.path);
        } else {
            eprintln_nopipe!("Test failed - database left at: {}", self.path);
        }
    }
}

/// Get a unique test database for use in tests.
///
/// This function generates unique database paths using a static counter to avoid
/// conflicts when tests run in parallel. The database will be created in /tmp
/// with a name that includes the test name prefix and a unique counter.
///
/// Returns a `TestDb` wrapper that automatically cleans up the database directory
/// when dropped, **but only if the test succeeds**. Failed tests leave their
/// databases in /tmp for debugging.
///
/// # Arguments
///
/// * `test_name` - A prefix for the database name (e.g., "rib_test", "bfd_test")
/// * `log` - A logger instance
///
/// # Returns
///
/// A `TestDb` instance with a unique path, ready for testing. The database will
/// be automatically cleaned up on success, or left for debugging on failure.
///
/// # Examples
///
/// ```no_run
/// use rdb::test::get_test_db;
/// use rdb::StaticRouteKey;
/// use mg_common::log::init_file_logger;
/// use std::net::{IpAddr, Ipv4Addr};
///
/// let log = init_file_logger("test.log");
/// let db = get_test_db("my_test", log).expect("create db");
///
/// // Create some example static routes
/// let routes = vec![
///     StaticRouteKey {
///         prefix: rdb::RibPrefix::with_host_cleared(
///             "10.0.0.0/24".parse().unwrap(),
///         ),
///         nexthop: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
///         vlan_id: None,
///         rib_priority: 0,
///     },
/// ];
///
/// // Use db like a regular Db - it derefs automatically
/// db.add_static_routes(&routes).unwrap();
///
/// // Query the routes back
/// let stored_routes = db.get_static(None).unwrap();
/// assert_eq!(stored_routes.len(), 1);
///
/// // Database cleaned up automatically on success, left for debugging on failure
/// ```
pub fn get_test_db(test_name: &str, log: Logger) -> Result<TestDb, Error> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    std::fs::create_dir_all("/tmp").expect("create tmp dir");

    // Include process ID to avoid collisions between parallel test processes
    let db_path = format!(
        "/tmp/{}_{}_{}.db",
        test_name,
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    );

    // Clean up stale database if it exists (e.g., from a crashed test run)
    if std::path::Path::new(&db_path).exists() {
        let _ = std::fs::remove_dir_all(&db_path);
    }

    let db = Db::new(&db_path, log)?;
    Ok(TestDb { db, path: db_path })
}
