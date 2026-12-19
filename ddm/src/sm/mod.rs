// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! State machine type definitions and the [`StateMachine`] handle. The
//! routing state machine implementation (discovery, solicit, exchange) lives
//! in the [`state`] submodule and is illumos-only, since it reads interface
//! addressing through `libnet`.

use crate::db::{Db, MulticastPeer};
use crate::discovery::{self, Version};
use ddm_api_types::db::{Peer, PeerInfo, PeerStatus, RouterKind};
use ddm_api_types::net::{MulticastDestination, TunnelOrigin};
use ddm_protocol::v3;
#[cfg(all(feature = "backend", target_os = "illumos"))]
use ddm_protocol::v3::{PathVector, TunnelUpdate, UnderlayUpdate};
use iddqd::{IdOrdItem, id_upcast};
use oxnet::Ipv6Net;
use slog::Logger;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Display;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::watch;
use uuid::Uuid;

#[cfg(all(feature = "backend", target_os = "illumos"))]
pub(crate) mod state;

#[derive(Debug, Clone)]
pub enum AdminEvent {
    /// Announce locally originated routes.
    Announce(PrefixSet),

    /// Withdraw locally originated routes.
    Withdraw(PrefixSet),

    /// Expire the peer at the specified address.
    Expire(Ipv6Addr),

    /// Pull routes from active peers.
    Sync,

    /// A new external peer has been added to the router. Its state machine,
    /// identified by its address object name, can be reached using the
    /// provided sender.
    NewExternalPeer {
        aobj_name: String,
        tx: Sender<Event>,
    },

    /// Shutdown on receipt of this event.
    Shutdown,
}

#[derive(Debug, Clone)]
pub enum PrefixSet {
    Underlay(HashSet<Ipv6Net>),
    Tunnel(HashSet<TunnelOrigin>),
    Multicast(HashSet<MulticastDestination>),
}

#[cfg(all(feature = "backend", target_os = "illumos"))]
impl PrefixSet {
    /// Returns the update announcing this set as originated by `router_id`.
    fn into_announcement(self, router_id: &str) -> ddm_protocol::v3::Update {
        match self {
            PrefixSet::Underlay(prefixes) => UnderlayUpdate::announce(
                prefixes
                    .into_iter()
                    .map(|destination| PathVector {
                        destination,
                        path: vec![router_id.to_string()],
                    })
                    .collect(),
            )
            .into(),
            PrefixSet::Tunnel(endpoints) => {
                TunnelUpdate::announce(endpoints).into()
            }
            PrefixSet::Multicast(dsts) => {
                v3::MulticastUpdate::announce(Self::multicast_paths(dsts))
                    .into()
            }
        }
    }

    /// Returns the update withdrawing this set as originated by `router_id`.
    fn into_withdrawal(self, router_id: &str) -> ddm_protocol::v3::Update {
        match self {
            PrefixSet::Underlay(prefixes) => UnderlayUpdate::withdraw(
                prefixes
                    .into_iter()
                    .map(|destination| PathVector {
                        destination,
                        path: vec![router_id.to_string()],
                    })
                    .collect(),
            )
            .into(),
            PrefixSet::Tunnel(endpoints) => {
                TunnelUpdate::withdraw(endpoints).into()
            }
            PrefixSet::Multicast(dsts) => {
                v3::MulticastUpdate::withdraw(Self::multicast_paths(dsts))
                    .into()
            }
        }
    }

    fn multicast_paths(
        dsts: HashSet<MulticastDestination>,
    ) -> HashSet<v3::MulticastPathVector> {
        dsts.into_iter()
            .map(|destination| v3::MulticastPathVector {
                destination,
                path: Vec::new(),
            })
            .collect()
    }
}

#[derive(Debug, Clone)]
pub enum PeerEvent {
    /// Send the update to the peer on this interface.
    Push(Arc<v3::Update>),

    /// Forward the update to the other state machines.
    ///
    /// On expiry, we forward only the withdrawals from queued updates.
    Redistribute(Box<v3::Update>),
}

#[derive(Debug, Clone)]
pub enum DiscoveryEvent {
    /// An event sent from the discovery subsystem to the state machine letting
    /// it know the identity of a newly discovered or changed peer.
    Advertise(PeerIdentity),

    /// An event sent from the discovery subsystem to the state machine letting
    /// it know that solicitation has failed.
    SolicitFail,

    /// An event sent from the discovery subsystem to the state machine letting
    /// it know that the peer has expired.
    Expire,
}

#[derive(Debug, Clone)]
pub enum Event {
    Discovery(DiscoveryEvent),
    Peer(PeerEvent),
    Admin(AdminEvent),
    /// On a transit router, `drain_withdrawals` queues this marker and
    /// reads through it before the state machine leaves `Exchange`.
    DrainComplete,
}

impl From<DiscoveryEvent> for Event {
    fn from(e: DiscoveryEvent) -> Self {
        Self::Discovery(e)
    }
}

impl From<PeerEvent> for Event {
    fn from(e: PeerEvent) -> Self {
        Self::Peer(e)
    }
}

impl From<AdminEvent> for Event {
    fn from(e: AdminEvent) -> Self {
        Self::Admin(e)
    }
}

#[derive(Debug)]
pub enum StateType {
    Solicit,
    Exchange,
}

#[derive(Debug)]
pub enum EventError {
    InvalidEvent(StateType),
}

#[derive(Debug)]
pub enum EventResponse {
    Success,
    Prefixes(Vec<Ipv6Net>),
}

#[derive(Error, Debug)]
pub enum SmError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("discovery error: {0}")]
    Discovery(#[from] discovery::DiscoveryError),
}

#[derive(Clone)]
pub struct Config {
    /// Interface this state machine is associated with.
    pub if_index: u32,

    /// Interface name this state machine is associated with.
    pub if_name: String,

    /// Address object name the state machine uses for peering. Must correspond
    /// to IPv6 link local address.
    pub aobj_name: String,

    /// Link local Ipv6 address this state machine is associated with
    pub addr: Ipv6Addr,

    /// How long to wait between solicitations.
    pub solicit_interval: Duration,

    /// How often to check for link failure while waiting for discovery messges.
    pub discovery_read_timeout: Duration,

    /// How long to wait between attempts to get an IP address for a specified
    /// address object.
    pub ip_addr_wait: Duration,

    /// How long to wait without a solicitation response before expiring a peer
    pub expire_threshold: Duration,

    /// How long to wait for a response to exchange messages.
    pub exchange_timeout: Duration,

    /// How long to wait between Pull attempts until a Pull to the peer
    /// first succeeds.
    pub exchange_initial_pull_interval: Duration,

    /// How many consecutive Pull attempts may fail before the first success
    /// before we expire the peer and return to Solicit.
    pub exchange_initial_pull_attempts: u32,

    /// How long to wait between each periodic Pull message sent to a peer.
    pub exchange_periodic_pull_interval: Duration,

    /// How long the Exchange state waits for an event before checking
    /// whether a pull is due.
    pub exchange_event_timeout: Duration,

    /// The kind of router this is, server or transit.
    pub kind: RouterKind,

    /// TCP port to use for prefix exchange.
    pub exchange_port: u16,

    /// Rack ID
    pub rack_id: Option<Uuid>,

    /// Sled ID
    pub sled_id: Option<Uuid>,
}

#[derive(Clone, Debug)]
pub enum FsmState {
    Init,
    Solicit,
    Exchange(PeerIdentity),
}

#[derive(Clone, Debug, PartialEq)]
pub struct PeerIdentity {
    pub addr: Ipv6Addr,
    pub hostname: String,
    pub kind: RouterKind,
    pub version: Version,
}

impl PeerIdentity {
    pub fn mcast_peer<'a>(&'a self, ifname: &'a str) -> MulticastPeer<'a> {
        MulticastPeer {
            router_id: &self.hostname,
            nexthop: self.addr,
            ifname,
        }
    }
}

impl From<PeerIdentity> for Peer {
    fn from(p: PeerIdentity) -> Self {
        let PeerIdentity {
            addr,
            hostname,
            kind,
            version,
        } = p;
        Self {
            addr,
            host: hostname,
            kind,
            version: version as u8,
        }
    }
}

impl Display for PeerIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let PeerIdentity {
            addr,
            hostname,
            kind,
            version,
        } = self;
        write!(f, "{hostname}@{addr} ({kind}, version {})", *version as u8,)
    }
}

/// A snapshot of an interface's state machine, published by the state machine
/// through [`Interface`] and read by the admin API and stats collection.
#[derive(Clone, Debug)]
pub struct InterfaceState {
    pub if_index: u32,
    pub if_name: String,
    pub external: bool,
    pub fsm_state: FsmState,
    pub last_fsm_state_change: Instant,
}

/// Route keys recorded from pushes while a pull from this peer is pending.
///
/// Suppose that a transit router `T` has two paths (`A` and `B`) to the same
/// underlay prefix. The last two columns show the state on server router
/// `S` during its initial pull from `T`.
///
/// ```text
///     T                               S        pending    RIB
///     |<------- initial pull ---------|        Some({})   {}
///     | reads {A, B}                  |
///     |------ push withdraw(A) ------>|        Some({A})  {}
///     |------ pull response {A, B} -->|        None       {B}
/// ```
///
/// Two announcements of the same path (one via a push and one via a pull)
/// commute. A withdrawal and an announcement do not: if `S` applied the
/// entire response above, it would install `A` after `T` withdrew it.
///
/// We use `PushedKeys` and the local RIB as a compacted log of push
/// effects. We record each key once per pull and drop the corresponding
/// routes from the response. In this case `S` records `A` even though its
/// RIB is empty and imports just `B`.
///
/// For reference, [DBLog] (section 3.2) removes rows from a query result if
/// their primary keys appear between two watermarks in the source database's
/// change log. In DDM, `S` records the route keys from each push it processes
/// during the pull, as `S` can't tell whether `T` sent a push before or after
/// reading its RIB.
///
/// Suppose instead that `T` withdraws `A` and learns it again before
/// reading its RIB for the pull. If the response reaches `S` ahead of the
/// withdrawal, `S` installs `A` and then removes it. We rely on the
/// subsequent announcement from `T` to reinstall `A`.
///
/// We track each underlay path and tunnel origin as its own key. For
/// multicast, a peer can replace the path to a destination with a single
/// announcement, and we track just the destination.
///
/// [DBLog]: https://arxiv.org/html/2010.12597#S3.SS2
#[derive(Debug, Default)]
pub struct PushedKeys {
    underlay: HashSet<v3::PathVector>,
    tunnel: HashSet<v3::TunnelOrigin>,
    multicast: HashSet<v3::MulticastDestination>,
}

impl PushedKeys {
    /// Record the keys of both announcements and withdrawals. A peer may
    /// withdraw a route it has already included in a pending pull response.
    ///
    /// Note: a pushed multicast announcement could also have a newer path
    /// than the response contains for this destination.
    pub fn record(&mut self, update: &v3::Update) {
        if let Some(u) = &update.underlay {
            self.underlay
                .extend(u.announce.iter().chain(&u.withdraw).cloned());
        }
        if let Some(t) = &update.tunnel {
            self.tunnel.extend(t.announce.iter().chain(&t.withdraw));
        }
        if let Some(m) = &update.multicast {
            self.multicast.extend(
                m.announce
                    .iter()
                    .chain(&m.withdraw)
                    .map(|pv| pv.destination),
            );
        }
    }

    pub fn filter_pull(
        self,
        mut pull: v3::PullResponse,
    ) -> (v3::Update, usize) {
        fn retain<T>(
            section: &mut Option<HashSet<T>>,
            keep: impl FnMut(&T) -> bool,
        ) -> usize {
            let Some(routes) = section else {
                return 0;
            };
            let pulled = routes.len();
            routes.retain(keep);
            let skipped = pulled - routes.len();
            if routes.is_empty() {
                *section = None;
            }
            skipped
        }

        let underlay =
            retain(&mut pull.underlay, |pv| !self.underlay.contains(pv));
        let tunnel =
            retain(&mut pull.tunnel, |origin| !self.tunnel.contains(origin));
        let multicast = retain(&mut pull.multicast, |pv| {
            !self.multicast.contains(&pv.destination)
        });
        (v3::Update::announce(pull), underlay + tunnel + multicast)
    }
}

#[derive(Debug, Default)]
pub struct ExchangeSession {
    canceled: AtomicBool,
    /// We hold this lock while applying a push, even when `pending` is `None`.
    /// Otherwise, `expire_peer` could remove routes midway through the update.
    pending: Mutex<Option<PushedKeys>>,
}

impl ExchangeSession {
    pub fn cancel(&self) {
        self.canceled.store(true, Ordering::Release);
    }

    pub fn is_canceled(&self) -> bool {
        self.canceled.load(Ordering::Acquire)
    }

    pub fn pending(&self) -> MutexGuard<'_, Option<PushedKeys>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn begin_pull(&self) {
        *self.pending() = Some(PushedKeys::default());
    }

    /// Wait for any update in progress and discard the recorded keys.
    pub fn drain_updates(&self) {
        *self.pending() = None;
    }
}

impl InterfaceState {
    pub fn external() -> Self {
        Self {
            external: true,
            ..Default::default()
        }
    }

    fn transition(&mut self, state: FsmState) {
        self.fsm_state = state;
        self.last_fsm_state_change = Instant::now();
    }

    /// The peer this interface is exchanging routes with, if any.
    pub fn peer(&self) -> Option<&PeerIdentity> {
        if let FsmState::Exchange(peer) = &self.fsm_state {
            return Some(peer);
        }
        None
    }

    /// The session's state, as reported by the admin API.
    pub fn peer_info(self) -> PeerInfo {
        let status = match self.fsm_state {
            FsmState::Init => PeerStatus::Init,
            FsmState::Solicit => PeerStatus::Solicit,
            FsmState::Exchange(p) => PeerStatus::Exchange(p.into()),
        };
        PeerInfo {
            status,
            duration: self.last_fsm_state_change.elapsed(),
            external: self.external,
        }
    }
}

impl Default for InterfaceState {
    fn default() -> Self {
        Self {
            if_index: 0,
            if_name: String::new(),
            external: false,
            fsm_state: FsmState::Init,
            last_fsm_state_change: Instant::now(),
        }
    }
}

/// Publishes an interface's [`InterfaceState`] from its state machine to
/// readers in other threads without them sharing a lock.
///
/// The `watch` sender is private so every update goes through `send_modify`
/// (`send` silently drops updates when there are no receivers), and readers
/// get a clone rather than a guard that would block the next update.
#[derive(Clone)]
pub struct Interface {
    state: watch::Sender<InterfaceState>,
    session: Arc<Mutex<Option<Arc<ExchangeSession>>>>,
}

impl Interface {
    pub fn new(state: InterfaceState) -> Self {
        Self {
            state: watch::Sender::new(state),
            session: Arc::new(Mutex::new(None)),
        }
    }

    pub fn transition(&self, state: FsmState) {
        self.state.send_modify(|i| i.transition(state));
    }

    pub fn set_if_info(&self, index: u32, name: String) {
        self.state.send_modify(|i| {
            i.if_index = index;
            i.if_name = name;
        });
    }

    pub fn snapshot(&self) -> InterfaceState {
        self.state.borrow().clone()
    }

    pub fn session(&self) -> MutexGuard<'_, Option<Arc<ExchangeSession>>> {
        self.session.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Default)]
pub struct SessionStats {
    // Discovery
    pub solicitations_sent: AtomicU64,
    pub solicitations_received: AtomicU64,
    pub advertisements_sent: AtomicU64,
    pub advertisements_received: AtomicU64,
    pub peer_expirations: AtomicU64,
    pub peer_address_changes: AtomicU64,
    pub peer_established: AtomicU64,

    // Exchange
    pub updates_sent: AtomicU64,
    pub updates_received: AtomicU64,
    pub update_send_fail: AtomicU64,
}

#[derive(Clone)]
pub struct SmContext {
    pub config: Config,
    pub db: Db,
    pub tx: Sender<Event>,
    pub event_channels: BTreeMap<String, Sender<Event>>,
    pub rt: Arc<tokio::runtime::Handle>,
    pub router_id: String,
    pub iface: Interface,
    pub stats: Arc<SessionStats>,
    pub log: Logger,
    pub discovery_stop: Option<Arc<AtomicBool>>,
    pub first_run: bool,
    pub pending_update: ddm_protocol::v3::Update,
}

impl SmContext {
    /// The number of imported routes for this DDM session.
    /// Returns `(underlay_count, tunnel_count)`.
    pub fn imported_counts(&self) -> (u64, u64) {
        match self.iface.snapshot().peer() {
            Some(p) => (
                self.db.imported_count_from(p.addr) as u64,
                self.db.imported_tunnel_count_from(p.addr) as u64,
            ),
            None => (0, 0),
        }
    }

    pub fn mcast_path_element(&self) -> Option<&str> {
        (self.config.kind == RouterKind::Transit)
            .then_some(self.router_id.as_str())
    }
}

impl IdOrdItem for SmContext {
    type Key<'a> = &'a str;

    fn key(&self) -> Self::Key<'_> {
        &self.config.aobj_name
    }

    id_upcast!();
}

pub struct StateMachine {
    pub ctx: SmContext,
    pub rx: Option<Receiver<Event>>,
}

#[cfg(not(all(feature = "backend", target_os = "illumos")))]
impl StateMachine {
    pub fn run(&mut self) -> Result<(), SmError> {
        Ok(())
    }
}

/// Send an event to all sibling channels, removing any channels that are dead.
#[cfg(all(feature = "backend", target_os = "illumos"))]
pub(crate) fn send(
    e: Event,
    event_channels: &mut BTreeMap<String, Sender<Event>>,
) {
    event_channels.retain(|_, tx| tx.send(e.clone()).is_ok());
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;

    use ddm_protocol::v3;

    use super::{ExchangeSession, Interface, InterfaceState};

    #[test]
    fn poisoned_session_lock_allows_cleanup() {
        let iface = Interface::new(InterfaceState::default());
        *iface.session() = Some(Arc::new(ExchangeSession::default()));
        let res =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _guard = iface.session();
                panic!("panic while holding the session lock");
            }));
        assert!(res.is_err());
        assert!(iface.session.is_poisoned());

        assert!(iface.session().take().is_some());
    }

    #[test]
    fn pushed_keys_filter_only_the_current_pull() {
        let session = ExchangeSession::default();
        let paths = HashSet::from([v3::PathVector {
            destination: "fd00:1::/64".parse().unwrap(),
            path: vec!["peer".into()],
        }]);
        let resp = v3::PullResponse {
            underlay: Some(paths.clone()),
            ..Default::default()
        };
        let withdraw = v3::UnderlayUpdate::withdraw(paths.clone()).into();
        session.begin_pull();
        session.pending().as_mut().unwrap().record(&withdraw);
        let keys = session.pending().take().unwrap();
        let (update, skipped) = keys.filter_pull(resp.clone());
        assert!(update.is_empty());
        assert_eq!(skipped, 1);

        session.begin_pull();
        let keys = session.pending().take().unwrap();
        let (update, skipped) = keys.filter_pull(resp);
        assert_eq!(skipped, 0);
        assert_eq!(update.underlay.unwrap().announce, paths);
    }
}
