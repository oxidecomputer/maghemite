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
use iddqd::{IdOrdItem, id_upcast};
use oxnet::Ipv6Net;
use slog::Logger;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Display;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::watch;
use uuid::Uuid;

#[cfg(all(feature = "backend", target_os = "illumos"))]
pub(crate) mod state;

#[derive(Debug, Clone)]
pub enum AdminEvent {
    /// Announce a set of IPv6 prefixes
    Announce(PrefixSet),

    /// Withdraw a set of IPv6 prefixes
    Withdraw(PrefixSet),

    /// Expire the peer at the specified address
    Expire(Ipv6Addr),

    /// Synchronize with active peers by pulling their prefixes.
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

#[derive(Debug, Clone)]
pub enum PeerEvent {
    /// Upon reception of this event, a state machine is to push the update to
    /// its peer.
    Push(Arc<ddm_protocol::v3::Update>),

    /// Upon reception of this event, a state machine is to redistribute the
    /// update to it's sibling routers through it's event channels. The state
    /// machine is responsible for maintaining the path vector and performing
    /// loop breaking.
    Redistribute {
        update: Arc<ddm_protocol::v3::Update>,
        session: Arc<ExchangeSession>,
    },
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

#[derive(Debug, Default)]
pub struct ExchangeSession {
    canceled: AtomicBool,
    updates: RwLock<()>,
    mcast_generation: AtomicU64,
}

impl ExchangeSession {
    pub fn cancel(&self) {
        self.canceled.store(true, Ordering::Release);
    }

    pub fn is_canceled(&self) -> bool {
        self.canceled.load(Ordering::Acquire)
    }

    pub fn update_guard(&self) -> RwLockReadGuard<'_, ()> {
        self.updates.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn drain_updates(&self) {
        drop(self.updates.write().unwrap_or_else(|e| e.into_inner()));
    }

    pub fn mcast_generation(&self) -> u64 {
        self.mcast_generation.load(Ordering::SeqCst)
    }

    pub fn bump_mcast_generation(&self) {
        self.mcast_generation.fetch_add(1, Ordering::SeqCst);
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

#[cfg(not(target_os = "illumos"))]
impl StateMachine {
    pub fn run(&mut self) -> Result<(), SmError> {
        Ok(())
    }
}

/// Send an event to all sibling channels, removing any channels that are dead.
#[cfg(target_os = "illumos")]
pub(crate) fn send(
    e: Event,
    event_channels: &mut BTreeMap<String, Sender<Event>>,
) {
    event_channels.retain(|_, tx| tx.send(e.clone()).is_ok());
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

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
    fn mcast_generation_is_per_session() {
        let a = ExchangeSession::default();
        let b = ExchangeSession::default();
        let before = a.mcast_generation();
        a.bump_mcast_generation();
        assert_ne!(a.mcast_generation(), before);
        assert_eq!(b.mcast_generation(), before);
    }
}
