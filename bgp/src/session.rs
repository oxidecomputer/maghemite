// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use crate::policy::ImportExportPolicy;
use crate::{
    clock::SessionClock,
    clock::TimerConfig,
    config::PeerConfig,
    connection::{
        BgpConnection, BgpConnector, ConnectionDirection, ConnectionId,
    },
    error::{Error, ExpectationMismatch},
    fanout::{Egress, Fanout4, Fanout6},
    log::{collision_log, session_log, session_log_lite},
    messages::{
        AddPathElement, Afi, BgpNexthop, Capability, Community, ErrorCode,
        ErrorSubcode, Message, MessageKind, MessageParseError, MpReachNlri,
        MpUnreachNlri, NotificationMessage, OpenMessage, PathAttributeValue,
        RouteRefreshMessage, Safi, UpdateMessage,
    },
    policy::{CheckerResult, ShaperResult, shape_outgoing_update},
    recv_event_loop, recv_event_return,
    router::{Router, RouterInstanceId},
    unnumbered::{UnnumberedError, UnnumberedManager},
};
use mg_api_types::bgp::config::{
    BgpPeerParameters, DynamicTimerInfo, Ipv4UnicastConfig, Ipv6UnicastConfig,
    JitterRange, PeerCounters, PeerInfo, PeerTimers, StaticTimerInfo,
};
pub(crate) use mg_api_types::bgp::peer::PeerId;
use mg_api_types::bgp::policy::{ImportExportPolicy4, ImportExportPolicy6};
pub(crate) use mg_api_types::bgp::session::{
    FsmEventCategory, FsmEventRecord, FsmStateKind, MessageHistory,
};
pub use mg_api_types::rdb::DEFAULT_RIB_PRIORITY_BGP;
use mg_api_types::rdb::path::BgpPathProperties;
use mg_api_types::rdb::rib::AddressFamily;
use mg_api_types_versions::{v1, v4, v11};
use mg_common::{IpNetExt, lock, read_lock, write_lock};
use num_enum::{IntoPrimitive, TryFromPrimitive};
use oxnet::{IPV4_NET_WIDTH_MAX, IPV6_NET_WIDTH_MAX, IpNet, Ipv4Net, Ipv6Net};
pub use rdb::DEFAULT_ROUTE_PRIORITY;
use rdb::{Asn, Db, RibPrefix};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use slog::Logger;
use slog_error_chain::InlineErrorChain;
use std::{
    cmp::Ordering::{Equal, Greater, Less},
    collections::{BTreeSet, VecDeque},
    fmt::{self, Display, Formatter},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU16,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU8, AtomicU64, Ordering},
        mpsc::{Receiver, Sender},
    },
    time::{Duration, Instant},
};

const UNIT_SESSION_RUNNER: &str = "session_runner";

/// The runtime state of an address-family for a given peer.
/// This is instantiated after capability negotiation has completed.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
)]
pub enum AfiSafiState {
    /// Not configured for this session. We did not advertise this capability
    /// in our OPEN message, so the peer's support is irrelevant.
    #[default]
    Unconfigured,

    /// We advertised this capability but the peer did not. Routes for this
    /// AFI/SAFI will be ignored.
    Advertised,

    /// Successfully negotiated with peer. Routes for this AFI/SAFI will be
    /// processed.
    Negotiated,
}

impl AfiSafiState {
    pub fn negotiated(&self) -> bool {
        matches!(self, Self::Negotiated)
    }
}

impl Display for AfiSafiState {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unconfigured => write!(f, "Unconfigured"),
            Self::Advertised => write!(f, "Advertised"),
            Self::Negotiated => write!(f, "Negotiated"),
        }
    }
}

/// This wraps a BgpConnection with runtime state learned from the peer's Open
/// message. This encodes all the dynamic (but non-timer related) information
/// for a given connection into the type system (rather than wrapping each
/// individual item in an Option hanging off the SessionRunner). "Later" FSM
/// states and (various helper methods specific to those states) expect a
/// PeerConnection rather than a BgpConnection, because those are states we
/// enter after a BgpConnection has already received (and accepted) an Open.
#[derive(Debug)]
pub struct PeerConnection<Cnx: BgpConnection> {
    /// The BgpConnection to the peer itself (TCP or Channel)
    pub conn: Arc<Cnx>,
    /// The actual BGP-ID (Router-ID) learned from the peer (runtime state)
    pub id: u32,
    /// The actual ASN learned from the peer (runtime state)
    pub asn: u32,
    /// The actual capabilities received from the peer (runtime state)
    pub caps: BTreeSet<Capability>,
    /// This peer's AFI/SAFI state for IPv4 Unicast
    pub ipv4_unicast: AfiSafiState,
    /// This peer's AFI/SAFI state for IPv6 Unicast
    pub ipv6_unicast: AfiSafiState,
}

impl<Cnx: BgpConnection> Clone for PeerConnection<Cnx> {
    fn clone(&self) -> Self {
        PeerConnection {
            conn: Arc::clone(&self.conn),
            id: self.id,
            asn: self.asn,
            caps: self.caps.clone(),
            ipv4_unicast: self.ipv4_unicast,
            ipv6_unicast: self.ipv6_unicast,
        }
    }
}

/// This wraps a pair of BgpConnections that have been identified as being a
/// Connection Collision. This condition is detected in either OpenConfirm or
/// OpenSent FSM states, and these invariants indicate which state the FSM was
/// in when the collision was detected.
pub enum CollisionPair<Cnx: BgpConnection> {
    OpenConfirm(PeerConnection<Cnx>, Arc<Cnx>),
    OpenSent(Arc<Cnx>, Arc<Cnx>),
}

/// This is a helper enum to classify what connection an FsmEvent is tied to
/// during a Connection Collision. This was created to work in conjuction with
/// collision_conn_kind() to make life easier when choosing between one of 2
/// active connections (`new`/`exist` handled by the current FSM state), an
/// unexpected connection (in the registry but not being actively handled by the
/// current FSM state), and an unknown connection (not in the registry),
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CollisionConnectionKind<Cnx: BgpConnection> {
    New,
    Exist,
    Unexpected(Arc<Cnx>),
    Missing,
}

/// The comparison criteria by which a CollisionResolution was decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CollisionResolutionCriteria {
    /// CollisionResolution was decided by BGP-ID (RFC 4271 §6.8)
    HighestBgpId,
    /// CollisionResolution was decided by ASN (RFC 6286 §2.3)
    HighestAsn,
}

impl Display for CollisionResolutionCriteria {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::HighestBgpId => "highest BGP-ID",
            Self::HighestAsn => "highest ASN",
        })
    }
}

/// Result of collision resolution indicating which connection won per
/// [RFC 4271 §6.8].
///
/// The procedure initially follows [RFC 4271 §6.8] and falls back to
/// [RFC 6286 §2.3] if both peers have the same BGP-ID.
///
/// [RFC 4271 §6.8]: https://datatracker.ietf.org/doc/html/rfc4271#section-6.8
/// [RFC 6286 §2.3]: https://datatracker.ietf.org/doc/html/rfc6286#section-2.3
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CollisionResolution {
    /// The "existing" connection wins
    ExistWins(CollisionResolutionCriteria),
    /// The "new" connection wins
    NewWins(CollisionResolutionCriteria),
}

impl Display for CollisionResolution {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExistWins(criteria) => {
                write!(f, "existing connection wins ({criteria})")
            }
            Self::NewWins(criteria) => {
                write!(f, "new connection wins ({criteria})")
            }
        }
    }
}

/// Pure function to determine which connection wins in a collision.
/// The first comparison is by BGP-ID per RFC 4271 Section 6.8:
/// ```text
///    1) The BGP Identifier of the local system is compared to the BGP
///       Identifier of the remote system (as specified in the OPEN
///       message).  Comparing BGP Identifiers is done by converting them
///       to host byte order and treating them as 4-octet unsigned
///       integers.
///
///    2) If the value of the local BGP Identifier is less than the
///       remote one, the local system closes the BGP connection that
///       already exists (the one that is already in the OpenConfirm
///       state), and accepts the BGP connection initiated by the remote
///       system.
///
///    3) Otherwise, the local system closes the newly created BGP
///       connection (the one associated with the newly received OPEN
///       message), and continues to use the existing one (the one that
///       is already in the OpenConfirm state).
///
///       Unless allowed via configuration, a connection collision with an
///       existing BGP connection that is in the Established state causes
///       closing of the newly created connection.
///
///       Note that a connection collision cannot be detected with connections
///       that are in Idle, Connect, or Active states.
///
///       Closing the BGP connection (that results from the collision
///       resolution procedure) is accomplished by sending the NOTIFICATION
///       message with the Error Code Cease.
/// ```
///
/// If the BGP-IDs match (eBGP w/ AS-wide BGP-IDs), then a second comparison of
/// ASNs is performed per RFC 6286 Section 2.3:
/// ```text
///       For a BGP speaker that supports the AS-wide Unique BGP Identifier,
///       the procedures for connection collision resolution are extended as
///       follows to deal with the case in which the two BGP speakers share the
///       same BGP Identifier (thus, it is only applicable to an external
///       peer):
///
///          If the BGP Identifiers of the peers involved in the connection
///          collision are identical, then the connection initiated by the BGP
///          speaker with the larger AS number is preserved.
///
///       This extension covers cases in which the 4-octet AS numbers are
///       involved [RFC4893].
/// ```
///
/// # Arguments
/// * `exist_direction` - direction of the existing connection ({In,Out}bound)
/// * `local_bgp_id`  - Our BGP Identifier
/// * `remote_bgp_id` - Peer's BGP Identifier
/// * `local_asn`  - Our ASN
/// * `remote_asn` - Peer's ASN
///
/// # Returns
/// `CollisionResolution` indicating whether exist or new connection wins, and
/// the criteria by which the decision was made (BGP-ID or ASN)
pub fn collision_resolution(
    exist_direction: ConnectionDirection,
    local_bgp_id: u32,
    remote_bgp_id: u32,
    local_asn: u32,
    remote_asn: u32,
) -> CollisionResolution {
    let (local, remote, criteria) = if local_bgp_id != remote_bgp_id {
        (
            local_bgp_id,
            remote_bgp_id,
            CollisionResolutionCriteria::HighestBgpId,
        )
    } else {
        // RFC 6286: matching BGP-IDs fall back to ASN comparison.
        (
            local_asn,
            remote_asn,
            CollisionResolutionCriteria::HighestAsn,
        )
    };

    // Preserve the connection initiated by the winning speaker.
    let winning_direction = match local.cmp(&remote) {
        Less => ConnectionDirection::Inbound,
        Greater => ConnectionDirection::Outbound,
        // Matching BGP-ID and ASN is rejected during OPEN validation, but we'll
        // cover our bases and make a deliberate (albeit arbitrary) choice.
        Equal => ConnectionDirection::Outbound,
    };

    if exist_direction == winning_direction {
        CollisionResolution::ExistWins(criteria)
    } else {
        CollisionResolution::NewWins(criteria)
    }
}

/// Pure function to select the next-hop to be used for NLRI of this AFI/SAFI
fn select_nexthop(
    nlri_afi: Afi,
    local_ip: IpAddr,
    configured_nexthop: Option<IpAddr>,
    caps: &BTreeSet<Capability>,
) -> Result<BgpNexthop, Error> {
    // Canonicalize the local_ip to handle IPv4-mapped IPv6 addresses
    let local_ip = local_ip.to_canonical();

    // If next-hop is configured, use it (with validation)
    if let Some(nexthop) = configured_nexthop {
        return match (nlri_afi, nexthop) {
            (Afi::Ipv4, IpAddr::V4(ipv4)) => Ok(BgpNexthop::Ipv4(ipv4)),
            (Afi::Ipv6, IpAddr::V6(ipv6)) => Ok(BgpNexthop::Ipv6Single(ipv6)),
            (Afi::Ipv4, IpAddr::V6(ipv6)) => v4_over_v6_nexthop(caps, ipv6),
            (Afi::Ipv6, IpAddr::V4(ipv4)) => v6_over_v4_nexthop(caps, ipv4),
        };
    }

    // Otherwise use the local IP of the TCP connection as the next-hop
    match (nlri_afi, local_ip) {
        (Afi::Ipv4, IpAddr::V4(ipv4)) => Ok(BgpNexthop::Ipv4(ipv4)),
        (Afi::Ipv6, IpAddr::V6(ipv6)) => Ok(BgpNexthop::Ipv6Single(ipv6)),
        (Afi::Ipv4, IpAddr::V6(ipv6)) => v4_over_v6_nexthop(caps, ipv6),
        (Afi::Ipv6, IpAddr::V4(ipv4)) => v6_over_v4_nexthop(caps, ipv4),
    }
}

/// Derive the nexthop interface binding for unnumbered sessions.
///
/// For unnumbered sessions (PeerId::Interface) with link-local nexthops,
/// returns the interface name. This binds the nexthop to the specific
/// interface for mg-lower resolution.
///
/// For numbered sessions or non-link-local nexthops, returns None.
fn derive_nexthop_interface(
    peer_id: &PeerId,
    nexthop: IpAddr,
) -> Option<String> {
    match (peer_id, nexthop) {
        (PeerId::Interface(iface), IpAddr::V6(nh6))
            if nh6.is_unicast_link_local() =>
        {
            Some(iface.clone())
        }
        _ => None,
    }
}

/// Why an outbound connection target could not be resolved for an attempt.
/// These are all retryable, per-attempt conditions.
#[derive(Debug, thiserror::Error)]
enum ResolveTargetError {
    #[error("no unnumbered manager configured")]
    NoUnnumberedManager,
    #[error("no NDP neighbor discovered yet")]
    NoNeighbor,
    #[error(transparent)]
    Unnumbered(#[from] UnnumberedError),
}

pub fn v4_over_v6_nexthop(
    caps: &BTreeSet<Capability>,
    nexthop: Ipv6Addr,
) -> Result<BgpNexthop, Error> {
    let v4_over_v6 = caps.iter().any(|x| x.extended_nh_v4_over_v6());
    if v4_over_v6 {
        Ok(BgpNexthop::Ipv6Single(nexthop))
    } else {
        Err(Error::InvalidAddress(format!(
            "Ipv6 nexthop {nexthop} without extended NH v4 over v6 negotiated"
        )))
    }
}

pub fn v6_over_v4_nexthop(
    caps: &BTreeSet<Capability>,
    nexthop: Ipv4Addr,
) -> Result<BgpNexthop, Error> {
    let v6_over_v4 = caps.iter().any(|x| x.extended_nh_v6_over_v4());
    if v6_over_v4 {
        Ok(BgpNexthop::Ipv4(nexthop))
    } else {
        Err(Error::InvalidAddress(format!(
            "Ipv4 nexthop {nexthop} without extended NH v6 over v4 negotiated"
        )))
    }
}

/// The states a BGP finite state machine may be at any given time. Many
/// of these states carry a connection by value. This is the same connection
/// that moves from state to state as transitions are made. Transitions from
/// states with a connection to states without a connection drop the
/// connection.
pub enum FsmState<Cnx: BgpConnection> {
    /// Initial state. Refuse all incoming BGP connections. No resources
    /// allocated to peer.
    ///
    /// Basic Transitions:
    /// - ManualStart | AutomaticStart -> Connect
    /// - PassiveManualStart | PassiveAutomaticStart -> Active
    Idle,

    /// Waiting for the TCP connection to be completed.
    ///
    /// Basic Transitions:
    /// - ManualStop -> Idle
    /// - ConnectRetryTimerExpire -> Connect
    /// - DelayOpenTimerExpire -> OpenSent
    /// - TcpConnectionConfirmed -> OpenSent (unless delay_open = true)
    /// - BgpOpen -> OpenConfirm (only during delay_open interval)
    Connect,

    /// Trying to acquire peer by listening for and accepting a TCP connection.
    Active,

    /// Waiting for open message from peer.
    OpenSent(Arc<Cnx>),

    /// Waiting for keepalive or notification from peer.
    OpenConfirm(PeerConnection<Cnx>),

    /// Waiting for Open from incoming connection to perform Collision Resolution.
    ConnectionCollision(CollisionPair<Cnx>),

    /// Sync up with peers.
    SessionSetup(PeerConnection<Cnx>),

    /// Able to exchange update, notification and keepalive messages with peers.
    Established(PeerConnection<Cnx>),
}

impl<Cnx: BgpConnection> FsmState<Cnx> {
    fn kind(&self) -> FsmStateKind {
        fsm_state_kind_of(self)
    }
}

impl<Cnx: BgpConnection> Display for FsmState<Cnx> {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "{}", self.kind())
    }
}

/// Convert an FSM state (which carries a generic connection) into the
/// connection-free `FsmStateKind`. Free fn because the generic bound on
/// `BgpConnection` (a trait local to this crate) prevents this from living
/// alongside `FsmStateKind` in `bgp-types-versions`.
pub fn fsm_state_kind_of<Cnx: BgpConnection>(
    s: &FsmState<Cnx>,
) -> FsmStateKind {
    match s {
        FsmState::Idle => FsmStateKind::Idle,
        FsmState::Connect => FsmStateKind::Connect,
        FsmState::Active => FsmStateKind::Active,
        FsmState::OpenSent(_) => FsmStateKind::OpenSent,
        FsmState::OpenConfirm(_) => FsmStateKind::OpenConfirm,
        FsmState::ConnectionCollision(_) => FsmStateKind::ConnectionCollision,
        FsmState::SessionSetup(_) => FsmStateKind::SessionSetup,
        FsmState::Established(_) => FsmStateKind::Established,
    }
}

/// IPv4 route update
#[derive(Clone, Debug)]
pub enum RouteUpdate4 {
    Announce(Vec<Ipv4Net>),
    Withdraw(Vec<Ipv4Net>),
}

/// IPv6 route update
#[derive(Clone, Debug)]
pub enum RouteUpdate6 {
    Announce(Vec<Ipv6Net>),
    Withdraw(Vec<Ipv6Net>),
}

/// Route update for a specific address family.
///
/// RFC 7606 requires that UPDATE messages not mix reachable and unreachable
/// NLRI. The inner `RouteUpdate4`/`RouteUpdate6` types enforce this by only
/// allowing either an announcement OR a withdrawal, never both.
#[derive(Clone, Debug)]
pub enum RouteUpdate {
    V4(RouteUpdate4),
    V6(RouteUpdate6),
}

impl RouteUpdate {
    pub fn is_empty(&self) -> bool {
        match self {
            RouteUpdate::V4(RouteUpdate4::Announce(nlri)) => nlri.is_empty(),
            RouteUpdate::V4(RouteUpdate4::Withdraw(withdrawn)) => {
                withdrawn.is_empty()
            }
            RouteUpdate::V6(RouteUpdate6::Announce(nlri)) => nlri.is_empty(),
            RouteUpdate::V6(RouteUpdate6::Withdraw(withdrawn)) => {
                withdrawn.is_empty()
            }
        }
    }

    pub fn afi(&self) -> Afi {
        match self {
            RouteUpdate::V4(_) => Afi::Ipv4,
            RouteUpdate::V6(_) => Afi::Ipv6,
        }
    }

    pub fn nlri_count(&self) -> usize {
        match self {
            RouteUpdate::V4(RouteUpdate4::Announce(nlri)) => nlri.len(),
            RouteUpdate::V4(RouteUpdate4::Withdraw(_)) => 0,
            RouteUpdate::V6(RouteUpdate6::Announce(nlri)) => nlri.len(),
            RouteUpdate::V6(RouteUpdate6::Withdraw(_)) => 0,
        }
    }

    pub fn withdrawn_count(&self) -> usize {
        match self {
            RouteUpdate::V4(RouteUpdate4::Announce(_)) => 0,
            RouteUpdate::V4(RouteUpdate4::Withdraw(withdrawn)) => {
                withdrawn.len()
            }
            RouteUpdate::V6(RouteUpdate6::Announce(_)) => 0,
            RouteUpdate::V6(RouteUpdate6::Withdraw(withdrawn)) => {
                withdrawn.len()
            }
        }
    }

    pub fn is_announcement(&self) -> bool {
        matches!(
            self,
            RouteUpdate::V4(RouteUpdate4::Announce(_))
                | RouteUpdate::V6(RouteUpdate6::Announce(_))
        )
    }

    pub fn is_withdrawal(&self) -> bool {
        matches!(
            self,
            RouteUpdate::V4(RouteUpdate4::Withdraw(_))
                | RouteUpdate::V6(RouteUpdate6::Withdraw(_))
        )
    }
}

impl Display for RouteUpdate {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            RouteUpdate::V4(RouteUpdate4::Announce(nlri)) => {
                write!(f, "ipv4 announce {} prefixes", nlri.len())
            }
            RouteUpdate::V4(RouteUpdate4::Withdraw(withdrawn)) => {
                write!(f, "ipv4 withdraw {} prefixes", withdrawn.len())
            }
            RouteUpdate::V6(RouteUpdate6::Announce(nlri)) => {
                write!(f, "ipv6 announce {} prefixes", nlri.len())
            }
            RouteUpdate::V6(RouteUpdate6::Withdraw(withdrawn)) => {
                write!(f, "ipv6 withdraw {} prefixes", withdrawn.len())
            }
        }
    }
}

#[derive(Clone, Debug)]
pub enum AdminEvent {
    /// Announce/withdraw routes for a specific address family.
    /// The session layer will build the appropriate UPDATE message.
    Announce(RouteUpdate),

    // The shaper for the router has changed. Event contains previous checker.
    // Current shaper is available in the router policy object.
    ShaperChanged(Option<rhai::AST>),

    /// Fires when an export policy has changed.
    /// Contains the previous policy for determining routes to re-advertise.
    ExportPolicyChanged(ImportExportPolicy),

    // The checker for the router has changed. Event contains previous checker.
    // Current checker is available in the router policy object.
    CheckerChanged(Option<rhai::AST>),

    // Indicates the peer session should be reset.
    Reset,

    /// Local system administrator manually starts the peer connection.
    ManualStart,

    /// Local system administrator manually stops the peer connection
    // XXX: We have handlers for this, but no senders. This is likely how
    // `neighbor shutdown` will be implemented.
    ManualStop,

    /// Fires when we need to ask the peer for a route refresh.
    SendRouteRefresh(Afi),

    /// Fires when we need to re-send our routes to the peer.
    ReAdvertiseRoutes(Afi),
}

impl AdminEvent {
    fn title(&self) -> &'static str {
        match self {
            AdminEvent::Announce(_) => "announce routes",
            AdminEvent::ShaperChanged(_) => "shaper changed",
            AdminEvent::CheckerChanged(_) => "checker changed",
            AdminEvent::ExportPolicyChanged(p) => match p {
                ImportExportPolicy::V4(_) => "ipv4 export policy changed",
                ImportExportPolicy::V6(_) => "ipv6 export policy changed",
            },
            AdminEvent::Reset => "reset",
            AdminEvent::ManualStart => "manual start",
            AdminEvent::ManualStop => "manual stop",
            AdminEvent::SendRouteRefresh(af) => match af {
                Afi::Ipv4 => "route refresh needed (ipv4 unicast)",
                Afi::Ipv6 => "route refresh needed (ipv6 unicast)",
            },
            AdminEvent::ReAdvertiseRoutes(af) => match af {
                Afi::Ipv4 => "re-advertise routes (ipv4 unicast)",
                Afi::Ipv6 => "re-advertise routes (ipv6 unicast)",
            },
        }
    }
}

/// This is a shorthand enum used to represent the different reasons to stop a
/// BgpConnection and/or return to FsmState::Idle. This goes hand in hand with
/// the stop() method to clean up state based on the reason for stopping, as
/// there are consistent patterns in what actions need to be taken when a given
/// "reason" occurs.
pub enum StopReason {
    Reset,
    Shutdown,
    FsmError,
    /// OPEN rejection was already notified and cleaned up by handle_open().
    /// Account for the retry and stop its timer without another notification.
    UnacceptableOpen,
    HoldTimeExpired,
    ConnectionRejected,
    CollisionResolution,
    IoError,
    /// A parse error occurred that requires session reset with specific
    /// error codes (per RFC 7606). This is used when the connection layer
    /// reports a `ParseErrorAction::SessionReset`.
    ParseError {
        error_code: ErrorCode,
        error_subcode: ErrorSubcode,
    },
    NotificationReceived,
}

/// FsmEvents pertaining to a specific Connection
#[derive(Debug)]
pub enum ConnectionEvent {
    /// A new message from the peer has been received.
    Message { msg: Message, conn_id: ConnectionId },

    /// Fires when the connection's hold timer expires.
    HoldTimerExpires(ConnectionId),

    /// Fires when the connection's keepalive timer expires.
    KeepaliveTimerExpires(ConnectionId),

    /// Fires when the connection's delay open timer expires.
    DelayOpenTimerExpires(ConnectionId),

    /// Fatal message parse error.
    /// Connection layer has logged the error and sends this event for
    /// fatal errors. All ParseError events are fatal - session should send
    /// NOTIFICATION and reset.
    /// Note: If we decide to implement RFC 4760 "AFI/SAFI disable" error
    ///       handling, we likely would just update our response to this.
    ParseError {
        conn_id: ConnectionId,
        error: MessageParseError,
    },

    /// Fires when the recv loop exits due to IO error (connection closed,
    /// timeout, etc.) This signals that the underlying TCP connection
    /// has failed and the SessionRunner should handle the connection loss
    /// appropriately. The specific error is logged at the connection layer.
    TcpConnectionFails(ConnectionId),
}

impl ConnectionEvent {
    fn title(&self) -> &'static str {
        match self {
            ConnectionEvent::Message { msg, .. } => msg.title(),
            ConnectionEvent::HoldTimerExpires(_) => "hold timer expires",
            ConnectionEvent::KeepaliveTimerExpires(_) => {
                "keepalive timer expires"
            }
            ConnectionEvent::DelayOpenTimerExpires(_) => {
                "delay open timer expires"
            }
            ConnectionEvent::ParseError { .. } => "parse error",
            ConnectionEvent::TcpConnectionFails(_) => "tcp connection fails",
        }
    }
}

/// Session-level events that persist across connections
#[derive(Debug)]
pub enum SessionEvent<Cnx: BgpConnection> {
    /// Fires when the session's connect retry timer expires.
    ConnectRetryTimerExpires,

    /// Fires when the session's idle hold timer expires.
    IdleHoldTimerExpires,

    /// Fires when an inbound connection has completed.
    /// The remote peer initiated a TCP connection with a TCP SYN, we confirmed
    /// the connection with a TCP SYN-ACK, and the remote peer has `acked` the
    /// connection with the final TCP ACK.
    /// i.e.
    /// The peer has `acked` the connection they initiated.
    TcpConnectionAcked(Cnx),

    /// Fires when an outbound connection has completed.
    /// The local system initiated a TCP connection with a TCP SYN, and the
    /// remote peer has `confirmed` it with a TCP SYN-ACK.
    /// i.e.
    /// The peer has `confirmed` the connection we initiated.
    TcpConnectionConfirmed(Cnx),
}

impl<Cnx: BgpConnection> SessionEvent<Cnx> {
    fn title(&self) -> &'static str {
        match self {
            SessionEvent::ConnectRetryTimerExpires => {
                "connect retry timer expires"
            }
            SessionEvent::IdleHoldTimerExpires => "idle hold timer expires",
            SessionEvent::TcpConnectionAcked(_) => "tcp connection acked",
            SessionEvent::TcpConnectionConfirmed(_) => {
                "tcp connection confirmed"
            }
        }
    }
}

/// These are the events that drive state transitions in the BGP peer state
/// machine. They are subdivided into event categories
#[derive(Debug)]
pub enum FsmEvent<Cnx: BgpConnection> {
    /// Events triggered by an Administrative action
    Admin(AdminEvent),

    /// Events specific to a single Connection.
    Connection(ConnectionEvent),

    /// Session-level events that persist across connections
    Session(SessionEvent<Cnx>),
}

impl<Cnx: BgpConnection> FsmEvent<Cnx> {
    pub fn title(&self) -> &str {
        match self {
            Self::Admin(admin_event) => admin_event.title(),
            Self::Connection(connection_event) => connection_event.title(),
            Self::Session(session_event) => session_event.title(),
        }
    }
}

/// FSM Events specified in RFC 4271 which we either don't implement or whose
/// implementations are carried out through other means.
#[allow(dead_code)]
#[derive(Debug)]
pub enum UnusedEvent {
    /// Local system administrator manually starts the peer connection, but has
    /// [`Session::passive_tcp_establishment`] enabled which indicates that the
    /// peer will listen prior to establishing the connection. Functionality is
    /// implemented via ManualStart when passive_tcp_establishment is enabled
    PassiveManualStart,

    /// Local system automatically starts the BGP connection
    AutomaticStart,

    /// Local system automatically starts the BGP connection with the
    /// [`Session::passive_tcp_establishment`] enable which indicates that the
    /// peer will listen prior to establishing a connection.
    PassiveAutomaticStart,

    /// Local system automatically starts the BGP peer connection with peer
    /// oscillation damping enabled.
    DampedAutomaticStart,

    /// Local system automatically starts the BGP peer connection with peer
    /// oscillation and damping enabled and passive tcp establishment enabled.
    PassiveDampedAutomaticStart,

    /// Local system automatically stops connection.
    AutomaticStop,

    /// Fires when the [`Session::delay_open_timer`] expires.
    DelayOpenTimerExpires,

    /// Fires when a valid BGP open message has been received.
    /// Implemented via Message::Open
    BgpOpen,

    /// Fires when a valid BGP open message has been received when
    /// [`Session::delay_open`] is set.
    DelayedBgpOpen,

    /// Fires when an invalid BGP header has been received.
    /// Implemented via error handling in BgpConnection::recv()
    BgpHeaderErr,

    /// Fires when a BGP open message has been recieved with errors.
    /// Implemented via error handling in handle_open()
    BgpOpenMsgErr,

    /// Fires when a notification with a version error is received.
    /// Implemented via error handling of Message::Notification
    NotifyMsgVerErr,

    /// Fires when a notify message is received.
    /// Implemented via Message::Notification
    NotifyMsg,

    /// Fires when a keepalive message is received.
    /// Implemented via Message::KeepAlive
    KeepAliveMsg,

    /// Fires when an update message is received.
    /// Implemented via Message::UpdateMessage
    UpdateMsg,

    /// Fires when an invalid update message is received.
    /// Implemented via error handling of Message::UpdateMessage
    UpdateMsgErr,

    /// Fires when the local system gets a TCP connection request with a valid
    /// source/destination IP address/port.
    TcpConnectionValid,

    /// Fires when the local syste gets a TCP connection request with an invalid
    /// source/destination IP address/port.
    TcpConnectionInvalid,

    /// Fires when a connection has been detected while processing an open
    /// message. We implement Collision handling in FsmState::ConnectionCollision
    OpenCollisionDump,
}

impl UnusedEvent {
    pub fn title(&self) -> &'static str {
        match self {
            Self::AutomaticStart => "automatic start",
            Self::PassiveManualStart => "passive manual start",
            Self::PassiveAutomaticStart => "passive automatic start",
            Self::DampedAutomaticStart => "damped automatic start",
            Self::PassiveDampedAutomaticStart => {
                "passive admped automatic start"
            }
            Self::AutomaticStop => "automatic stop",
            Self::DelayOpenTimerExpires => "delay open timer expires",
            Self::TcpConnectionValid => "tcp connection valid",
            Self::TcpConnectionInvalid => "tcp connection invalid",
            Self::BgpOpen => "bgp open",
            Self::DelayedBgpOpen => "delay bgp open",
            Self::BgpHeaderErr => "bgp header err",
            Self::BgpOpenMsgErr => "bgp open message error",
            Self::OpenCollisionDump => "open collission dump",
            Self::NotifyMsgVerErr => "notify msg ver error",
            Self::NotifyMsg => "notify message",
            Self::KeepAliveMsg => "keepalive message",
            Self::UpdateMsg => "update message",
            Self::UpdateMsgErr => "update message error",
        }
    }
}

/// Information about a session.
#[derive(Debug, Deserialize, Serialize, JsonSchema, Clone)]
pub struct SessionInfo {
    /// Passively wait for the remote BGP peer to establish a TCP connection.
    pub passive_tcp_establishment: bool,
    /// Expected ASN of the remote peer (for validation). None means any remote
    /// ASN is acceptable.
    pub remote_asn: Option<u32>,
    /// Expected Router-ID of the remote peer (for validation). None means any
    /// remote BGP-ID is acceptable.
    pub remote_id: Option<u32>,
    /// Optional Source IP used for connection. None means the Source IP is
    /// derived by the system.
    pub bind_addr: Option<SocketAddr>,
    /// Minimum acceptable TTL value for incomming BGP packets.
    pub min_ttl: Option<u8>,
    /// Md5 peer authentication key
    pub md5_auth_key: Option<String>,
    /// Multi-exit discriminator. This an optional attribute that is intended to
    /// be used on external eBGP sessions to discriminate among multiple exit or
    /// entry points to the same neighboring AS. The value of this attribute is
    /// a four-octet unsigned number, called a metric. All other factors being
    /// equal, the exit point with the lower metric should be preferred.
    pub multi_exit_discriminator: Option<u32>,
    /// Communities to be attached to updates sent over this session.
    pub communities: BTreeSet<u32>,
    /// Local preference attribute added to updates if this is an iBGP session
    pub local_pref: Option<u32>,
    /// Ensure that routes received from eBGP peers have the peer's ASN as the
    /// first element in the AS path.
    pub enforce_first_as: bool,
    /// IPv4 Unicast address family configuration (None = disabled)
    pub ipv4_unicast: Option<Ipv4UnicastConfig>,
    /// IPv6 Unicast address family configuration (None = disabled)
    pub ipv6_unicast: Option<Ipv6UnicastConfig>,
    /// Vlan tag to assign to data plane routes created by this session.
    pub vlan_id: Option<u16>,
    /// Timer intervals for session and connection management
    /// How long to wait between connection attempts.
    pub connect_retry_time: Duration,
    /// Time between sending keepalive messages.
    pub keepalive_time: Duration,
    /// How long to keep a session alive between keepalive, update and/or notification messages.
    pub hold_time: Duration,
    /// Amount of time that a peer is held in the idle state.
    pub idle_hold_time: Duration,
    /// Interval to wait before sending out an open message.
    pub delay_open_time: Duration,
    /// Timer resolution for clocks (how often timers tick)
    pub resolution: Duration,
    /// Jitter range for connect_retry timer
    /// (None = disabled)
    /// RFC 4271 recommends 0.75-1.0 range to prevent synchronized behavior
    pub connect_retry_jitter: Option<JitterRange>,
    /// Jitter range for idle_hold timer
    /// (None = disabled)
    pub idle_hold_jitter: Option<JitterRange>,
    /// Enable deterministic collision resolution in Established state.
    /// When true, uses BGP-ID comparison per RFC 4271 §6.8 for collision
    /// resolution even when one connection is already in Established state.
    /// When false, Established connection always wins (timing-based resolution).
    pub deterministic_collision_resolution: bool,
}

impl SessionInfo {
    /// Create a SessionInfo from a PeerConfig with minimal defaults for policy fields.
    /// This is used when only timer configuration is available (e.g., in tests).
    pub fn from_peer_config(peer_config: &PeerConfig) -> Self {
        Self {
            passive_tcp_establishment: false,
            remote_asn: None,
            remote_id: None,
            bind_addr: None,
            min_ttl: None,
            md5_auth_key: None,
            multi_exit_discriminator: None,
            communities: BTreeSet::new(),
            local_pref: None,
            enforce_first_as: false,
            ipv4_unicast: Some(Ipv4UnicastConfig {
                nexthop: None,
                import_policy: ImportExportPolicy4::default(),
                export_policy: ImportExportPolicy4::default(),
            }),
            ipv6_unicast: None,
            vlan_id: None,
            connect_retry_time: Duration::from_secs(peer_config.connect_retry),
            keepalive_time: Duration::from_secs(peer_config.keepalive),
            hold_time: Duration::from_secs(peer_config.hold_time),
            idle_hold_time: Duration::from_secs(peer_config.idle_hold_time),
            delay_open_time: Duration::from_secs(peer_config.delay_open),
            resolution: Duration::from_millis(peer_config.resolution),
            idle_hold_jitter: Some(JitterRange {
                min: 0.75,
                max: 1.0,
            }),
            connect_retry_jitter: None,
            deterministic_collision_resolution: false,
        }
    }
}

impl From<&BgpPeerParameters> for SessionInfo {
    fn from(value: &BgpPeerParameters) -> Self {
        // Destructure exists as a compile barrier: adding a
        // BgpPeerParameters field will fail to bind here, forcing a
        // deliberate decision about how (or whether) to thread it
        // through to runtime SessionInfo.
        let BgpPeerParameters {
            hold_time,
            idle_hold_time,
            delay_open,
            connect_retry,
            keepalive,
            resolution,
            passive,
            remote_asn,
            min_ttl,
            md5_auth_key,
            multi_exit_discriminator,
            communities,
            local_pref,
            enforce_first_as,
            vlan_id,
            ipv4_unicast,
            ipv6_unicast,
            deterministic_collision_resolution,
            idle_hold_jitter,
            connect_retry_jitter,
            src_addr,
            src_port,
        } = value.clone();

        SessionInfo {
            passive_tcp_establishment: passive,
            remote_asn,
            min_ttl,
            md5_auth_key,
            multi_exit_discriminator,
            communities: communities.into_iter().collect(),
            local_pref,
            enforce_first_as,
            vlan_id,
            remote_id: None,
            bind_addr: src_addr
                .map(|addr| SocketAddr::new(addr, src_port.unwrap_or(0))),
            connect_retry_time: Duration::from_secs(connect_retry),
            keepalive_time: Duration::from_secs(keepalive),
            hold_time: Duration::from_secs(hold_time),
            idle_hold_time: Duration::from_secs(idle_hold_time),
            delay_open_time: Duration::from_secs(delay_open),
            resolution: Duration::from_millis(resolution),
            idle_hold_jitter,
            connect_retry_jitter,
            deterministic_collision_resolution,
            ipv4_unicast,
            ipv6_unicast,
        }
    }
}

impl From<&v1::bgp::config::BgpPeerParameters> for SessionInfo {
    fn from(value: &v1::bgp::config::BgpPeerParameters) -> Self {
        // v1 is schema-stabilized; new schema fields cannot land here.
        // If this destructure stops compiling, either the addition is
        // a runtime-only field (#[serde(skip)] / #[schemars(skip)] —
        // add it to the destructure with `_:`) or the v1 contract has
        // been violated upstream.
        let v1::bgp::config::BgpPeerParameters {
            hold_time,
            idle_hold_time,
            delay_open,
            connect_retry,
            keepalive,
            resolution,
            passive,
            remote_asn,
            min_ttl,
            md5_auth_key,
            multi_exit_discriminator,
            communities,
            local_pref,
            enforce_first_as,
            allow_import,
            allow_export,
            vlan_id,
        } = value.clone();

        SessionInfo {
            passive_tcp_establishment: passive,
            remote_asn,
            min_ttl,
            md5_auth_key,
            multi_exit_discriminator,
            communities: communities.into_iter().collect(),
            local_pref,
            enforce_first_as,
            vlan_id,
            remote_id: None,
            bind_addr: None,
            connect_retry_time: Duration::from_secs(connect_retry),
            keepalive_time: Duration::from_secs(keepalive),
            hold_time: Duration::from_secs(hold_time),
            idle_hold_time: Duration::from_secs(idle_hold_time),
            delay_open_time: Duration::from_secs(delay_open),
            resolution: Duration::from_millis(resolution),
            idle_hold_jitter: None,
            connect_retry_jitter: Some(JitterRange {
                min: 0.75,
                max: 1.0,
            }),
            deterministic_collision_resolution: false,
            ipv4_unicast: Some(Ipv4UnicastConfig {
                nexthop: None,
                import_policy: ImportExportPolicy4::from(
                    v11::bgp::policy::ImportExportPolicy4::from(
                        v4::bgp::policy::ImportExportPolicy4::from(
                            allow_import,
                        ),
                    ),
                ),
                export_policy: ImportExportPolicy4::from(
                    v11::bgp::policy::ImportExportPolicy4::from(
                        v4::bgp::policy::ImportExportPolicy4::from(
                            allow_export,
                        ),
                    ),
                ),
            }),
            ipv6_unicast: None,
        }
    }
}

/// Information about a neighbor (peer).
#[derive(Debug, Clone)]
pub struct NeighborInfo {
    pub name: Arc<Mutex<String>>,
    pub peer_group: String,
    pub peer: PeerId,
    pub port: NonZeroU16,
}

pub const MAX_FSM_HISTORY_ALL: usize = 1024;
pub const MAX_FSM_HISTORY_MAJOR: usize = 1024;

/// Dual-buffer FSM event history for comprehensive and strategic visibility
///
/// The 'all' buffer records every FSM event including high-frequency timer events,
/// useful for detailed debugging of recent behavior. The 'major' buffer records only
/// significant events (state transitions, admin commands, new connections) that
/// provide long-term strategic visibility into session lifecycle.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FsmEventHistory {
    /// All FSM events (high frequency, includes all timers)
    pub all: VecDeque<FsmEventRecord>,

    /// Major events only (state transitions, admin, new connections)
    pub major: VecDeque<FsmEventRecord>,
}

impl FsmEventHistory {
    pub fn new() -> Self {
        Self {
            all: VecDeque::with_capacity(MAX_FSM_HISTORY_ALL),
            major: VecDeque::with_capacity(MAX_FSM_HISTORY_MAJOR),
        }
    }

    /// Record an event in 'all' buffer (rolling FIFO)
    pub fn record_all(&mut self, event: FsmEventRecord) {
        if self.all.len() >= MAX_FSM_HISTORY_ALL {
            self.all.pop_back();
        }
        self.all.push_front(event);
    }

    /// Record an event in 'major' buffer (rolling FIFO)
    pub fn record_major(&mut self, event: FsmEventRecord) {
        if self.major.len() >= MAX_FSM_HISTORY_MAJOR {
            self.major.pop_back();
        }
        self.major.push_front(event);
    }

    /// Record in both buffers if event is major, otherwise just 'all'
    pub fn record(&mut self, event: FsmEventRecord, is_major: bool) {
        self.record_all(event.clone());
        if is_major {
            self.record_major(event);
        }
    }
}

/// Dual-buffer BGP message history, mirroring [`FsmEventHistory`].
///
/// The 'all' buffer records every message. Once a session is Established it
/// is dominated by keepalives, so the 'major' buffer records every message
/// except keepalives to retain updates, notifications and route refreshes
/// for longer.
#[derive(Debug, Clone, Default)]
pub struct MessageHistoryBuffers {
    /// Every message, including keepalives
    pub all: MessageHistory,

    /// Every message except keepalives
    pub major: MessageHistory,
}

impl MessageHistoryBuffers {
    pub fn receive(&mut self, msg: Message, connection_id: ConnectionId) {
        if !matches!(msg, Message::KeepAlive) {
            self.major.receive(msg.clone(), connection_id);
        }
        self.all.receive(msg, connection_id);
    }

    pub fn send(&mut self, msg: Message, connection_id: ConnectionId) {
        if !matches!(msg, Message::KeepAlive) {
            self.major.send(msg.clone(), connection_id);
        }
        self.all.send(msg, connection_id);
    }
}

/// Session-level counters that persist across connection changes
/// These serve as aggregate counters across all connections for the session
#[derive(Default)]
pub struct SessionCounters {
    // Connection Counters
    pub connection_retries: AtomicU64, // total number of retries
    pub active_connections_accepted: AtomicU64,
    pub active_connections_declined: AtomicU64,
    pub passive_connections_accepted: AtomicU64,
    pub passive_connections_declined: AtomicU64,

    // FSM Counters
    pub transitions_to_idle: AtomicU64,
    pub transitions_to_connect: AtomicU64,
    pub transitions_to_active: AtomicU64,
    pub transitions_to_open_sent: AtomicU64,
    pub transitions_to_open_confirm: AtomicU64,
    pub transitions_to_connection_collision: AtomicU64,
    pub transitions_to_session_setup: AtomicU64,
    pub transitions_to_established: AtomicU64,

    // FSM Timer Counters
    pub hold_timer_expirations: AtomicU64,
    pub idle_hold_timer_expirations: AtomicU64,

    // NLRI counters
    pub prefixes_advertised: AtomicU64,
    pub prefixes_imported: AtomicU64,

    // Message counters
    pub keepalives_sent: AtomicU64,
    pub keepalives_received: AtomicU64,
    pub route_refresh_sent: AtomicU64,
    pub route_refresh_received: AtomicU64,
    pub opens_sent: AtomicU64,
    pub opens_received: AtomicU64,
    pub notifications_sent: AtomicU64,
    pub notifications_received: AtomicU64,
    pub updates_sent: AtomicU64,
    pub updates_received: AtomicU64,

    // Message error counters
    pub unexpected_update_message: AtomicU64,
    pub unexpected_keepalive_message: AtomicU64,
    pub unexpected_open_message: AtomicU64,
    pub unexpected_route_refresh_message: AtomicU64,
    pub unexpected_notification_message: AtomicU64,
    pub update_nexhop_missing: AtomicU64,
    pub open_handle_failures: AtomicU64, // incremented for any rejected OPEN
    // Incremented per MP_REACH_NLRI or MP_UNREACH_NLRI attribute filtered out
    // because its address family was not negotiated, not per UPDATE.
    pub unnegotiated_address_family: AtomicU64,

    // Send failure counters
    pub notification_send_failure: AtomicU64,
    pub open_send_failure: AtomicU64,
    pub keepalive_send_failure: AtomicU64,
    pub route_refresh_send_failure: AtomicU64,
    pub update_send_failure: AtomicU64,

    // Connection failure counters
    pub tcp_connection_failure: AtomicU64,
    pub md5_auth_failures: AtomicU64,
    pub connector_panics: AtomicU64,
}

impl From<&SessionCounters> for PeerCounters {
    fn from(value: &SessionCounters) -> Self {
        Self {
            connection_retries: value
                .connection_retries
                .load(Ordering::Relaxed),
            active_connections_accepted: value
                .active_connections_accepted
                .load(Ordering::Relaxed),
            active_connections_declined: value
                .active_connections_declined
                .load(Ordering::Relaxed),
            passive_connections_accepted: value
                .passive_connections_accepted
                .load(Ordering::Relaxed),
            passive_connections_declined: value
                .passive_connections_declined
                .load(Ordering::Relaxed),
            transitions_to_idle: value
                .transitions_to_idle
                .load(Ordering::Relaxed),
            transitions_to_connect: value
                .transitions_to_connect
                .load(Ordering::Relaxed),
            transitions_to_active: value
                .transitions_to_active
                .load(Ordering::Relaxed),
            transitions_to_open_sent: value
                .transitions_to_open_sent
                .load(Ordering::Relaxed),
            transitions_to_open_confirm: value
                .transitions_to_open_confirm
                .load(Ordering::Relaxed),
            transitions_to_connection_collision: value
                .transitions_to_connection_collision
                .load(Ordering::Relaxed),
            transitions_to_session_setup: value
                .transitions_to_session_setup
                .load(Ordering::Relaxed),
            transitions_to_established: value
                .transitions_to_established
                .load(Ordering::Relaxed),
            hold_timer_expirations: value
                .hold_timer_expirations
                .load(Ordering::Relaxed),
            idle_hold_timer_expirations: value
                .idle_hold_timer_expirations
                .load(Ordering::Relaxed),
            prefixes_advertised: value
                .prefixes_advertised
                .load(Ordering::Relaxed),
            prefixes_imported: value.prefixes_imported.load(Ordering::Relaxed),
            keepalives_sent: value.keepalives_sent.load(Ordering::Relaxed),
            keepalives_received: value
                .keepalives_received
                .load(Ordering::Relaxed),
            route_refresh_sent: value
                .route_refresh_sent
                .load(Ordering::Relaxed),
            route_refresh_received: value
                .route_refresh_received
                .load(Ordering::Relaxed),
            opens_sent: value.opens_sent.load(Ordering::Relaxed),
            opens_received: value.opens_received.load(Ordering::Relaxed),
            notifications_sent: value
                .notifications_sent
                .load(Ordering::Relaxed),
            notifications_received: value
                .notifications_received
                .load(Ordering::Relaxed),
            updates_sent: value.updates_sent.load(Ordering::Relaxed),
            updates_received: value.updates_received.load(Ordering::Relaxed),
            unexpected_update_message: value
                .unexpected_update_message
                .load(Ordering::Relaxed),
            unexpected_keepalive_message: value
                .unexpected_keepalive_message
                .load(Ordering::Relaxed),
            unexpected_open_message: value
                .unexpected_open_message
                .load(Ordering::Relaxed),
            unexpected_route_refresh_message: value
                .unexpected_route_refresh_message
                .load(Ordering::Relaxed),
            unexpected_notification_message: value
                .unexpected_notification_message
                .load(Ordering::Relaxed),
            update_nexhop_missing: value
                .update_nexhop_missing
                .load(Ordering::Relaxed),
            open_handle_failures: value
                .open_handle_failures
                .load(Ordering::Relaxed),
            unnegotiated_address_family: value
                .unnegotiated_address_family
                .load(Ordering::Relaxed),
            notification_send_failure: value
                .notification_send_failure
                .load(Ordering::Relaxed),
            open_send_failure: value.open_send_failure.load(Ordering::Relaxed),
            keepalive_send_failure: value
                .keepalive_send_failure
                .load(Ordering::Relaxed),
            route_refresh_send_failure: value
                .route_refresh_send_failure
                .load(Ordering::Relaxed),
            update_send_failure: value
                .update_send_failure
                .load(Ordering::Relaxed),
            tcp_connection_failure: value
                .tcp_connection_failure
                .load(Ordering::Relaxed),
            md5_auth_failures: value.md5_auth_failures.load(Ordering::Relaxed),
            connector_panics: value.connector_panics.load(Ordering::Relaxed),
        }
    }
}

pub enum ShaperApplication {
    Current,
    Difference(Option<rhai::AST>),
}

/// This is used to represent a BgpConnection based on what progress it's made
/// through the FSM.
#[derive(Debug)]
pub enum ConnectionKind<Cnx: BgpConnection> {
    /// This represents a connection in the "early" FSM states where we haven't
    /// yet learned details about the BGP peer (via Open message).
    /// i.e.
    /// OpenSent or earlier.
    Partial(Arc<Cnx>),
    /// This represents a connection in the "late" FSM states where we know
    /// details details about the BGP peer (via Open message).
    /// i.e.
    /// OpenConfirm or later.
    Full(PeerConnection<Cnx>),
}

impl<Cnx: BgpConnection> Clone for ConnectionKind<Cnx> {
    fn clone(&self) -> Self {
        match self {
            ConnectionKind::Partial(arc) => {
                ConnectionKind::Partial(Arc::clone(arc))
            }
            ConnectionKind::Full(pc) => ConnectionKind::Full(pc.clone()),
        }
    }
}

impl<Cnx: BgpConnection> ConnectionKind<Cnx> {
    /// Get the connection ID regardless of maturity state
    pub fn id(&self) -> ConnectionId {
        match self {
            ConnectionKind::Partial(c) => *c.id(),
            ConnectionKind::Full(pc) => *pc.conn.id(),
        }
    }

    /// Check if this is a Full (mature) connection
    pub fn is_full(&self) -> bool {
        matches!(self, ConnectionKind::Full(_))
    }

    /// Get a reference to the underlying connection (Arc<Cnx>)
    pub fn connection(&self) -> &Arc<Cnx> {
        match self {
            ConnectionKind::Partial(c) => c,
            ConnectionKind::Full(pc) => &pc.conn,
        }
    }
}

/// Convenience macro for accessing session-level timers with less verbosity
macro_rules! session_timer {
    ($self:expr, $timer:ident) => {
        lock!($self.clock.timers.$timer)
    };
}
/// Convenience macro for accessing connection-level timers with less verbosity
macro_rules! conn_timer {
    ($conn:expr, $timer:ident) => {
        lock!($conn.clock().timers.$timer)
    };
}
/// Convenience macro for calculating connect() timeout.
/// The connect() timeout is currently calculated as 1/3 of the configured
/// ConnectRetryTime. This allows user configuration to influence the timeout
/// and ensures a Connector thread will wrap up before ConnectRetryTimeExpires.
macro_rules! connect_timeout {
    ($self:expr) => {
        lock!($self.clock.timers.connect_retry).interval / 3
    };
}

/// Determines AFI/SAFI state based on capability negotiation.
///
/// Returns (ipv4_unicast, ipv6_unicast) states:
/// - Negotiated: Both sides advertised the capability
/// - Advertised: We advertised but peer did not
/// - Unconfigured: We did not advertise (not configured)
macro_rules! active_afi {
    ($self:expr, $their_caps:ident) => {{
        let cap4 = Capability::ipv4_unicast();
        let cap6 = Capability::ipv6_unicast();
        let our_caps = lock!($self.caps_tx);

        let ipv4_state = if our_caps.contains(&cap4) {
            if $their_caps.contains(&cap4) {
                AfiSafiState::Negotiated
            } else {
                AfiSafiState::Advertised
            }
        } else {
            AfiSafiState::Unconfigured
        };

        let ipv6_state = if our_caps.contains(&cap6) {
            if $their_caps.contains(&cap6) {
                AfiSafiState::Negotiated
            } else {
                AfiSafiState::Advertised
            }
        } else {
            AfiSafiState::Unconfigured
        };

        (ipv4_state, ipv6_state)
    }};
}

/// Registry for tracking active connections
#[derive(Debug)]
pub enum ConnectionRegistry<Cnx: BgpConnection> {
    /// No connections registered
    Empty,
    /// Single connection registered with its maturity state
    Single { active: ConnectionKind<Cnx> },
    /// During a collision, there are two connections.
    /// first = the connection the FSM is actively managing
    /// second = the incoming connection during collision window
    Collision {
        first: ConnectionKind<Cnx>,
        second: ConnectionKind<Cnx>,
    },
}

impl<Cnx: BgpConnection> ConnectionRegistry<Cnx> {
    /// Create a new empty registry
    pub fn new() -> Self {
        ConnectionRegistry::Empty
    }

    /// Register a new connection with its maturity state.
    /// Returns error if at capacity.
    pub fn register(&mut self, conn: ConnectionKind<Cnx>) -> Result<(), Error> {
        let new_state = match std::mem::replace(self, ConnectionRegistry::Empty)
        {
            ConnectionRegistry::Empty => {
                ConnectionRegistry::Single { active: conn }
            }
            ConnectionRegistry::Single { active: first } => {
                ConnectionRegistry::Collision {
                    first,
                    second: conn,
                }
            }
            collision @ ConnectionRegistry::Collision { .. } => {
                // Restore the collision state and return error
                *self = collision;
                return Err(Error::RegistryFull(
                    "registry already has maximum connections".into(),
                ));
            }
        };
        *self = new_state;
        Ok(())
    }

    /// Remove a connection by ID. Returns the connection if found.
    pub fn remove(
        &mut self,
        conn_id: &ConnectionId,
    ) -> Option<ConnectionKind<Cnx>> {
        match std::mem::replace(self, ConnectionRegistry::Empty) {
            ConnectionRegistry::Empty => None,
            ConnectionRegistry::Single { active } => {
                if active.id() == *conn_id {
                    *self = ConnectionRegistry::Empty;
                    Some(active)
                } else {
                    // Restore state if ID doesn't match
                    *self = ConnectionRegistry::Single { active };
                    None
                }
            }
            ConnectionRegistry::Collision { first, second } => {
                if first.id() == *conn_id {
                    // Remove first, keep second
                    *self = ConnectionRegistry::Single { active: second };
                    Some(first)
                } else if second.id() == *conn_id {
                    // Remove second, keep first
                    *self = ConnectionRegistry::Single { active: first };
                    Some(second)
                } else {
                    // Restore state if ID doesn't match
                    *self = ConnectionRegistry::Collision { first, second };
                    None
                }
            }
        }
    }

    /// Clear all connections and return to Empty state
    pub fn clear(&mut self) {
        *self = ConnectionRegistry::Empty;
    }

    /// Get the number of registered connections
    pub fn count(&self) -> u8 {
        match self {
            ConnectionRegistry::Empty => 0,
            ConnectionRegistry::Single { .. } => 1,
            ConnectionRegistry::Collision { .. } => 2,
        }
    }

    /// Check if registry is empty
    pub fn is_empty(&self) -> bool {
        matches!(self, ConnectionRegistry::Empty)
    }

    /// Get all ConnectionIds currently registered
    pub fn connection_ids(&self) -> Vec<ConnectionId> {
        match self {
            ConnectionRegistry::Empty => Vec::new(),
            ConnectionRegistry::Single { active } => {
                vec![active.id()]
            }
            ConnectionRegistry::Collision { first, second } => {
                vec![first.id(), second.id()]
            }
        }
    }

    /// Get all connections currently registered
    pub fn all_connections(&self) -> Vec<&ConnectionKind<Cnx>> {
        match self {
            ConnectionRegistry::Empty => Vec::new(),
            ConnectionRegistry::Single { active } => vec![active],
            ConnectionRegistry::Collision { first, second } => {
                vec![first, second]
            }
        }
    }

    /// Get the primary (actively managed) connection, if one exists.
    ///
    /// Single: returns the only connection.
    /// Collision: returns the first connection (actively managed by FSM).
    /// Empty: returns None.
    pub fn primary(&self) -> Option<&ConnectionKind<Cnx>> {
        match self {
            ConnectionRegistry::Empty => None,
            ConnectionRegistry::Single { active } => Some(active),
            ConnectionRegistry::Collision { first, .. } => Some(first),
        }
    }

    /// Upgrade a connection from Partial to Full maturity.
    /// Finds the connection by ID and replaces it with the Full version.
    /// This is used when a Partial connection receives and accepts an Open message.
    pub fn upgrade_to_full(&mut self, peer_conn: PeerConnection<Cnx>) {
        let conn_id = *peer_conn.conn.id();
        match self {
            ConnectionRegistry::Single {
                active: ConnectionKind::Partial(_),
            } => {
                *self = ConnectionRegistry::Single {
                    active: ConnectionKind::Full(peer_conn),
                };
            }
            ConnectionRegistry::Single {
                active: ConnectionKind::Full(_),
            } => {
                // Already Full, this shouldn't happen normally
            }
            ConnectionRegistry::Collision { first, second } => {
                if match first {
                    ConnectionKind::Partial(c) => *c.id() == conn_id,
                    ConnectionKind::Full(pc) => *pc.conn.id() == conn_id,
                } && let ConnectionKind::Partial(_) = first
                {
                    *first = ConnectionKind::Full(peer_conn);
                } else if match second {
                    ConnectionKind::Partial(c) => *c.id() == conn_id,
                    ConnectionKind::Full(pc) => *pc.conn.id() == conn_id,
                } && let ConnectionKind::Partial(_) = second
                {
                    *second = ConnectionKind::Full(peer_conn);
                }
            }
            ConnectionRegistry::Empty => {
                // Empty, shouldn't upgrade to Full
            }
        }
    }
}

impl<Cnx: BgpConnection> Default for ConnectionRegistry<Cnx> {
    fn default() -> Self {
        Self::new()
    }
}

/// Where a session runner is in the shutdown lifecycle.
///
/// This is distinct from `FsmStateKind`, which tracks the BGP protocol
/// state machine.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, IntoPrimitive, TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum ShutdownState {
    /// No shutdown has ever been requested.
    ///
    /// This is the initial state; a runner can never return to it.
    NotRequested = 0,

    /// A shutdown has been requested, but not yet completed.
    ///
    /// The state transitions here from any state on
    /// `SessionRunner::shutdown()`.
    Requested = 1,

    /// A requested shutdown finished.
    ///
    /// Set when `on_shutdown` completes. This could be combined with
    /// `NotRequested` in principle, but keeping them distinct allows a
    /// completed shutdown to be observable in tests.
    Complete = 2,
}

struct AtomicShutdownState(AtomicU8);

impl AtomicShutdownState {
    fn new() -> Self {
        Self(AtomicU8::new(ShutdownState::NotRequested.into()))
    }

    fn load(&self) -> ShutdownState {
        ShutdownState::try_from(self.0.load(Ordering::Acquire))
            .expect("atomic holds a ShutdownState discriminant")
    }

    fn is_requested(&self) -> bool {
        match self.load() {
            ShutdownState::Requested => true,
            ShutdownState::NotRequested | ShutdownState::Complete => false,
        }
    }

    /// Move to `Requested`.
    ///
    /// `Complete -> Requested` is a valid transition if the session is running.
    /// But there's a hazard here: a request landing on an already-stopped
    /// runner will make its next start immediately stop.
    fn request_shutdown(&self) {
        self.0
            .store(ShutdownState::Requested.into(), Ordering::Release);
    }

    /// Transition from `Requested` to `Complete`.
    fn finish_shutdown(&self) -> Result<(), ShutdownState> {
        match self.0.compare_exchange(
            ShutdownState::Requested.into(),
            ShutdownState::Complete.into(),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(()),
            Err(observed) => Err(ShutdownState::try_from(observed)
                .expect("atomic holds a ShutdownState discriminant")),
        }
    }
}

#[expect(dead_code)]
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    const fn probe<Cnx: BgpConnection + 'static>() {
        assert_send_sync::<SessionRunner<Cnx>>();
        assert_send_sync::<FsmDriver<Cnx>>()
    }
};

/// This is the top level object that tracks a BGP session with a peer. There is
/// one SessionRunner per peer (based on IP), which transitions the peer through
/// the Finite State Machine (FSM) via the SessionRunner's fsm_* methods. The
/// FSM entry point is FsmDriver::fsm_start(), which loops indefinitely, cycling
/// between FsmStates, until a shutdown request is observed. Each fsm_* method
/// implements logic to read FSM events in a loop  until an event triggers an
/// FSM state transition. Sometimes the method has its own loop, and sometimes
/// it relies on fsm_start() to send the FSM back into the same state.
///
/// Events that progress the SessionRunner's state machine are sent/received
/// via an FSM Event Queue (one per SessionRunner). The SessionRunner reads
/// FSM events from `event_rx` and takes actions accordingly. New FSM events
/// are generated by sending an FsmEvent to `event_tx`. The SessionRunner owns
/// its FSM Event Queue sender (`event_tx`) primarily to simplify distribution
/// to event generators like the BgpListener, BgpConnector, SessionClock, or
/// ConnectionClock. The SessionRunner provides a handle to event generators by
/// passing them a clone() of `event_tx`.
///
/// A BGP peer's configuration lives in `session`, which is owned by the router
/// this peer is tied to. When the configuration is updated, it is compared
/// against the old config to determine whether any state resets need to occur.
/// For example, changes to HoldTime or KeepaliveTime require a full reset of
/// the BgpConnection since they are negotiated with the peer via Open messages.
///
/// In most cases there is a 1:1 relationship of SessionRunner:BgpConnection,
/// which represents the underlying message passing connection between the local
/// system and the configured peer IP address (defined in `connection/mod.rs`).
/// However, it is entirely possible (and normal) to encounter a transitory
/// condition where more than one connection is open (called a Connection
/// Collision), for example when both BGP peers are non-passive and open a new
/// TCP session at the same time. For this reason, the SessionRunner is capable
/// of tracking multiple connections until the Connection Collision is resolved.
/// RFC 4271 describes allocating one FSM for each configured in addition to
/// one FSM for each inbound connection, so the RFC expects there two be two
/// completely separate FSMs for the two colliding connections (to the same
/// peer) until the Connection Collision is resolved. However, many well-known
/// implementations (e.g. Cisco, FRRouting) implement collision handling
/// via a single FSM, which is the approach we have chosen. We handle this
/// in a dedicated FSM state (ConnectionCollision), where two FSMs (one per
/// connection) are emulated for the lifetime of the collision and the winner
/// becomes the sole connection for the SessionRunner upon resolution. Each
/// connection has its own `ConnectionClock` for timers that are connection
/// specific (e.g. HoldTime, KeepaliveTime), which allows each connection to be
/// handled according to their own state.
///
/// Some notes on timers:
/// RFC 4271 is a bit ambiguous when it comes to timers. In some cases they say
/// to "zero" a timer, but do not elaborate on whether timers start at zero and
/// count up to the interval, or if they start at the interval and count down.
/// They use terms like "reset," "set to zero," "restart," "stop," and "clear"
/// without ever defining these terms (even the IETF mailing list has 20 year
/// old disagreements on whether this is ambiguous, but they never updated the
/// language). Our timers' values start at the interval and then count down.
/// We choose to treat all of this verbiage to mean "stop and reset", i.e. we
/// disable the timer and then set value equal to the interval. The actual timer
/// implementation lives in `clock.rs`.
pub struct SessionRunner<Cnx: BgpConnection + 'static> {
    /// FSM Event Queue sender. This handle is owned by the SessionRunner for
    /// the purpose of passing clones to different threads/events that need to
    /// generate FsmEvents to be processed by this SessionRunner's FSM.
    pub event_tx: Sender<FsmEvent<Cnx>>,

    /// Information about the neighbor this session is to peer with.
    pub neighbor: NeighborInfo,

    /// Unnumbered neighbor manager for actively querying NDP state.
    pub unnumbered_manager: Option<Arc<dyn UnnumberedManager>>,

    /// Dual-buffer log of the last `MAX_MESSAGE_HISTORY` messages in each
    /// direction (all messages + all but keepalives)
    pub message_history: Arc<Mutex<MessageHistoryBuffers>>,

    /// Dual-buffer FSM event history (all events + major events only)
    pub fsm_event_history: Arc<Mutex<FsmEventHistory>>,

    /// Counters for message types sent and received, state transitions, etc.
    pub counters: Arc<SessionCounters>,

    /// Session-level clock for timers that persist across connections
    pub clock: Arc<SessionClock>,

    /// Configuration for this BGP Session
    pub session: Arc<Mutex<SessionInfo>>,

    state: Arc<Mutex<FsmStateKind>>,
    last_state_change: Mutex<Instant>,
    asn: Asn,
    id: u32,

    /// Capabilities to send to the peer
    pub caps_tx: Arc<Mutex<BTreeSet<Capability>>>,

    shutdown_state: AtomicShutdownState,
    db: Db,
    fanout4: Arc<RwLock<Fanout4<Cnx>>>,
    fanout6: Arc<RwLock<Fanout6<Cnx>>>,
    // This must remain a strong Arc: the no-`Drop` argument on
    // `Router::shutdown` relies on sessions in the map keeping their router
    // alive, and the runner dereferences it on live paths (policy, base
    // attributes). Turning it into a Weak would need `upgrade()` plus
    // dead-router handling at each use.
    router: Arc<Router<Cnx>>,

    /// Identity of the router this session belongs to (see `belongs_to`).
    router_instance_id: RouterInstanceId,

    /// Registry of active connections with typestate enforcement
    /// Ensures at most 2 connections (primary + collision during negotiation)
    /// Now stores the primary connection directly with its maturity state via ConnectionKind
    connection_registry: Arc<Mutex<ConnectionRegistry<Cnx>>>,

    /// Handle to the currently running connector thread, if any.
    /// Used to track outbound connection attempts and prevent duplicate spawns.
    connector_handle: Mutex<Option<std::thread::JoinHandle<()>>>,

    log: Logger,
}

/// The FSM driver for a BGP session, handling state transitions and events.
pub struct FsmDriver<Cnx: BgpConnection + 'static> {
    // This could be a plain SessionRunner in principle, but other parts of the
    // system clone this Arc.
    runner: Arc<SessionRunner<Cnx>>,
    // event_rx lives here so that SessionRunner can't reach into it.
    event_rx: Mutex<Option<Receiver<FsmEvent<Cnx>>>>,
}

impl<Cnx: BgpConnection + 'static> FsmDriver<Cnx> {
    pub(crate) fn new(
        runner: Arc<SessionRunner<Cnx>>,
        event_rx: Receiver<FsmEvent<Cnx>>,
    ) -> Self {
        Self {
            runner,
            event_rx: Mutex::new(Some(event_rx)),
        }
    }

    pub fn runner(&self) -> &Arc<SessionRunner<Cnx>> {
        &self.runner
    }

    /// Start the FSM.
    ///
    /// If the FSM is already running, this immediately returns. Otherwise, it
    /// starts up the FSM on this thread and waits until shutdown.
    pub(crate) fn fsm_start(&self) {
        // Check if this session is already running.
        let Some(event_rx) = lock!(self.event_rx).take() else {
            session_log_lite!(
                self.runner,
                warn,
                "not starting peer state machine: another thread owns it"
            );
            return;
        };

        self.runner.run_fsm(&event_rx);
        self.runner.on_shutdown();

        // Restore the event receiver *after* on_shutdown so that teardown
        // completes before a restart.
        *lock!(self.event_rx) = Some(event_rx);
    }
}

impl<Cnx: BgpConnection + 'static> Drop for SessionRunner<Cnx> {
    fn drop(&mut self) {
        let peer = self.peer_id();
        let final_state = *lock!(self.state);
        session_log_lite!(
            self,
            debug,
            "dropping session runner for peer {peer} (final state: {final_state})"
        );
    }
}

impl<Cnx: BgpConnection + 'static> SessionRunner<Cnx> {
    /// Create a new BGP session runner. Only creates the session runner
    /// object. Must call `start` to begin the peering state machine.
    pub fn new(
        session: Arc<Mutex<SessionInfo>>,
        event_tx: Sender<FsmEvent<Cnx>>,
        neighbor: NeighborInfo,
        router: Arc<Router<Cnx>>,
        unnumbered_manager: Option<Arc<dyn UnnumberedManager>>,
    ) -> SessionRunner<Cnx> {
        let runner = Self::new_without_clock_thread(
            session,
            event_tx,
            neighbor,
            router,
            unnumbered_manager,
        );
        runner
            .clock
            .start(runner.event_tx.clone(), runner.log.clone());
        runner
    }

    /// Construct a runner whose timers do not tick automatically. Unit tests
    /// drive the FSM by injecting events, without background clock threads.
    pub(crate) fn new_without_clock_thread(
        session: Arc<Mutex<SessionInfo>>,
        event_tx: Sender<FsmEvent<Cnx>>,
        neighbor: NeighborInfo,
        router: Arc<Router<Cnx>>,
        unnumbered_manager: Option<Arc<dyn UnnumberedManager>>,
    ) -> SessionRunner<Cnx> {
        let session_info = lock!(session);
        let runner = SessionRunner {
            session: session.clone(),
            event_tx: event_tx.clone(),
            asn: router.config.asn,
            id: router.config.id,
            neighbor,
            unnumbered_manager,
            state: Arc::new(Mutex::new(FsmStateKind::Idle)),
            last_state_change: Mutex::new(Instant::now()),
            clock: Arc::new(SessionClock::new_unstarted(
                session_info.resolution,
                session_info.connect_retry_time,
                session_info.idle_hold_time,
                session_info.connect_retry_jitter,
                session_info.idle_hold_jitter,
            )),
            log: router.log.clone(),
            shutdown_state: AtomicShutdownState::new(),
            fanout4: router.fanout4.clone(),
            fanout6: router.fanout6.clone(),
            router_instance_id: router.instance_id(),
            router: router.clone(),
            message_history: Arc::new(Mutex::new(
                MessageHistoryBuffers::default(),
            )),
            fsm_event_history: Arc::new(Mutex::new(FsmEventHistory::new())),
            counters: Arc::new(SessionCounters::default()),
            db: router.db.clone(),
            caps_tx: Arc::new(Mutex::new(BTreeSet::new())),
            connection_registry: Arc::new(
                Mutex::new(ConnectionRegistry::new()),
            ),
            connector_handle: Mutex::new(None),
        };
        drop(session_info);
        runner
    }

    /// Get the current peer address for this session.
    ///
    /// For numbered peers, returns the configured address.
    /// For unnumbered peers, queries the NDP neighbor.
    pub fn get_peer_socket_addr(&self) -> Option<SocketAddr> {
        match &self.neighbor.peer {
            PeerId::Interface(iface) => {
                // Unnumbered: query UnnumberedManager for NDP neighbor
                let mgr = self.unnumbered_manager.as_ref()?;
                match mgr.get_neighbor_by_interface(iface) {
                    Ok(Some(neighbor)) => {
                        Some(neighbor.to_socket_addr(self.neighbor.port.get()))
                    }
                    Ok(None) => None, // No neighbor discovered yet - expected
                    Err(e) => {
                        session_log_lite!(
                            self,
                            debug,
                            "failed to query neighbor for interface";
                            "interface" => iface,
                            "error" => e.to_string()
                        );
                        None
                    }
                }
            }
            PeerId::Ip(ip) => {
                // Numbered: construct from NeighborInfo
                Some(SocketAddr::new(*ip, self.neighbor.port.get()))
            }
        }
    }

    /// Resolve the target for an outbound connection attempt.
    ///
    /// For numbered peers this is the configured address. For unnumbered peers
    /// it queries NDP for the neighbor on the peer's interface.
    fn try_resolve_connect_addr(
        &self,
    ) -> Result<SocketAddr, ResolveTargetError> {
        match &self.neighbor.peer {
            PeerId::Interface(iface) => {
                let mgr = self
                    .unnumbered_manager
                    .as_ref()
                    .ok_or(ResolveTargetError::NoUnnumberedManager)?;
                let neighbor = mgr
                    .get_neighbor_by_interface(iface)?
                    .ok_or(ResolveTargetError::NoNeighbor)?;
                Ok(neighbor.to_socket_addr(self.neighbor.port.get()))
            }
            PeerId::Ip(ip) => {
                Ok(SocketAddr::new(*ip, self.neighbor.port.get()))
            }
        }
    }

    /// Check if this is an unnumbered session.
    pub fn is_unnumbered(&self) -> bool {
        matches!(self.neighbor.peer, PeerId::Interface(_))
    }

    /// Get the PeerId for this session.
    pub fn peer_id(&self) -> PeerId {
        self.neighbor.peer.clone()
    }

    /// Request a peer session shutdown. Does not shut down the session right
    /// away. Records the request, which the state machine loop will observe and
    /// act upon at its next check.
    pub fn shutdown(&self) {
        session_log_lite!(
            self,
            info,
            "session runner (peer {}) received shutdown request",
            self.peer_id();
        );
        self.shutdown_state.request_shutdown();
    }

    // (cfg(test) since nothing outside tests reads this yet.)
    #[cfg(test)]
    pub(crate) fn shutdown_state(&self) -> ShutdownState {
        self.shutdown_state.load()
    }

    /// Return true if this session belongs to the given router.
    ///
    /// Ownership is compared by [`RouterInstanceId`], so a router deleted and
    /// created with the same ASN does not claim the old router's sessions
    /// (re-creation yields a fresh instance ID).
    pub(crate) fn belongs_to(&self, router: &Router<Cnx>) -> bool {
        self.router_instance_id == router.instance_id()
    }

    /// Join a connector thread and handle any panic, logging appropriately
    /// and updating panic counters.
    fn join_connector_thread(
        &self,
        handle: std::thread::JoinHandle<()>,
        context: &str,
    ) {
        match handle.join() {
            Ok(()) => {
                session_log_lite!(
                    self,
                    debug,
                    "connector thread completed successfully";
                    "context" => context
                );
            }
            Err(e) => {
                session_log_lite!(
                    self,
                    error,
                    "connector thread panicked: {e:?}";
                    "context" => context,
                    "panic" => format!("{e:?}")
                );
                self.counters
                    .connector_panics
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Initiate an outbound connection attempt to the BGP peer.
    /// Checks for existing connection attempts, joins finished ones (detecting panics),
    /// and initiates a new connection only if safe to do so.
    fn initiate_connection(&self, timeout: Duration) {
        // Clone session info first, before acquiring any locks
        let session_info = lock!(self.session).clone();

        // First critical section: check and join old connector thread
        {
            let mut handle_guard = lock!(self.connector_handle);

            if let Some(old_handle) = handle_guard.take() {
                // If thread is still running, put the handle back. Don't spawn.
                if !old_handle.is_finished() {
                    // The only time we should realistically expect to encounter
                    // this is if the FSM has made a trip back through Idle and
                    // is transitioning into Connect before ConnectRetryTimer
                    // pops. The FSM moves to Idle upon an Error or an admin
                    // event. Once there, it transitions to Connect upon another
                    // admin event or when IdleHoldTimer pops.
                    // i.e.
                    // We should only expect to hit this condition if:
                    // 1. Connection is not passive (Connector is irrelevant for
                    //    passive connections)
                    // 2. Connector thread is started
                    // 3. FSM transitions to Idle
                    // 4. IdleHoldTimerExpires or admin event pushes FSM out
                    //    of Idle
                    // 5. Connector thread is still running
                    *handle_guard = Some(old_handle);
                    session_log_lite!(
                        self,
                        debug,
                        "connector already running, skipping spawn"
                    );
                    return;
                }

                // Thread finished, join to check for panics
                self.join_connector_thread(old_handle, "checking previous");
            }
            // release lock before calling connect
        }

        // Resolve the peer address. For unnumbered peers this queries NDP for
        // the neighbor on the peer's interface.
        let peer_addr = match self.try_resolve_connect_addr() {
            Ok(peer_addr) => peer_addr,
            Err(e) => {
                session_log_lite!(
                    self,
                    debug,
                    "skipping connection attempt: {e}";
                    "peer" => format!("{:?}", self.neighbor.peer),
                    "reason" => e.to_string()
                );
                return;
            }
        };

        let handle = match Cnx::Connector::connect(
            peer_addr,
            timeout,
            self.log.clone(),
            self.event_tx.clone(),
            session_info,
        ) {
            Ok(h) => h,
            Err(e) => {
                session_log_lite!(
                    self,
                    error,
                    "failed to spawn connection thread";
                    "error" => InlineErrorChain::new(&e)
                );
                return;
            }
        };

        *lock!(self.connector_handle) = Some(handle);
        session_log_lite!(self, debug, "spawned new connector thread");
    }

    /// Add a connection to the registry. Newly registered connection is
    /// promoted to primary only if there isn't already a primary.
    /// This also starts the receive loop for the connection, ensuring that
    /// messages cannot arrive before the connection is registered.
    fn register_conn(&self, conn: Arc<Cnx>) -> Result<(), Error> {
        // Start the recv loop before registration
        conn.start_recv_loop()?;

        // Register the connection in the registry with Partial maturity
        // This will return an error if the registry is already at capacity (2 connections)
        lock!(self.connection_registry)
            .register(ConnectionKind::Partial(Arc::clone(&conn)))?;

        // Connection is now registered with the registry as the source of truth
        // No need to maintain a separate primary field
        Ok(())
    }

    /// Remove a connection from the registry
    ///
    /// # Locking
    /// Acquires the connection registry and the connection's timer mutexes.
    /// Callers must not hold those locks.
    fn unregister_conn(&self, conn_id: &ConnectionId) {
        // Remove from connection registry
        if let Some(conn_kind) = lock!(self.connection_registry).remove(conn_id)
        {
            // Extract the Arc from the ConnectionKind
            let conn = match conn_kind {
                ConnectionKind::Partial(c) => c,
                ConnectionKind::Full(pc) => pc.conn,
            };
            // Stop all running clocks to reduce unnecessary noise
            conn.clock().disable_all();
            // The recv loop JoinHandle is owned by the connection's recv_loop_state field,
            // so it will be cleaned up when the Arc<Cnx> is dropped
        }
    }

    /// Get a specific connection by ID
    fn get_conn(&self, conn_id: &ConnectionId) -> Option<Arc<Cnx>> {
        let registry = lock!(self.connection_registry);
        match &*registry {
            ConnectionRegistry::Empty => None,
            ConnectionRegistry::Single { active } => {
                if active.id() == *conn_id {
                    Some(Arc::clone(active.connection()))
                } else {
                    None
                }
            }
            ConnectionRegistry::Collision { first, second } => {
                if first.id() == *conn_id {
                    Some(Arc::clone(first.connection()))
                } else if second.id() == *conn_id {
                    Some(Arc::clone(second.connection()))
                } else {
                    None
                }
            }
        }
    }

    /// Validate that an event's connection ID matches the expected active connection.
    ///
    /// Returns `true` if the event is for the active connection. Unexpected connections
    /// (still in registry) are stopped with FsmError. Unknown connections (not in registry)
    /// are logged and ignored.
    ///
    /// # Arguments
    ///
    /// * `event_conn_id` - Connection ID from the FSM event
    /// * `active_conn` - Currently active connection
    /// * `event_title` - Event description for logging
    ///
    /// # Returns
    ///
    /// `true` if event should be processed, `false` if already handled
    fn validate_active_connection(
        &self,
        event_conn_id: &ConnectionId,
        active_conn: &Arc<Cnx>,
        event_title: &str,
    ) -> bool {
        if *event_conn_id == *active_conn.id() {
            return true;
        }

        match self.get_conn(event_conn_id) {
            Some(conn) => {
                // Unexpected: connection still in registry
                session_log!(
                    self,
                    warn,
                    active_conn,
                    "rx {} for unexpected connection (conn_id: {}), closing",
                    event_title,
                    event_conn_id.short();
                    "event" => event_title
                );
                self.stop(Some(&conn), None, StopReason::FsmError);
            }
            None => {
                // Unknown: connection not in registry
                session_log!(
                    self,
                    warn,
                    active_conn,
                    "rx {} for unknown connection (conn_id: {}), ignoring",
                    event_title,
                    event_conn_id.short();
                    "event" => event_title
                );
            }
        }

        false
    }

    /// Extract connection ID and additional context from FSM event
    fn extract_event_context(
        event: &FsmEvent<Cnx>,
    ) -> (FsmEventCategory, Option<ConnectionId>, Option<String>) {
        match event {
            FsmEvent::Admin(_) => (FsmEventCategory::Admin, None, None),
            FsmEvent::Connection(ce) => {
                let conn_id = match ce {
                    ConnectionEvent::Message { conn_id, msg } => {
                        let details = format!("received {}", msg.title());
                        return (
                            FsmEventCategory::Connection,
                            Some(*conn_id),
                            Some(details),
                        );
                    }
                    ConnectionEvent::ParseError { conn_id, error } => {
                        return (
                            FsmEventCategory::Connection,
                            Some(*conn_id),
                            Some(error.description()),
                        );
                    }
                    ConnectionEvent::HoldTimerExpires(id)
                    | ConnectionEvent::KeepaliveTimerExpires(id)
                    | ConnectionEvent::DelayOpenTimerExpires(id) => Some(*id),
                    ConnectionEvent::TcpConnectionFails(conn_id) => {
                        Some(*conn_id)
                    }
                };
                (FsmEventCategory::Connection, conn_id, None)
            }
            FsmEvent::Session(se) => {
                let (conn_id, details) = match se {
                    SessionEvent::TcpConnectionAcked(conn) => {
                        let details = format!("inbound from {}", conn.peer());
                        (Some(*conn.id()), Some(details))
                    }
                    SessionEvent::TcpConnectionConfirmed(conn) => {
                        let details = format!("outbound to {}", conn.peer());
                        (Some(*conn.id()), Some(details))
                    }
                    _ => (None, None),
                };
                (FsmEventCategory::Session, conn_id, details)
            }
        }
    }

    /// Create FSM event record from event
    fn create_event_record(
        &self,
        event: &FsmEvent<Cnx>,
        current_state: FsmStateKind,
        previous_state: Option<FsmStateKind>,
    ) -> FsmEventRecord {
        let (category, connection_id, details) =
            Self::extract_event_context(event);
        let event_type = event.title().to_string();

        FsmEventRecord {
            timestamp: chrono::Utc::now(),
            event_category: category,
            event_type,
            current_state,
            previous_state,
            connection_id,
            details,
        }
    }

    /// Determine if event is "major" (should be in major buffer)
    /// Major events: all admin events, new TCP connections, state transitions
    fn is_major_event(event: &FsmEvent<Cnx>) -> bool {
        match event {
            FsmEvent::Admin(_) => true, // All admin events are major
            FsmEvent::Session(se) => matches!(
                se,
                SessionEvent::TcpConnectionAcked(_)
                    | SessionEvent::TcpConnectionConfirmed(_)
            ),
            FsmEvent::Connection(_) => false, // Major only if causes state transition
        }
    }

    /// Record FSM event in history buffers
    fn record_fsm_event(
        &self,
        event: &FsmEvent<Cnx>,
        current_state: FsmStateKind,
        previous_state: Option<FsmStateKind>,
    ) {
        let record =
            self.create_event_record(event, current_state, previous_state);
        let is_major = Self::is_major_event(event) || previous_state.is_some();

        lock!(self.fsm_event_history).record(record, is_major);
    }

    /// Clean up all connections associated with this SessionRunner
    fn cleanup_connections(&self) {
        let mut registry = lock!(self.connection_registry);
        // Disable timers before dropping to ensure timers stop immediately
        for ck in registry.all_connections() {
            let conn = match ck {
                ConnectionKind::Partial(c) => c,
                ConnectionKind::Full(pc) => &pc.conn,
            };
            conn.clock().disable_all();
        }
        registry.clear();
    }

    /// Drive the FSM.
    ///
    /// Returns once a shutdown is seen.
    fn run_fsm(self: &Arc<Self>, event_rx: &Receiver<FsmEvent<Cnx>>) {
        self.initialize_capabilities();

        // Run the BGP peer state machine.
        session_log_lite!(
            self,
            info,
            "starting peer state machine";
            "params" => format!("{:?}", lock!(self.session))
        );
        let mut current = FsmState::<Cnx>::Idle;

        loop {
            // Check to see if a shutdown has been requested.
            if self.shutdown_state.is_requested() {
                session_log_lite!(
                    self,
                    info,
                    "session runner (peer: {}) observed shutdown request",
                    self.peer_id();
                );
                return;
            }

            let previous = current.kind();

            // Check what state we are in and call the corresponding handler
            // function. All handler functions return the next state as their
            // return value, stash that in the `current` variable.
            current = match current {
                FsmState::Idle => self.fsm_idle(event_rx),
                FsmState::Connect => self.fsm_connect(event_rx),
                FsmState::Active => self.fsm_active(event_rx),
                FsmState::OpenSent(conn) => self.fsm_open_sent(event_rx, conn),
                FsmState::OpenConfirm(pc) => {
                    self.fsm_open_confirm(event_rx, pc)
                }
                FsmState::ConnectionCollision(cpair) => {
                    self.fsm_connection_collision(event_rx, cpair)
                }
                FsmState::SessionSetup(pc) => self.fsm_session_setup(pc),
                FsmState::Established(pc) => self.fsm_established(event_rx, pc),
            };

            self.record_state_transition(previous, current.kind());
        }
    }

    fn record_state_transition(
        &self,
        previous: FsmStateKind,
        next: FsmStateKind,
    ) {
        if previous == next {
            return;
        }
        session_log_lite!(self, info, "fsm transition {previous} -> {next}");
        let transition_record = FsmEventRecord {
            timestamp: chrono::Utc::now(),
            event_category: FsmEventCategory::StateTransition,
            event_type: format!("{previous:?} -> {next:?}"),
            current_state: next,
            previous_state: Some(previous),
            connection_id: None,
            details: Some("State transition".to_string()),
        };
        lock!(self.fsm_event_history).record_major(transition_record);
        let counter = match next {
            FsmStateKind::Idle => &self.counters.transitions_to_idle,
            FsmStateKind::Connect => &self.counters.transitions_to_connect,
            FsmStateKind::Active => &self.counters.transitions_to_active,
            FsmStateKind::OpenSent => &self.counters.transitions_to_open_sent,
            FsmStateKind::OpenConfirm => {
                &self.counters.transitions_to_open_confirm
            }
            FsmStateKind::ConnectionCollision => {
                &self.counters.transitions_to_connection_collision
            }
            FsmStateKind::SessionSetup => {
                &self.counters.transitions_to_session_setup
            }
            FsmStateKind::Established => {
                &self.counters.transitions_to_established
            }
        };
        counter.fetch_add(1, Ordering::Relaxed);
        *lock!(self.state) = next;
        *lock!(self.last_state_change) = Instant::now();
    }

    fn initialize_capabilities(&self) {
        let mut caps = BTreeSet::from([
            //Capability::EnhancedRouteRefresh{},
            //Capability::GracefulRestart{},
            Capability::AddPath {
                elements: BTreeSet::from([AddPathElement {
                    afi: 1,          //IP
                    safi: 1,         //NLRI for unicast
                    send_receive: 1, //receive
                }]),
            },
            Capability::RouteRefresh {},
        ]);
        if lock!(self.session).ipv4_unicast.is_some() {
            caps.insert(Capability::ipv4_unicast());
        }
        if lock!(self.session).ipv6_unicast.is_some() {
            caps.insert(Capability::ipv6_unicast());
        }
        *lock!(self.caps_tx) = caps;
    }

    /// Initial state. Refuse all incoming BGP connections. No resources
    /// allocated to peer.
    fn fsm_idle(&self, event_rx: &Receiver<FsmEvent<Cnx>>) -> FsmState<Cnx> {
        // Clean up connection registry
        self.cleanup_connections();

        // IdleHoldTimer is the mechanism by which maghemite implements
        // DampPeerOscillation. This holds the peer in Idle until the timer has
        // popped, preventing the connection from flapping. The interval is
        // supplied via PeerConfig as an unsigned int, and is always set to
        // something valid. DampPeerOscillation is disabled if interval == 0.
        //
        // Note: There is no special handling here for the first trip through
        //       Idle. If IdleHoldTime is zero we move out of Idle without
        //       waiting for a ManualStart or Reset, else we wait for
        //       IdleHoldtimeExpires to pop before moving out of Idle.
        {
            let ihl = session_timer!(self, idle_hold);
            if ihl.interval.is_zero() {
                // IdleHoldTimer is not configured.
                // Immediately move into the next state.
                ihl.stop();
                drop(ihl);
                return self.transition_from_idle();
            } else {
                // If IdleHoldTimer is configured (non-zero), start the timer.
                // No events will move the FSM out of Idle until this timer pops
                // except for explicit adminstrative start/restart events.
                ihl.restart();
            }
        }

        loop {
            // Check to see if a shutdown has been requested.
            if self.shutdown_state.is_requested() {
                return FsmState::Idle;
            }

            let event = recv_event_loop!(self, event_rx, lite);

            // The only events we react to are ManualStart, Reset and
            // IdleHoldTimerExpires. ManualStart and Reset are explicit requests
            // to start the FSM, so we skip/disable DampPeerOscillation (by
            // ignoring/stopping the IdleHoldTimer) and move into the next FSM
            // state. Without an explicit Administrative command to start the
            // FSM, we will wait for the IdleHoldTimer to pop.
            match event {
                FsmEvent::Admin(admin_event) => match admin_event {
                    AdminEvent::ManualStart | AdminEvent::Reset => {
                        session_timer!(self, idle_hold).stop();

                        return self.transition_from_idle();
                    }

                    // We are already in Idle, so ManualStop is a no-op.
                    // The rest of the admin events are only relevant in Established
                    AdminEvent::ManualStop
                    | AdminEvent::Announce(_)
                    | AdminEvent::ShaperChanged(_)
                    | AdminEvent::ExportPolicyChanged(_)
                    | AdminEvent::CheckerChanged(_)
                    | AdminEvent::SendRouteRefresh(_)
                    | AdminEvent::ReAdvertiseRoutes(_) => {
                        let title = admin_event.title();
                        session_log_lite!(
                            self,
                            warn,
                            "unexpected admin fsm event {title}, ignoring";
                            "event" => title
                        );
                        continue;
                    }
                },

                FsmEvent::Session(session_event) => match session_event {
                    // DampPeerOscillations period has ended.
                    // Move into the next FSM State.
                    SessionEvent::IdleHoldTimerExpires => {
                        if !session_timer!(self, idle_hold).enabled() {
                            continue;
                        }

                        session_timer!(self, idle_hold).stop();
                        self.counters
                            .idle_hold_timer_expirations
                            .fetch_add(1, Ordering::Relaxed);

                        return self.transition_from_idle();
                    }

                    SessionEvent::TcpConnectionAcked(new)
                    | SessionEvent::TcpConnectionConfirmed(new) => {
                        match new.direction() {
                            ConnectionDirection::Inbound => {
                                session_log!(
                                    self,
                                    info,
                                    new,
                                    "inbound connection not allowed in idle (peer: {}, conn_id: {})",
                                    new.peer(),
                                    new.id().short()
                                );
                                self.counters
                                    .passive_connections_declined
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            ConnectionDirection::Outbound => {
                                session_log!(
                                    self,
                                    info,
                                    new,
                                    "outbound connection completed but not allowed in idle (peer: {}, conn_id: {})",
                                    new.peer(),
                                    new.id().short()
                                );
                                self.counters
                                    .active_connections_declined
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }

                        // Silently drop the rejected connection without
                        // sending notification. RFC 4271 says Idle "refuses
                        // all incoming BGP connections" but doesn't mandate
                        // sending notifications. Sending Connection Rejected
                        // Notifications can contribute to death spirals when
                        // peers have unsynchronized startup timing. The peer
                        // will detect the connection closure via TCP/channel
                        // and handle it appropriately.

                        continue;
                    }

                    // RFC 4271 FSM Event 9
                    SessionEvent::ConnectRetryTimerExpires => {
                        if !session_timer!(self, connect_retry).enabled() {
                            continue;
                        }
                        session_log_lite!(
                            self,
                            warn,
                            "unexpected session fsm event {} not allowed in this state",
                            session_event.title();
                        );
                        session_timer!(self, connect_retry).disable();
                        continue;
                    }
                },

                /*
                 * Any other event (Events 9-12, 15-28) received in the Idle state
                 * does not cause change in the state of the local system.
                 */
                FsmEvent::Connection(connection_event) => {
                    // We should never hit this path, because we call
                    // cleanup_connections() before entering this loop. If we do hit
                    // it, then there is likely a bug in the cleanup or clock logic.
                    match connection_event {
                        // Events 10-12
                        ConnectionEvent::HoldTimerExpires(ref conn_id)
                        | ConnectionEvent::KeepaliveTimerExpires(ref conn_id)
                        | ConnectionEvent::DelayOpenTimerExpires(ref conn_id) =>
                        {
                            match self.get_conn(conn_id) {
                                Some(conn) => {
                                    session_log_lite!(
                                        self,
                                        warn,
                                        "unexpected connection fsm event {} for known but inactive conn (conn_id: {}), closing..",
                                        connection_event.title(),
                                        conn_id.short();
                                    );
                                    self.stop(
                                        Some(&conn),
                                        None,
                                        StopReason::FsmError,
                                    );
                                }
                                None => {
                                    session_log_lite!(
                                        self,
                                        warn,
                                        "unexpected connection fsm event {} for unknown conn (conn_id: {}), ignoring..",
                                        connection_event.title(),
                                        conn_id.short();
                                    );
                                }
                            }
                            continue;
                        }

                        ConnectionEvent::Message { msg, ref conn_id } => {
                            lock!(self.message_history)
                                .receive(msg.clone(), *conn_id);
                            match self.get_conn(conn_id) {
                                Some(conn) => {
                                    session_log_lite!(
                                        self,
                                        warn,
                                        "unexpected {} message from known but inactive conn (conn_id: {}), closing..",
                                        msg.title(),
                                        conn_id.short();
                                        "message" => msg.title(),
                                        "message_contents" => format!("{msg}")
                                    );
                                    self.stop(
                                        Some(&conn),
                                        None,
                                        StopReason::ConnectionRejected,
                                    );
                                }
                                // We should never hit this path, because we
                                // call cleanup_connections() before entering
                                // this loop. If we do hit it, then there is
                                // likely a bug in the cleanup or clock logic.
                                None => {
                                    session_log_lite!(
                                        self,
                                        warn,
                                        "unexpected {} message from unknown conn (conn_id: {})",
                                        msg.title(),
                                        conn_id.short();
                                        "message" => msg.title(),
                                        "message_contents" => format!("{msg}")
                                    );
                                }
                            }
                            self.bump_msg_counter(msg.kind(), true);
                            continue;
                        }

                        ConnectionEvent::TcpConnectionFails(ref conn_id)
                        | ConnectionEvent::ParseError { ref conn_id, .. } => {
                            // Idle doesn't own a connection, so this can't be
                            // related to the current FSM. Log and ignore.
                            session_log_lite!(
                                self,
                                debug,
                                "{} (conn_id: {}) in Idle state, ignoring",
                                connection_event.title(),
                                conn_id.short()
                            );
                            continue;
                        }
                    }
                }
            }
        }
    }

    /// Waiting for a TCP connection to be completed (inbound or outbound).
    /// Passive peers should never enter the Connect state.
    /// The only time non Notification messages are handled in Connect is when
    /// an Open is received while DelayOpenTimer is running. DelayOpen is not
    /// currently implemented, so for now we don't have special handling here.
    /// A non-passive peer only moves from Connect into Active if a connection
    /// fails while DelayOpenTimer is running. So we would not expect to see a
    /// non-passive peer in Active until after DelayOpen is implemented.
    /// Note: ConnectRetryTimer needs to be stopped before any state transitions
    /// occur. ConnectRetryTimer is used to trigger a new outbound connection
    /// attempt for non-passive peers while in Active or Connect states, but
    /// should be stopped before transitioning into other FSM states. Outbound
    /// connection attempts are also made in Idle for non-passive peers, but
    /// in Idle this is triggered by a ManualStart/Reset event or upon an
    /// IdleHoldTimeExpires event, rather than ConnectRetryTimerExpires. This
    /// is important because in "later" FSM states, a ConnectRetryTimerExpires
    /// event is considered an FSM error that triggers a Notification and an FSM
    /// transition back to idle. So we need to get it right.
    fn fsm_connect(&self, event_rx: &Receiver<FsmEvent<Cnx>>) -> FsmState<Cnx> {
        loop {
            // Check to see if a shutdown has been requested.
            if self.shutdown_state.is_requested() {
                return FsmState::Idle;
            }

            let event = recv_event_loop!(self, event_rx, lite);

            match event {
                FsmEvent::Admin(admin_event) => match admin_event {
                    AdminEvent::ManualStop => {
                        session_log_lite!(
                            self,
                            info,
                            "rx {}, fsm transition to idle",
                            admin_event.title()
                        );
                        self.stop(None, None, StopReason::Shutdown);
                        return FsmState::Idle;
                    }

                    AdminEvent::Reset => {
                        session_log_lite!(
                            self,
                            info,
                            "rx {}, fsm transition to idle",
                            admin_event.title()
                        );
                        self.stop(None, None, StopReason::Reset);
                        return FsmState::Idle;
                    }

                    // We are already running, so ManualStart is a no-op.
                    // The rest of the admin events are only relevant in Established
                    AdminEvent::ManualStart
                    | AdminEvent::Announce(_)
                    | AdminEvent::ShaperChanged(_)
                    | AdminEvent::ExportPolicyChanged(_)
                    | AdminEvent::CheckerChanged(_)
                    | AdminEvent::SendRouteRefresh(_)
                    | AdminEvent::ReAdvertiseRoutes(_) => {
                        let title = admin_event.title();
                        session_log_lite!(
                            self,
                            warn,
                            "unexpected admin fsm event {title}, ignoring";
                            "event" => title
                        );
                        continue;
                    }
                },

                FsmEvent::Session(session_event) => {
                    match session_event {
                        /*
                         * In response to the ConnectRetryTimer_Expires event (Event 9), the
                         * local system:
                         *
                         *   - drops the TCP connection,
                         *
                         *   - restarts the ConnectRetryTimer,
                         *
                         *   - stops the DelayOpenTimer and resets the timer to zero,
                         *
                         *   - initiates a TCP connection to the other BGP peer,
                         *
                         *   - continues to listen for a connection that may be initiated by
                         *     the remote BGP peer, and
                         *
                         *   - stays in the Connect state.
                         */
                        SessionEvent::ConnectRetryTimerExpires => {
                            if !session_timer!(self, connect_retry).enabled() {
                                continue;
                            }
                            self.counters
                                .connection_retries
                                .fetch_add(1, Ordering::Relaxed);

                            // Initiate connection, which properly handles thread lifecycle
                            let timeout = connect_timeout!(self);
                            self.initiate_connection(timeout);

                            session_timer!(self, connect_retry).restart();
                        }

                        /*
                         * If the TCP connection succeeds (Event 16 or Event 17), the local
                         * system checks the DelayOpen attribute prior to processing.  If the
                         * DelayOpen attribute is set to TRUE, the local system:
                         *
                         *   - stops the ConnectRetryTimer (if running) and sets the
                         *     ConnectRetryTimer to zero,
                         *
                         *   - sets the DelayOpenTimer to the initial value, and
                         *
                         *   - stays in the Connect state.
                         *
                         * If the DelayOpen attribute is set to FALSE, the local system:
                         *
                         *   - stops the ConnectRetryTimer (if running) and sets the
                         *     ConnectRetryTimer to zero,
                         *
                         *   - completes BGP initialization
                         *
                         *   - sends an OPEN message to its peer,
                         *
                         *   - sets the HoldTimer to a large value, and
                         *
                         *   - changes its state to OpenSent.
                         */
                        SessionEvent::TcpConnectionAcked(accepted)
                        | SessionEvent::TcpConnectionConfirmed(accepted) => {
                            let accepted = Arc::new(accepted);
                            session_log!(
                                self,
                                info,
                                &accepted,
                                "accepted {} connection from {}",
                                accepted.direction(),
                                accepted.peer()
                            );
                            match accepted.direction() {
                                ConnectionDirection::Inbound => {
                                    self.counters
                                        .passive_connections_accepted
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                ConnectionDirection::Outbound => {
                                    self.counters
                                        .active_connections_accepted
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            }

                            // DelayOpen can be configured for a peer, but its functionality
                            // is not implemented.  Follow DelayOpen == false instructions.

                            session_timer!(self, connect_retry).stop();

                            if let Err(e) = self.send_open(&accepted) {
                                session_log!(
                                    self,
                                    error,
                                    &accepted,
                                    "failed to send open, fsm transition to idle";
                                    "error" => format!("{e}")
                                );
                                return FsmState::Idle;
                            }

                            if let Err(e) =
                                self.register_conn(Arc::clone(&accepted))
                            {
                                session_log!(
                                    self,
                                    error,
                                    &accepted,
                                    "failed to register connection, fsm transition to idle";
                                    "error" => InlineErrorChain::new(&e)
                                );
                                return FsmState::Idle;
                            }

                            conn_timer!(&accepted, hold).restart();

                            return FsmState::OpenSent(accepted);
                        }

                        // RFC 4271 FSM Event 13
                        SessionEvent::IdleHoldTimerExpires => {
                            if !session_timer!(self, idle_hold).enabled() {
                                continue;
                            }
                            session_timer!(self, idle_hold).stop();
                            session_log_lite!(
                                self,
                                warn,
                                "BUG: {} event not expected in this state, ignoring",
                                session_event.title()
                            );
                            continue;
                        }
                    }
                }

                /*
                 * In response to any other events (Events 8, 10-11, 13, 19, 23,
                 * 25-28), the local system:
                 *
                 *   - if the ConnectRetryTimer is running, stops and resets the
                 *     ConnectRetryTimer (sets to zero),
                 *
                 *   - if the DelayOpenTimer is running, stops and resets the
                 *     DelayOpenTimer (sets to zero),
                 *
                 *   - releases all BGP resources,
                 *
                 *   - drops the TCP connection,
                 *
                 *   - increments the ConnectRetryCounter by 1,
                 *
                 *   - performs peer oscillation damping if the DampPeerOscillations
                 *     attribute is set to True, and
                 *
                 *   - changes its state to Idle.
                 */
                FsmEvent::Connection(connection_event) => {
                    let title = connection_event.title();
                    match connection_event {
                        // This is unexpected since DelayOpen isn't implemented.
                        //
                        // A new connection arrives via TcpConnectionAcked
                        // or TcpConnectionConfirmed without its recv loop
                        // running, i.e. no inbound messages are read from the
                        // connection until the recv loop thread is started by
                        // register_conn(). Since we don't read from the event
                        // queue between registering a new connection and moving
                        // into OpenSent (upon Open send success) or Idle (upon
                        // Open send error), there isn't a chance for Messages
                        // from a new connection to be read while in Connect.
                        //
                        // If/when we implement DelayOpen, this is where we
                        // need to handle Open messages while DelayOpenTimer is
                        // running (enabled && !expired). We'll also need to
                        // hang onto the new connection between new connection
                        // and DelayOpenExpires events.
                        //
                        // Note: Connection ID validation is not performed here
                        // because we don't expect Messages for any connections,
                        // so we always transition to Idle on any message. When
                        // DelayOpen is added, we'll need to validate conn_id
                        // against the connection before processing it.
                        ConnectionEvent::Message { msg, ref conn_id } => {
                            lock!(self.message_history)
                                .receive(msg.clone(), *conn_id);
                            let title = msg.title();

                            if let Message::Notification(ref n) = msg {
                                session_log_lite!(
                                    self,
                                    warn,
                                    "rx {title} message (conn_id: {}), fsm transition to idle",
                                    conn_id.short();
                                    "message" => title,
                                    "message_contents" => format!("{n}")
                                );
                                self.bump_msg_counter(msg.kind(), false);
                                self.stop(
                                    None,
                                    None,
                                    StopReason::NotificationReceived,
                                );
                                return FsmState::Idle;
                            }

                            session_log_lite!(
                                self,
                                warn,
                                "rx unexpected {title} message (conn_id: {}), fsm transition to idle",
                                conn_id.short();
                                "message" => msg.title(),
                                "message_contents" => format!("{msg}")
                            );
                            self.bump_msg_counter(msg.kind(), true);
                            session_timer!(self, connect_retry).stop();
                            return FsmState::Idle;
                        }

                        // Events 8 (AutomaticStop, unused), 10-11, 13
                        ConnectionEvent::HoldTimerExpires(ref conn_id)
                        | ConnectionEvent::KeepaliveTimerExpires(ref conn_id)
                        | ConnectionEvent::DelayOpenTimerExpires(ref conn_id) =>
                        {
                            // Stop the specific timer that fired
                            if let Some(conn) = self.get_conn(conn_id) {
                                match connection_event {
                                    ConnectionEvent::HoldTimerExpires(_) => {
                                        conn_timer!(conn, hold).stop();
                                    }
                                    ConnectionEvent::KeepaliveTimerExpires(
                                        _,
                                    ) => {
                                        conn_timer!(conn, keepalive).stop();
                                    }
                                    ConnectionEvent::DelayOpenTimerExpires(
                                        _,
                                    ) => {
                                        conn_timer!(conn, delay_open).stop();
                                    }
                                    _ => {}
                                }
                            }

                            session_log_lite!(
                                self,
                                warn,
                                "BUG: connection fsm event {title} (conn_id {}) not expected in this state, ignoring",
                                conn_id.short()
                            );

                            continue;
                        }

                        ConnectionEvent::TcpConnectionFails(ref conn_id)
                        | ConnectionEvent::ParseError { ref conn_id, .. } => {
                            // Connect doesn't own a connection, so this can't
                            // be related to the current FSM. Log and ignore.
                            // Note: If we add support for DelayOpen, we could
                            //       own a BgpConnection while DelayOpenTimer is
                            //       running. This would need to be updated to
                            //       do conn_id validation.
                            session_log_lite!(
                                self,
                                debug,
                                "{} (conn_id: {}) in Connect state, ignoring",
                                connection_event.title(),
                                conn_id.short()
                            );
                            continue;
                        }
                    }
                }
            }
        }
    }

    /// Trying to acquire peer by listening for and accepting a TCP connection.
    /// Passive peers only ever live in Active while waiting for connections to
    /// complete; they should never transition to Connect.
    /// The only time non Notification messages are handled in Active is when
    /// an Open is received while DelayOpenTimer is running. DelayOpen is not
    /// currently implemented, so for now we don't have special handling here.
    /// Note: ConnectRetryTimer needs to be stopped before any state transitions
    /// occur. ConnectRetryTimer is used to trigger a new outbound connection
    /// attempt for non-passive peers while in Active or Connect states, but
    /// should be stopped before transitioning into other FSM states. Outbound
    /// connection attempts are also made in Idle for non-passive peers, but
    /// in Idle this is triggered by a ManualStart/Reset event or upon an
    /// IdleHoldTimeExpires event, rather than ConnectRetryTimerExpires. This
    /// is important because in "later" FSM states, a ConnectRetryTimerExpires
    /// event is considered an FSM error that triggers a Notification and an FSM
    /// transition back to idle. So we need to get it right.
    fn fsm_active(&self, event_rx: &Receiver<FsmEvent<Cnx>>) -> FsmState<Cnx> {
        loop {
            // Check to see if a shutdown has been requested.
            if self.shutdown_state.is_requested() {
                return FsmState::Idle;
            }

            let event = recv_event_loop!(self, event_rx, lite);

            // The Dispatcher thread is running independently and will hand off
            // any inbound connections via a Connected event. So pretty much all
            // we need to do is sit and wait for that event or for timers to pop
            match event {
                FsmEvent::Admin(admin_event) => match admin_event {
                    /*
                     * In response to a ManualStop event (Event 2), the local system:
                     *
                     *   - If the DelayOpenTimer is running and the
                     *     SendNOTIFICATIONwithoutOPEN session attribute is set, the
                     *     local system sends a NOTIFICATION with a Cease,
                     *
                     *   - releases all BGP resources including stopping the
                     *     DelayOpenTimer
                     *
                     *   - drops the TCP connection,
                     *
                     *   - sets ConnectRetryCounter to zero,
                     *
                     *   - stops the ConnectRetryTimer and sets the ConnectRetryTimer to
                     *     zero, and
                     *
                     *   - changes its state to Idle.
                     */
                    AdminEvent::ManualStop => {
                        session_log_lite!(
                            self,
                            info,
                            "rx {}, fsm transition to idle",
                            admin_event.title()
                        );
                        self.stop(None, None, StopReason::Shutdown);
                        return FsmState::Idle;
                    }

                    AdminEvent::Reset => {
                        session_log_lite!(
                            self,
                            info,
                            "rx {}, fsm transition to idle",
                            admin_event.title()
                        );
                        self.stop(None, None, StopReason::Reset);
                        return FsmState::Idle;
                    }

                    // We are already running, so ManualStart is a no-op.
                    // The rest of the admin events are only relevant in Established
                    AdminEvent::ManualStart
                    | AdminEvent::Announce(_)
                    | AdminEvent::ShaperChanged(_)
                    | AdminEvent::ExportPolicyChanged(_)
                    | AdminEvent::CheckerChanged(_)
                    | AdminEvent::SendRouteRefresh(_)
                    | AdminEvent::ReAdvertiseRoutes(_) => {
                        let title = admin_event.title();
                        session_log_lite!(
                            self,
                            warn,
                            "unexpected admin fsm event {title}, ignoring";
                            "event" => title
                        );
                        continue;
                    }
                },

                /*
                 * In response to any other event (Events 8, 10-11, 13, 19, 23,
                 * 25-28), the local system:
                 *
                 *   - sets the ConnectRetryTimer to zero,
                 *
                 *   - releases all BGP resources,
                 *
                 *   - drops the TCP connection,
                 *
                 *   - increments the ConnectRetryCounter by one,
                 *
                 *   - (optionally) performs peer oscillation damping if the
                 *     DampPeerOscillations attribute is set to TRUE, and
                 *
                 *   - changes its state to Idle.
                 */
                FsmEvent::Connection(connection_event) => {
                    match connection_event {
                        // This is unexpected since DelayOpen isn't implemented.
                        //
                        // A new connection arrives via TcpConnectionAcked
                        // or TcpConnectionConfirmed without its recv loop
                        // running, i.e. no inbound messages are read from the
                        // connection until the recv loop thread is started by
                        // register_conn(). Since we don't read from the event
                        // queue between registering a new connection and moving
                        // into OpenSent (upon Open send success) or Idle (upon
                        // Open send error), there isn't a chance for Messages
                        // from a new connection to be read while in Connect.
                        //
                        // If/when we implement DelayOpen, this is where we
                        // need to handle Open messages while DelayOpenTimer
                        // is running (enabled && !expired). We'll also need to
                        // hang onto the new connection between new connection
                        // and DelayOpenExpires events.
                        //
                        // Note: Connection ID validation is not performed here
                        // because we don't expect Messages for any connections,
                        // so we always transition to Idle on any message. When
                        // DelayOpen is added, we'll need to validate conn_id
                        // against the connection before processing it.
                        ConnectionEvent::Message { msg, ref conn_id } => {
                            lock!(self.message_history)
                                .receive(msg.clone(), *conn_id);
                            let title = msg.title();

                            if let Message::Notification(ref n) = msg {
                                session_log_lite!(
                                    self,
                                    warn,
                                    "rx {title} message (conn_id: {}), fsm transition to idle",
                                    conn_id.short();
                                    "message" => title,
                                    "message_contents" => format!("{n}")
                                );
                                self.bump_msg_counter(msg.kind(), false);
                            } else {
                                session_log_lite!(
                                    self,
                                    warn,
                                    "rx unexpected {title} message (conn_id: {}), fsm transition to idle",
                                    conn_id.short();
                                    "message" => msg.title(),
                                    "message_contents" => format!("{msg}")
                                );
                                self.bump_msg_counter(msg.kind(), true);
                            }

                            session_timer!(self, connect_retry).stop();
                            self.counters
                                .connection_retries
                                .fetch_add(1, Ordering::Relaxed);

                            return FsmState::Idle;
                        }

                        // Events 8 (Automatic Stop), 10, 13
                        ConnectionEvent::HoldTimerExpires(ref conn_id) => {
                            let Some(conn) = self.get_conn(conn_id) else {
                                continue;
                            };
                            if !conn_timer!(conn, hold).enabled() {
                                continue;
                            }
                            conn_timer!(conn, hold).stop();

                            session_log_lite!(
                                self,
                                warn,
                                "BUG: rx connection fsm event {} (conn_id: {}), not expected in this state, ignoring",
                                connection_event.title(),
                                conn_id.short()
                            );

                            continue;
                        }

                        // RFC 4271 FSM Event 11
                        ConnectionEvent::KeepaliveTimerExpires(ref conn_id) => {
                            let Some(conn) = self.get_conn(conn_id) else {
                                continue;
                            };
                            if !conn_timer!(conn, keepalive).enabled() {
                                continue;
                            }
                            conn_timer!(conn, keepalive).stop();

                            session_log_lite!(
                                self,
                                warn,
                                "BUG: rx connection fsm event {} (conn_id: {}), not expected in this state, ignoring",
                                connection_event.title(),
                                conn_id.short()
                            );

                            continue;
                        }

                        ConnectionEvent::DelayOpenTimerExpires(ref conn_id) => {
                            if let Some(conn) = self.get_conn(conn_id)
                                && !conn_timer!(conn, delay_open).enabled()
                            {
                                continue;
                            }
                            session_log_lite!(
                                self,
                                warn,
                                "rx connection fsm event {} (conn_id: {}), but not allowed in this state. ignoring..",
                                connection_event.title(),
                                conn_id.short()
                            );

                            continue;
                        }

                        ConnectionEvent::TcpConnectionFails(ref conn_id)
                        | ConnectionEvent::ParseError { ref conn_id, .. } => {
                            // Active doesn't own a connection, so this can't
                            // be related to the current FSM. Log and ignore.
                            // Note: If we add support for DelayOpen, we could
                            //       own a BgpConnection while DelayOpenTimer is
                            //       running. This would need to be updated to
                            //       do conn_id validation.
                            session_log_lite!(
                                self,
                                debug,
                                "{} (conn_id: {}) in Active state, ignoring",
                                connection_event.title(),
                                conn_id.short()
                            );
                            continue;
                        }
                    }
                }

                FsmEvent::Session(session_event) => match session_event {
                    /*
                     * In response to a ConnectRetryTimer_Expires event (Event 9), the
                     * local system:
                     *
                     *   - restarts the ConnectRetryTimer (with initial value),
                     *
                     *   - initiates a TCP connection to the other BGP peer,
                     *
                     *   - continues to listen for a TCP connection that may be initiated
                     *     by a remote BGP peer, and
                     *
                     *   - changes its state to Connect.
                     */
                    SessionEvent::ConnectRetryTimerExpires => {
                        if !session_timer!(self, connect_retry).enabled() {
                            continue;
                        }
                        // RFC 4271 says that in Idle the FSM should restart the
                        // ConnectRetryTimer "In response to a
                        // ManualStart_with_PassiveTcpEstablishment event" even
                        // though it also says that in Active the FSM should
                        // react to a ConnectRetryTimerExpires event by
                        // transitioning to Connect and attempting a new
                        // outbound TCP session, which is exactly the opposite
                        // of what you want to do for a passive peer.
                        if lock!(self.session).passive_tcp_establishment {
                            session_log_lite!(
                                self,
                                info,
                                "rx {} but peer is configured as passive, staying in active",
                                session_event.title()
                            );
                            session_timer!(self, connect_retry).stop();
                            continue;
                        }

                        session_log_lite!(
                            self,
                            info,
                            "rx {}, fsm transition to connect",
                            session_event.title()
                        );

                        self.counters
                            .connection_retries
                            .fetch_add(1, Ordering::Relaxed);
                        session_timer!(self, connect_retry).restart();

                        return FsmState::Connect;
                    }

                    // The Dispatcher has accepted a TCP connection initiated by
                    // the peer.
                    SessionEvent::TcpConnectionAcked(accepted) => {
                        let accepted = Arc::new(accepted);
                        session_log!(
                            self,
                            info,
                            &accepted,
                            "accepted inbound connection from {}",
                            accepted.peer()
                        );

                        self.counters
                            .passive_connections_accepted
                            .fetch_add(1, Ordering::Relaxed);

                        session_timer!(self, connect_retry).stop();

                        if let Err(e) = self.send_open(&accepted) {
                            session_log!(
                                self,
                                error,
                                &accepted,
                                "failed to send open, fsm transition to idle";
                                "error" => format!("{e}")
                            );
                            return FsmState::Idle;
                        }

                        if let Err(e) =
                            self.register_conn(Arc::clone(&accepted))
                        {
                            session_log!(
                                self,
                                error,
                                &accepted,
                                "failed to register connection, fsm transition to idle";
                                "error" => InlineErrorChain::new(&e)
                            );
                            return FsmState::Idle;
                        }

                        conn_timer!(&accepted, hold).restart();

                        return FsmState::OpenSent(accepted);
                    }

                    // An outbound connection we initiated has been accepted by
                    // the peer. Outbound connections aren't allowed in Active
                    // state, so this shouldn't happen. However, if it does then
                    // it's likely a timing thing as a result of improper
                    // Connector handling (not dropping the TcpStream).
                    SessionEvent::TcpConnectionConfirmed(confirmed) => {
                        session_log!(
                            self,
                            info,
                            confirmed,
                            "outbound connection to peer {} (conn_id: {}) accepted, but not allowed in {}",
                            confirmed.peer(),
                            confirmed.id().short(),
                            self.state()
                        );
                        self.counters
                            .active_connections_declined
                            .fetch_add(1, Ordering::Relaxed);
                        self.stop(
                            Some(&confirmed),
                            None,
                            StopReason::ConnectionRejected,
                        );
                        continue;
                    }

                    SessionEvent::IdleHoldTimerExpires => {
                        if !session_timer!(self, idle_hold).enabled() {
                            continue;
                        }
                        session_log_lite!(
                            self,
                            warn,
                            "rx session fsm event {}, but not allowed in {}. ignoring..",
                            session_event.title(),
                            self.state()
                        );
                        continue;
                    }
                },
            };
        }
    }

    /// Waiting for open message from peer.
    fn fsm_open_sent(
        &self,
        event_rx: &Receiver<FsmEvent<Cnx>>,
        conn: Arc<Cnx>,
    ) -> FsmState<Cnx> {
        let om = loop {
            // Check to see if a shutdown has been requested.
            if self.shutdown_state.is_requested() {
                return FsmState::Idle;
            }

            let event = recv_event_loop!(self, event_rx, conn, conn);

            // The main thing we really care about in the open sent state is
            // receiving a reciprocal open message from the peer.
            match event {
                FsmEvent::Admin(admin_event) => match admin_event {
                    /*
                     * If a ManualStop event (Event 2) is issued in the OpenSent state,
                     * the local system:
                     *
                     *   - sends the NOTIFICATION with a Cease,
                     *
                     *   - sets the ConnectRetryTimer to zero,
                     *
                     *   - releases all BGP resources,
                     *
                     *   - drops the TCP connection,
                     *
                     *   - sets the ConnectRetryCounter to zero, and
                     *
                     *   - changes its state to Idle.
                     */
                    AdminEvent::ManualStop => {
                        session_log!(
                            self,
                            info,
                            conn,
                            "rx {}, fsm transition to idle",
                            admin_event.title()
                        );
                        self.stop(Some(&conn), None, StopReason::Shutdown);
                        return FsmState::Idle;
                    }

                    // Follow ManualStop logic, but with the appropriate ErrorSubcode
                    AdminEvent::Reset => {
                        session_log!(
                            self,
                            info,
                            conn,
                            "rx {}, fsm transition to idle",
                            admin_event.title();
                        );
                        self.stop(Some(&conn), None, StopReason::Reset);
                        return FsmState::Idle;
                    }

                    // We are already running, so ManualStart is a no-op.
                    // The rest of the admin events are only relevant in Established
                    AdminEvent::ManualStart
                    | AdminEvent::Announce(_)
                    | AdminEvent::ShaperChanged(_)
                    | AdminEvent::ExportPolicyChanged(_)
                    | AdminEvent::CheckerChanged(_)
                    | AdminEvent::SendRouteRefresh(_)
                    | AdminEvent::ReAdvertiseRoutes(_) => {
                        let title = admin_event.title();
                        session_log!(
                            self,
                            warn,
                            conn,
                            "unexpected admin fsm event {title}, ignoring";
                            "event" => title
                        );
                        continue;
                    }
                },

                /*
                 * In response to any other event (Events 9, 11-13, 20, 25-28), the
                 * local system:
                 *
                 *   - sends the NOTIFICATION with the Error Code Finite State
                 *     Machine Error,
                 *
                 *   - sets the ConnectRetryTimer to zero,
                 *
                 *   - releases all BGP resources,
                 *
                 *   - drops the TCP connection,
                 *
                 *   - increments the ConnectRetryCounter by 1,
                 *
                 *   - (optionally) performs peer oscillation damping if the
                 *     DampPeerOscillations attribute is set to TRUE, and
                 *
                 *   - changes its state to Idle.
                 */
                FsmEvent::Session(session_event) => match session_event {
                    // RFC 4271 FSM Event 9
                    SessionEvent::ConnectRetryTimerExpires => {
                        if !session_timer!(self, connect_retry).enabled() {
                            continue;
                        }
                        session_timer!(self, connect_retry).stop();
                        let title = session_event.title();
                        session_log!(
                            self,
                            warn,
                            conn,
                            "BUG: {title} event not expected in this state (conn_id: {}), ignoring",
                            conn.id().short();
                            "event" => title
                        );
                        continue;
                    }

                    // RFC 4271 FSM Event 13
                    SessionEvent::IdleHoldTimerExpires => {
                        if !session_timer!(self, idle_hold).enabled() {
                            continue;
                        }
                        session_timer!(self, idle_hold).stop();
                        let title = session_event.title();
                        session_log!(
                            self,
                            warn,
                            conn,
                            "BUG: {title} event not expected in this state (conn_id: {}), ignoring",
                            conn.id().short();
                            "event" => title
                        );
                        continue;
                    }

                    /*
                     * If a TcpConnection_Valid (Event 14), Tcp_CR_Acked (Event 16), or a
                     * TcpConnectionConfirmed event (Event 17) is received, a second TCP
                     * connection may be in progress.  This second TCP connection is
                     * tracked per Connection Collision processing (Section 6.8) until an
                     * OPEN message is received.
                     */
                    SessionEvent::TcpConnectionAcked(new)
                    | SessionEvent::TcpConnectionConfirmed(new) => {
                        let new = Arc::new(new);
                        let new_direction = new.direction();
                        if new_direction == conn.direction() {
                            collision_log!(
                                self,
                                error,
                                &new,
                                &conn,
                                "rejected new {new_direction} connection ({}): multiple {new_direction} connections not allowed",
                                new.id().short()
                            );
                            let declined = match new_direction {
                                ConnectionDirection::Inbound => {
                                    &self.counters.passive_connections_declined
                                }
                                ConnectionDirection::Outbound => {
                                    &self.counters.active_connections_declined
                                }
                            };
                            declined.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }

                        collision_log!(
                            self,
                            info,
                            &new,
                            &conn,
                            "collision detected: new {new_direction} connection from {} (conn_id: {})",
                            new.peer(),
                            new.id().short()
                        );

                        match new_direction {
                            ConnectionDirection::Inbound => {
                                self.counters
                                    .passive_connections_accepted
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            ConnectionDirection::Outbound => {
                                self.counters
                                    .active_connections_accepted
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }

                        if let Err(e) = self.send_open(&new) {
                            collision_log!(
                                self,
                                error,
                                &new,
                                &conn,
                                "error sending open to new conn, continue with open conn";
                                "error" => format!("{e}")
                            );
                            // Stop the new connection since it failed to
                            // send Open. This unregisters the connection
                            // and prevents future attempts to send on the
                            // already-closed connection.
                            self.stop(Some(&new), None, StopReason::IoError);
                            continue;
                        }

                        if let Err(e) = self.register_conn(Arc::clone(&new)) {
                            collision_log!(
                                self,
                                error,
                                &new,
                                &conn,
                                "failed to register new connection in collision, stopping new conn";
                                "error" => InlineErrorChain::new(&e)
                            );
                            self.stop(Some(&new), None, StopReason::IoError);
                            continue;
                        }

                        conn_timer!(&new, hold).restart();

                        return FsmState::ConnectionCollision(
                            CollisionPair::OpenSent(conn, new),
                        );
                    }
                },

                FsmEvent::Connection(connection_event) => {
                    match connection_event {
                        ConnectionEvent::Message { msg, ref conn_id } => {
                            lock!(self.message_history)
                                .receive(msg.clone(), *conn_id);

                            if !self.validate_active_connection(
                                conn_id,
                                &conn,
                                msg.title(),
                            ) {
                                self.bump_msg_counter(msg.kind(), true);
                                continue;
                            }

                            // RFC 4271 FSM Event 19
                            if let Message::Open(om) = msg {
                                self.counters
                                    .opens_received
                                    .fetch_add(1, Ordering::Relaxed);
                                break om;
                            }

                            session_timer!(self, connect_retry).stop();

                            session_log!(
                                self,
                                warn,
                                conn,
                                "rx unexpected {} message (conn_id: {}), fsm transition to idle",
                                msg.title(),
                                conn_id.short();
                                "message" => msg.title(),
                                "message_contents" => format!("{msg}")
                            );
                            self.bump_msg_counter(msg.kind(), true);
                            self.stop(Some(&conn), None, StopReason::FsmError);

                            return FsmState::Idle;
                        }

                        /*
                         * If the HoldTimer_Expires (Event 10), the local system:
                         *
                         *   - sends a NOTIFICATION message with the error code Hold Timer
                         *     Expired,
                         *
                         *   - sets the ConnectRetryTimer to zero,
                         *
                         *   - releases all BGP resources,
                         *
                         *   - drops the TCP connection,
                         *
                         *   - increments the ConnectRetryCounter,
                         *
                         *   - (optionally) performs peer oscillation damping if the
                         *     DampPeerOscillations attribute is set to TRUE, and
                         *
                         *   - changes its state to Idle.
                         */
                        ConnectionEvent::HoldTimerExpires(ref conn_id) => {
                            if !conn_timer!(conn, hold).enabled() {
                                continue;
                            }
                            let title = connection_event.title();
                            match self.get_conn(conn_id) {
                                Some(connection) => {
                                    if connection.id() == conn.id() {
                                        session_log!(
                                            self,
                                            warn,
                                            conn,
                                            "rx {title} (conn_id: {}), fsm transition to idle",
                                            conn_id.short();
                                            "event" => title
                                        );
                                    } else {
                                        session_log!(
                                            self,
                                            warn,
                                            conn,
                                            "rx {title} for known connection (conn_id: {}) that's unexpected in this state? closing conn",
                                            conn_id.short();
                                        );
                                        self.stop(
                                            Some(&connection),
                                            None,
                                            StopReason::FsmError,
                                        );
                                        continue;
                                    }
                                }
                                None => {
                                    session_log!(
                                        self,
                                        warn,
                                        conn,
                                        "rx {title} for unknown connection (conn_id: {}), ignoring..",
                                        conn_id.short();
                                    );
                                    continue;
                                }
                            };
                            self.stop(
                                Some(&conn),
                                None,
                                StopReason::HoldTimeExpired,
                            );
                            return FsmState::Idle;
                        }

                        // RFC 4271 FSM Event 11
                        ConnectionEvent::KeepaliveTimerExpires(ref conn_id) => {
                            if !conn_timer!(conn, keepalive).enabled() {
                                continue;
                            }
                            let title = connection_event.title();
                            match self.get_conn(conn_id) {
                                Some(connection) => {
                                    if connection.id() == conn.id() {
                                        session_log!(
                                            self,
                                            warn,
                                            conn,
                                            "rx {title} (conn_id: {}) but event not allowed in this state, fsm transition to idle",
                                            conn_id.short();
                                            "event" => title
                                        );
                                    } else {
                                        session_log!(
                                            self,
                                            warn,
                                            conn,
                                            "rx {title} for known connection (conn_id: {}) that's unexpected in this state? closing conn",
                                            conn_id.short()
                                        );
                                        self.stop(
                                            Some(&connection),
                                            None,
                                            StopReason::FsmError,
                                        );
                                        continue;
                                    }
                                }
                                None => {
                                    session_log!(self, warn, conn,
                                        "rx {title} for unknown connection (conn_id: {}), ignoring..",
                                        conn_id.short();
                                    );
                                    continue;
                                }
                            };
                            self.stop(Some(&conn), None, StopReason::FsmError);
                            return FsmState::Idle;
                        }

                        // RFC 4271 FSM Event 12
                        ConnectionEvent::DelayOpenTimerExpires(ref conn_id) => {
                            if !conn_timer!(conn, delay_open).enabled() {
                                continue;
                            }
                            let title = connection_event.title();
                            match self.get_conn(conn_id) {
                                Some(connection) => {
                                    if connection.id() == conn.id() {
                                        session_log!(
                                            self,
                                            warn,
                                            conn,
                                            "rx {title} (conn_id: {}) but event not allowed in this state, fsm transition to idle",
                                            conn_id.short();
                                            "event" => title
                                        );
                                    } else {
                                        session_log!(
                                            self,
                                            warn,
                                            conn,
                                            "rx {title} for known connection (conn_id: {}) that's unexpected in this state? closing conn",
                                            conn_id.short()
                                        );
                                        self.stop(
                                            Some(&connection),
                                            None,
                                            StopReason::FsmError,
                                        );
                                        continue;
                                    }
                                }
                                None => {
                                    session_log!(
                                        self,
                                        warn,
                                        conn,
                                        "rx {title} for unknown connection (conn_id: {}), ignoring..",
                                        conn_id.short()
                                    );
                                    continue;
                                }
                            };
                            self.stop(Some(&conn), None, StopReason::FsmError);
                            return FsmState::Idle;
                        }

                        ConnectionEvent::ParseError {
                            ref conn_id,
                            ref error,
                        } => {
                            if !self.validate_active_connection(
                                conn_id,
                                &conn,
                                connection_event.title(),
                            ) {
                                continue;
                            }

                            // In OpenSent state, all parse errors are fatal.
                            // We haven't completed the handshake yet.
                            let (error_code, error_subcode) =
                                error.error_codes();
                            session_log!(
                                self,
                                warn,
                                conn,
                                "rx {} (conn_id: {}): {}, fsm transition to idle",
                                connection_event.title(), conn_id.short(), error;
                                "error_code" => format!("{error_code:?}"),
                                "error_subcode" => format!("{error_subcode:?}")
                            );
                            let stop_reason = StopReason::ParseError {
                                error_code,
                                error_subcode,
                            };

                            session_timer!(self, connect_retry).stop();
                            self.stop(Some(&conn), None, stop_reason);

                            return FsmState::Idle;
                        }

                        ConnectionEvent::TcpConnectionFails(ref conn_id) => {
                            if !self.validate_active_connection(
                                conn_id,
                                &conn,
                                connection_event.title(),
                            ) {
                                continue;
                            }

                            session_log!(
                                self,
                                warn,
                                conn,
                                "rx {} (conn_id: {}), fsm transition to idle",
                                connection_event.title(), conn_id.short();
                            );
                            self.stop(Some(&conn), None, StopReason::IoError);
                            return FsmState::Idle;
                        }
                    }
                }
            }
        };

        /*
         * If the BGP message header checking (Event 21) or OPEN message
         * checking detects an error (Event 22)(see Section 6.2), the local
         * system:
         *
         * - sends a NOTIFICATION message with the appropriate error code,
         *
         * - sets the ConnectRetryTimer to zero,
         *
         * - releases all BGP resources,
         *
         * - drops the TCP connection,
         *
         * - increments the ConnectRetryCounter by 1,
         *
         * - (optionally) performs peer oscillation damping if the
         *   DampPeerOscillations attribute is TRUE, and
         *
         * - changes its state to Idle.
         */
        if let Err(e) = self.handle_open(&conn, &om) {
            session_log!(
                self,
                warn,
                conn,
                "failed to handle open message, fsm transition to idle";
                "error" => format!("{e}")
            );
            self.stop(None, None, StopReason::UnacceptableOpen);
            return FsmState::Idle;
        }

        /*
         * When an OPEN message is received, all fields are checked for
         * correctness.  If there are no errors in the OPEN message (Event
         * 19), the local system:
         *
         *   - resets the DelayOpenTimer to zero,
         *
         *   - sets the BGP ConnectRetryTimer to zero,
         *
         *   - sends a KEEPALIVE message, and
         *
         *   - sets a KeepaliveTimer (via the text below)
         *
         *   - sets the HoldTimer according to the negotiated value (see
         *     Section 4.2),
         *
         *   - changes its state to OpenConfirm.
         */

        // ACK the open with a keepalive and transition to open confirm.
        self.send_keepalive(&conn);

        session_timer!(self, connect_retry).stop();
        // hold_timer set in handle_open(), enable it here
        conn_timer!(conn, hold).enable();

        let caps = om.get_capabilities();
        let (ipv4_unicast, ipv6_unicast) = active_afi!(self, caps);

        let pc = PeerConnection {
            conn,
            id: om.id,
            asn: om.asn(),
            caps,
            ipv4_unicast,
            ipv6_unicast,
        };

        // Upgrade this connection from Partial to Full in the registry
        lock!(self.connection_registry).upgrade_to_full(pc.clone());

        FsmState::OpenConfirm(pc)
    }

    /// Waiting for keepalive or notification from peer.
    fn fsm_open_confirm(
        &self,
        event_rx: &Receiver<FsmEvent<Cnx>>,
        pc: PeerConnection<Cnx>,
    ) -> FsmState<Cnx> {
        // Check to see if a shutdown has been requested.
        if self.shutdown_state.is_requested() {
            return FsmState::Idle;
        }

        let event = recv_event_return!(
            self,
            event_rx,
            FsmState::OpenConfirm(pc),
            pc.conn
        );

        match event {
            FsmEvent::Admin(admin_event) => match admin_event {
                /*
                 * In response to a ManualStop event (Event 2) initiated by the
                 * operator, the local system:
                 *
                 *   - sends the NOTIFICATION message with a Cease,
                 *
                 *   - releases all BGP resources,
                 *
                 *   - drops the TCP connection,
                 *
                 *   - sets the ConnectRetryCounter to zero,
                 *
                 *   - sets the ConnectRetryTimer to zero, and
                 *
                 *   - changes its state to Idle.
                 */
                AdminEvent::ManualStop => {
                    session_log!(
                        self,
                        info,
                        pc.conn,
                        "rx {}, fsm transition to idle",
                        admin_event.title();
                    );
                    self.stop(Some(&pc.conn), None, StopReason::Shutdown);
                    FsmState::Idle
                }

                // Follow ManualStop logic, but with the appropriate ErrorSubcode
                AdminEvent::Reset => {
                    session_log!(
                        self,
                        info,
                        pc.conn,
                        "rx {}, fsm transition to idle",
                        admin_event.title();
                    );
                    self.stop(Some(&pc.conn), None, StopReason::Reset);
                    FsmState::Idle
                }

                AdminEvent::Announce(_)
                | AdminEvent::ShaperChanged(_)
                | AdminEvent::ExportPolicyChanged(_)
                | AdminEvent::CheckerChanged(_)
                | AdminEvent::ManualStart
                | AdminEvent::SendRouteRefresh(_)
                | AdminEvent::ReAdvertiseRoutes(_) => {
                    let title = admin_event.title();
                    session_log!(
                        self,
                        warn,
                        pc.conn,
                        "unexpected admin fsm event {title}, ignoring";
                        "event" => title
                    );
                    FsmState::OpenConfirm(pc)
                }
            },

            /*
             * In response to any other event (Events 9, 12-13, 20, 27-28), the
             * local system:
             *
             *   - sends a NOTIFICATION with a code of Finite State Machine
             *     Error,
             *   - sets the ConnectRetryTimer to zero,
             *
             *   - releases all BGP resources,
             *
             *   - drops the TCP connection,
             *
             *   - increments the ConnectRetryCounter by 1,
             *
             *   - (optionally) performs peer oscillation damping if the
             *     DampPeerOscillations attribute is set to TRUE, and
             *
             *   - changes its state to Idle.
             */
            FsmEvent::Connection(connection_event) => match connection_event {
                /*
                 * If the HoldTimer_Expires event (Event 10) occurs before a
                 * KEEPALIVE message is received, the local system:
                 *
                 *   - sends the NOTIFICATION message with the Error Code Hold Timer
                 *     Expired,
                 *
                 *   - sets the ConnectRetryTimer to zero,
                 *
                 *   - releases all BGP resources,
                 *
                 *   - drops the TCP connection,
                 *
                 *   - increments the ConnectRetryCounter by 1,
                 *
                 *   - (optionally) performs peer oscillation damping if the
                 *     DampPeerOscillations attribute is set to TRUE, and
                 *
                 *   - changes its state to Idle.
                 */
                ConnectionEvent::HoldTimerExpires(ref conn_id) => {
                    if !self.validate_active_connection(
                        conn_id,
                        &pc.conn,
                        "hold timer expires",
                    ) {
                        return FsmState::OpenConfirm(pc);
                    }

                    if !conn_timer!(pc.conn, hold).enabled() {
                        return FsmState::OpenConfirm(pc);
                    }

                    session_log!(
                        self,
                        warn,
                        pc.conn,
                        "hold timer expired, fsm transition to idle"
                    );
                    self.stop(
                        Some(&pc.conn),
                        None,
                        StopReason::HoldTimeExpired,
                    );
                    FsmState::Idle
                }

                /*
                 * If the local system receives a KeepaliveTimer_Expires event (Event
                 * 11), the local system:
                 *
                 *   - sends a KEEPALIVE message,
                 *
                 *   - restarts the KeepaliveTimer, and
                 *
                 *   - remains in the OpenConfirmed state.
                 */
                ConnectionEvent::KeepaliveTimerExpires(ref conn_id) => {
                    if !self.validate_active_connection(
                        conn_id,
                        &pc.conn,
                        "keepalive timer expires",
                    ) {
                        return FsmState::OpenConfirm(pc);
                    }

                    if !conn_timer!(pc.conn, keepalive).enabled() {
                        return FsmState::OpenConfirm(pc);
                    }

                    session_log!(
                        self,
                        info,
                        pc.conn,
                        "keepalive timer expired, generate keepalive"
                    );
                    self.send_keepalive(&pc.conn);
                    FsmState::OpenConfirm(pc)
                }

                // RFC 4271 FSM Event 12
                ConnectionEvent::DelayOpenTimerExpires(ref conn_id) => {
                    if !self.validate_active_connection(
                        conn_id,
                        &pc.conn,
                        "delay open timer expires",
                    ) {
                        return FsmState::OpenConfirm(pc);
                    }

                    if !conn_timer!(pc.conn, delay_open).enabled() {
                        return FsmState::OpenConfirm(pc);
                    }

                    session_log!(
                        self,
                        warn,
                        pc.conn,
                        "delay open timer expires event not allowed in this state, fsm transition to idle"
                    );
                    self.stop(Some(&pc.conn), None, StopReason::FsmError);
                    FsmState::Idle
                }

                ConnectionEvent::Message { msg, conn_id } => {
                    lock!(self.message_history).receive(msg.clone(), conn_id);

                    if !self.validate_active_connection(
                        &conn_id,
                        &pc.conn,
                        msg.title(),
                    ) {
                        self.bump_msg_counter(msg.kind(), true);
                        return FsmState::OpenConfirm(pc);
                    }

                    // The peer has ACK'd our open message with a keepalive. Start the
                    // session timers and enter session setup.
                    if let Message::KeepAlive = msg {
                        conn_timer!(pc.conn, hold).restart();
                        conn_timer!(pc.conn, keepalive).restart();
                        self.bump_msg_counter(msg.kind(), false);
                        return FsmState::SessionSetup(pc);
                    }

                    /*
                     * If the local system receives a TcpConnectionFails event (Event 18)
                     * from the underlying TCP or a NOTIFICATION message (Event 25), the
                     * local system:
                     *
                     *   - sets the ConnectRetryTimer to zero,
                     *
                     *   - releases all BGP resources,
                     *
                     *   - drops the TCP connection,
                     *
                     *   - increments the ConnectRetryCounter by 1,
                     *
                     *   - (optionally) performs peer oscillation damping if the
                     *     DampPeerOscillations attribute is set to TRUE, and
                     *
                     *   - changes its state to Idle.
                     */
                    if let Message::Notification(_) = msg {
                        session_log!(
                            self,
                            warn,
                            pc.conn,
                            "{} received (conn_id: {}), fsm transition to idle",
                            msg.title(),
                            conn_id.short();
                            "message" => "notification",
                            "message_contents" => format!("{msg}")
                        );
                        self.bump_msg_counter(msg.kind(), false);
                        self.stop(
                            Some(&pc.conn),
                            None,
                            StopReason::NotificationReceived,
                        );
                        return FsmState::Idle;
                    }

                    session_log!(
                        self,
                        warn,
                        pc.conn,
                        "unexpected {} received (conn_id: {}), fsm transition to idle",
                        msg.title(),
                        conn_id.short();
                        "message" => msg.title(),
                        "message_contents" => format!("{msg}")
                    );
                    self.bump_msg_counter(msg.kind(), true);
                    self.stop(Some(&pc.conn), None, StopReason::FsmError);
                    FsmState::Idle
                }

                ConnectionEvent::ParseError {
                    ref conn_id,
                    ref error,
                } => {
                    if !self.validate_active_connection(
                        conn_id,
                        &pc.conn,
                        connection_event.title(),
                    ) {
                        return FsmState::OpenConfirm(pc);
                    }

                    // In OpenConfirm state, all parse errors are fatal.
                    // We haven't completed the handshake yet.
                    let (error_code, error_subcode) = error.error_codes();
                    session_log!(
                        self,
                        warn,
                        pc.conn,
                        "rx {} (conn_id: {}): {}, fsm transition to idle",
                        connection_event.title(), conn_id.short(), error;
                        "error_code" => format!("{error_code:?}"),
                        "error_subcode" => format!("{error_subcode:?}")
                    );
                    let stop_reason = StopReason::ParseError {
                        error_code,
                        error_subcode,
                    };

                    session_timer!(self, connect_retry).stop();
                    self.stop(Some(&pc.conn), None, stop_reason);
                    FsmState::Idle
                }

                ConnectionEvent::TcpConnectionFails(ref conn_id) => {
                    if !self.validate_active_connection(
                        conn_id,
                        &pc.conn,
                        connection_event.title(),
                    ) {
                        return FsmState::OpenConfirm(pc);
                    }

                    session_log!(
                        self,
                        warn,
                        pc.conn,
                        "rx {} (conn_id: {}), fsm transition to idle",
                        connection_event.title(), conn_id.short();
                    );
                    self.stop(Some(&pc.conn), None, StopReason::IoError);
                    FsmState::Idle
                }
            },

            FsmEvent::Session(session_event) => match session_event {
                // RFC 4271 FSM Event 9
                SessionEvent::ConnectRetryTimerExpires => {
                    if !session_timer!(self, connect_retry).enabled() {
                        return FsmState::OpenConfirm(pc);
                    }
                    session_timer!(self, connect_retry).stop();
                    let title = session_event.title();
                    session_log!(
                        self,
                        warn,
                        pc.conn,
                        "BUG: {title} event not expected in this state (conn_id: {}), ignoring",
                        pc.conn.id().short();
                        "event" => title
                    );
                    FsmState::OpenConfirm(pc)
                }

                // RFC 4271 FSM Event 13
                SessionEvent::IdleHoldTimerExpires => {
                    if !session_timer!(self, idle_hold).enabled() {
                        return FsmState::OpenConfirm(pc);
                    }
                    session_timer!(self, idle_hold).stop();
                    let title = session_event.title();
                    session_log!(
                        self,
                        warn,
                        pc.conn,
                        "BUG: {title} event not expected in this state (conn_id: {}), ignoring",
                        pc.conn.id().short();
                        "event" => title
                    );
                    FsmState::OpenConfirm(pc)
                }

                /*
                 * In the event of a TcpConnection_Valid event (Event 14), or the
                 * success of a TCP connection (Event 16 or Event 17) while in
                 * OpenConfirm, the local system needs to track the second
                 * connection.
                 */
                SessionEvent::TcpConnectionAcked(new)
                | SessionEvent::TcpConnectionConfirmed(new) => {
                    let new = Arc::new(new);
                    let new_direction = new.direction();
                    if new_direction == pc.conn.direction() {
                        collision_log!(
                            self,
                            error,
                            &new,
                            &pc.conn,
                            "rejected new {new_direction} connection ({}): multiple {new_direction} connections not allowed",
                            new.id().short()
                        );
                        let declined = match new_direction {
                            ConnectionDirection::Inbound => {
                                &self.counters.passive_connections_declined
                            }
                            ConnectionDirection::Outbound => {
                                &self.counters.active_connections_declined
                            }
                        };
                        declined.fetch_add(1, Ordering::Relaxed);
                        return FsmState::OpenConfirm(pc);
                    }

                    match new_direction {
                        ConnectionDirection::Inbound => {
                            collision_log!(
                                self,
                                info,
                                &new,
                                &pc.conn,
                                "collision detected: new inbound connection from {} (conn_id: {})",
                                new.peer(),
                                new.id().short()
                            );
                            self.counters
                                .passive_connections_accepted
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        ConnectionDirection::Outbound => {
                            collision_log!(
                                self,
                                info,
                                &new,
                                &pc.conn,
                                "collision detected: outbound connection to {} (conn_id: {}) completed",
                                new.peer(),
                                new.id().short()
                            );
                            self.counters
                                .active_connections_accepted
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }

                    if let Err(e) = self.send_open(&new) {
                        collision_log!(self, error, &new, &pc.conn,
                            "error sending open to new conn, continue with open conn";
                            "error" => format!("{e}")
                        );
                        // Stop the new connection since it failed to send Open.
                        // This unregisters the connection and prevents future
                        // attempts to send on the already-closed connection.
                        self.stop(Some(&new), None, StopReason::IoError);
                        return FsmState::OpenConfirm(pc);
                    }

                    if let Err(e) = self.register_conn(Arc::clone(&new)) {
                        collision_log!(
                            self,
                            error,
                            &new,
                            &pc.conn,
                            "failed to register new connection in collision, stopping new conn";
                            "error" => InlineErrorChain::new(&e)
                        );
                        self.stop(Some(&new), None, StopReason::IoError);
                        return FsmState::OpenConfirm(pc);
                    }

                    conn_timer!(&new, hold).restart();

                    FsmState::ConnectionCollision(CollisionPair::OpenConfirm(
                        pc, new,
                    ))
                }
            },
        }
    }

    /// Handler for Connection Collisions (RFC 4271 6.8)
    ///
    /// Babysits an existing connection (either in OpenSent or OpenConfirm) and
    /// a new connection (always in OpenSent) until one of the following occurs:
    /// 1. We gain enough info to resolve the collision
    ///    i.e.
    ///    We receive an Open via both connections and can use the peer's BGP-ID
    ///    to determine which connection must be closed.
    /// 2. One of the connections becomes eligble to advance into SessionSetup
    /// 3. An FsmEvent is processed that triggers a shutdown of both connections
    ///    e.g.
    ///    ManualStop / Reset
    /// 4. An error is encountered and one or both connections must be closed
    ///    e.g.
    ///    A connection receives an Update before it receives an Open
    ///
    /// The meta conditions we manage here are effectively:
    /// 1. Is a connection ready to advance into SessionSetup?
    /// 2. Do we have enough information to resolve the collision?
    ///
    /// RFC 4271 states:
    ///
    ///     /*
    ///      *  A BGP implementation will have, at most, one FSM for each configured
    ///      *  peering, plus one FSM for each incoming TCP connection for which the
    ///      *  peer has not yet been identified.  Each FSM corresponds to exactly
    ///      *  one TCP connection.
    ///      */
    ///
    /// Maghemite implements the neighbor FSM via the SessionRunner struct, and
    /// SessionRunners are accessed via a map using the peer's IP address as a
    /// key. Inbound connections (handled by the Dispatcher) are not given their
    /// own SessionRunner. They are instead handed to the SessionRunner mapped
    /// to the peer's IP address via FsmEvent::Connected. Therefore, we handle
    /// collisions by emulating separate FSMs for (at most) two connections in
    /// parallel. To facilitate dual FSM emulation, the ConnectionCollision
    /// pseudo-FsmState was introduced. In ConnectionCollision, we track which
    /// connection an event is tied to, and use a connection's state
    /// (specifically, which Messages have been received) as a proxy for
    /// identifying which real FsmState a connection is in currently. FSM Events
    /// are handled for a connection according to the real FsmState a connection
    /// is currently in.
    fn fsm_connection_collision(
        self: &Arc<Self>,
        event_rx: &Receiver<FsmEvent<Cnx>>,
        conn_pair: CollisionPair<Cnx>,
    ) -> FsmState<Cnx> {
        match conn_pair {
            CollisionPair::OpenConfirm(exist, new) => {
                collision_log!(
                    self,
                    info,
                    new,
                    exist.conn,
                    "collision detected: new connection [{:?}, conn_id: {}], existing connection [{:?}, conn_id: {}]",
                    new.conn(),
                    new.id().short(),
                    exist.conn.conn(),
                    exist.conn.id().short()
                );
                self.connection_collision_open_confirm(event_rx, exist, new)
            }
            CollisionPair::OpenSent(exist, new) => {
                collision_log!(
                    self,
                    info,
                    new,
                    exist,
                    "collision detected: new connection [{:?}, conn_id: {}], existing connection [{:?}, conn_id: {}]",
                    new.conn(),
                    new.id().short(),
                    exist.conn(),
                    exist.id().short()
                );
                self.connection_collision_open_sent(event_rx, exist, new)
            }
        }
    }

    /// Handler for collisions when existing connection was in OpenConfirm state
    /// when the new connection was encountered.
    ///
    /// Note: `new` cannot progress into SessionSetup directly from here.
    ///
    /// This is because `new` would need both an Open and a Keepalive to do so,
    /// and once `new` receives an Open, we can (and must) perform Collision
    /// Resolution. Compare this against `exist` which simply needs a Keepalive
    /// to move into SessionSetup. A Keepalive gives us no additional
    /// information for use in Collision Resolution.
    /// i.e.
    /// The next valid BGP Message for `exist` does not change our ability
    /// to do Collision Resolution, but enables it to advance to the next FSM
    /// state. Whereas the next valid BGP Message that would progress `new`
    /// gives us the info needed to perform Collision Resolution, which we must
    /// do once we have the data available to do so.
    fn connection_collision_open_confirm(
        self: &Arc<Self>,
        event_rx: &Receiver<FsmEvent<Cnx>>,
        exist: PeerConnection<Cnx>,
        new: Arc<Cnx>,
    ) -> FsmState<Cnx> {
        let om = loop {
            // Check to see if a shutdown has been requested.
            if self.shutdown_state.is_requested() {
                return FsmState::Idle;
            }

            let event =
                recv_event_loop!(self, event_rx, collision, new, exist.conn);

            match event {
                FsmEvent::Admin(admin_event) => match admin_event {
                    AdminEvent::ManualStop => {
                        collision_log!(
                            self,
                            info,
                            new,
                            exist.conn,
                            "rx manual stop, fsm transition to idle"
                        );
                        self.stop(
                            Some(&new),
                            Some(&exist.conn),
                            StopReason::Shutdown,
                        );
                        return FsmState::Idle;
                    }

                    AdminEvent::Reset => {
                        collision_log!(
                            self,
                            info,
                            new,
                            exist.conn,
                            "rx fsm reset, fsm transition to idle"
                        );
                        self.stop(
                            Some(&new),
                            Some(&exist.conn),
                            StopReason::Reset,
                        );
                        return FsmState::Idle;
                    }

                    AdminEvent::Announce(_)
                    | AdminEvent::ShaperChanged(_)
                    | AdminEvent::ExportPolicyChanged(_)
                    | AdminEvent::CheckerChanged(_)
                    | AdminEvent::ManualStart
                    | AdminEvent::SendRouteRefresh(_)
                    | AdminEvent::ReAdvertiseRoutes(_) => {
                        let title = admin_event.title();
                        collision_log!(
                            self,
                            warn,
                            new,
                            exist.conn,
                            "unexpected admin fsm event {title}, ignoring";
                            "event" => title
                        );
                        continue;
                    }
                },

                FsmEvent::Session(session_event) => match session_event {
                    // RFC 4271 FSM Event 9
                    SessionEvent::ConnectRetryTimerExpires => {
                        if !session_timer!(self, connect_retry).enabled() {
                            continue;
                        }
                        session_timer!(self, connect_retry).stop();
                        let title = session_event.title();
                        collision_log!(
                            self,
                            warn,
                            new,
                            exist.conn,
                            "BUG: {title} event not expected in this state (exist_conn_id: {}, new_conn_id: {}), ignoring",
                            exist.conn.id().short(),
                            new.id().short();
                            "event" => title
                        );
                        continue;
                    }

                    // RFC 4271 FSM Event 13
                    SessionEvent::IdleHoldTimerExpires => {
                        if !session_timer!(self, idle_hold).enabled() {
                            continue;
                        }
                        session_timer!(self, idle_hold).stop();
                        let title = session_event.title();
                        collision_log!(
                            self,
                            warn,
                            new,
                            exist.conn,
                            "BUG: {title} event not expected in this state (exist_conn_id: {}, new_conn_id: {}), ignoring",
                            exist.conn.id().short(),
                            new.id().short();
                            "event" => title
                        );
                        continue;
                    }

                    SessionEvent::TcpConnectionAcked(extra)
                    | SessionEvent::TcpConnectionConfirmed(extra) => {
                        match extra.direction() {
                            ConnectionDirection::Inbound => {
                                collision_log!(
                                    self,
                                    info,
                                    new,
                                    exist.conn,
                                    "new inbound connection (peer: {}, conn_id: {}), but we're already in a collision. rejecting..",
                                    extra.peer(),
                                    extra.id().short()
                                );
                                self.counters
                                    .passive_connections_declined
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            ConnectionDirection::Outbound => {
                                collision_log!(
                                    self,
                                    info,
                                    new,
                                    exist.conn,
                                    "outbound connection completed (peer: {}, conn_id: {}), but we're already in a collision. rejecting..",
                                    extra.peer(),
                                    extra.id().short()
                                );
                                self.counters
                                    .active_connections_declined
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        self.stop(
                            Some(&extra),
                            None,
                            StopReason::ConnectionRejected,
                        );
                        continue;
                    }
                },

                FsmEvent::Connection(connection_event) => {
                    match connection_event {
                        ConnectionEvent::HoldTimerExpires(conn_id) => {
                            match self.get_conn(&conn_id) {
                                Some(connection) => {
                                    if !conn_timer!(connection, hold).enabled()
                                    {
                                        continue;
                                    }
                                    if conn_id == *new.id() {
                                        collision_log!(
                                            self,
                                            warn,
                                            new,
                                            exist.conn,
                                            "hold timer expired (conn_id: {}), fsm transition existing conn back to open confirm",
                                            conn_id.short()
                                        );
                                        self.stop(
                                            Some(&new),
                                            None,
                                            StopReason::HoldTimeExpired,
                                        );
                                        return FsmState::OpenConfirm(exist);
                                    } else if conn_id == *exist.conn.id() {
                                        collision_log!(
                                            self,
                                            warn,
                                            new,
                                            exist.conn,
                                            "hold timer expired (conn_id: {}), fsm transition new conn to open sent",
                                            conn_id.short()
                                        );
                                        self.stop(
                                            Some(&exist.conn),
                                            None,
                                            StopReason::HoldTimeExpired,
                                        );
                                        return FsmState::OpenSent(new);
                                    } else {
                                        // If the conn_id is known but not
                                        // involved in this collision, send an
                                        // FsmError to that connection.  We
                                        // shouldn't get to this point, because
                                        // the first connection is only accepted
                                        // (and registered) in Active or Connect,
                                        // and the second connection is only
                                        // accepted (and registered) in OpenSent
                                        // or OpenConfirm. Since the FSM
                                        // advances serially, there should be no
                                        // other opportunity for an additional
                                        // connection to have been registered.
                                        // So this error is likely indicative of
                                        // a bug in the registry handling,
                                        // probably a missing unregister call.
                                        collision_log!(
                                            self,
                                            warn,
                                            new,
                                            exist.conn,
                                            "rx open message from peer {} for known connection (conn_id: {}) that isn't part of this collision? closing conn",
                                            conn_id.remote().ip(),
                                            conn_id.short()
                                        );
                                        self.stop(
                                            Some(&connection),
                                            None,
                                            StopReason::FsmError,
                                        );
                                        continue;
                                    }
                                }
                                None => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx open message from peer {} for unknown connection (conn_id: {}), ignoring",
                                        conn_id.remote().ip(),
                                        conn_id.short()
                                    );
                                    continue;
                                }
                            }
                        }

                        /*
                         * If the local system receives a KeepaliveTimer_Expires event (Event
                         * 11), the local system:
                         *
                         *   - sends a KEEPALIVE message,
                         *
                         *   - restarts the KeepaliveTimer, and
                         *
                         *   - remains in the OpenConfirmed state.
                         */
                        ConnectionEvent::KeepaliveTimerExpires(ref conn_id) => {
                            match self.collision_conn_kind(
                                conn_id,
                                exist.conn.id(),
                                new.id(),
                            ) {
                                CollisionConnectionKind::New => {
                                    if !conn_timer!(new, keepalive).enabled() {
                                        continue;
                                    }
                                    self.send_keepalive(&new);
                                }
                                CollisionConnectionKind::Exist => {
                                    if !conn_timer!(exist.conn, keepalive)
                                        .enabled()
                                    {
                                        continue;
                                    }
                                    self.send_keepalive(&exist.conn);
                                }

                                CollisionConnectionKind::Unexpected(
                                    unknown,
                                ) => {
                                    // If the conn_id is known but not involved in
                                    // this collision, send an FsmError to that
                                    // connection.  We shouldn't get to this point,
                                    // because the first connection is only accepted
                                    // (and registered) in Active or Connect, and a
                                    // second connection is only accepted (and
                                    // registered) in OpenSent or OpenConfirm. since
                                    // the FSM advances serially, there should be no
                                    // other opportunity for an additional
                                    // connection to have been registered. So this
                                    // error is indicative of a bug in the registry
                                    // handling, probably a missing unregister call.
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx {} for known connection (conn_id: {}) that isn't part of this collision (likely a bug). closing conn",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    self.stop(
                                        Some(&unknown),
                                        None,
                                        StopReason::FsmError,
                                    );
                                }

                                CollisionConnectionKind::Missing => {
                                    // If the conn_id is unknown, there's
                                    // nothing to do since we don't have a
                                    // handle for the connection to send a
                                    // notification. All we can do is ignore it.
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx {} for unknown connection (conn_id: {}), ignoring",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                }
                            }
                        }

                        // RFC 4271 FSM Event 12
                        ConnectionEvent::DelayOpenTimerExpires(ref conn_id) => {
                            match self.collision_conn_kind(
                                conn_id,
                                exist.conn.id(),
                                new.id(),
                            ) {
                                CollisionConnectionKind::New => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "new conn rx {} (conn_id: {}), but event is not allowed. fsm transition existing conn back to open confirm",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    self.stop(
                                        Some(&new),
                                        None,
                                        StopReason::FsmError,
                                    );
                                    return FsmState::OpenConfirm(exist);
                                }

                                CollisionConnectionKind::Exist => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "exist conn rx {} (conn_id: {}), fsm transition new conn to open sent",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    self.stop(
                                        Some(&exist.conn),
                                        None,
                                        StopReason::FsmError,
                                    );
                                    return FsmState::OpenSent(new);
                                }

                                CollisionConnectionKind::Unexpected(
                                    unknown,
                                ) => {
                                    // If the conn_id is known but not
                                    // involved in this collision, send an
                                    // FsmError to that connection.  We
                                    // shouldn't get to this point, because
                                    // the first connection is only accepted
                                    // (and registered) in Active or Connect,
                                    // and the second connection is only
                                    // accepted (and registered) in OpenSent
                                    // or OpenConfirm. Since the FSM
                                    // advances serially, there should be no
                                    // other opportunity for an additional
                                    // connection to have been registered.
                                    // So this error is likely indicative of
                                    // a bug in the registry handling,
                                    // probably a missing unregister call.
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx {} for known connection (conn_id: {}) that isn't part of this collision? closing connection",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    self.stop(
                                        Some(&unknown),
                                        None,
                                        StopReason::FsmError,
                                    );
                                    continue;
                                }

                                CollisionConnectionKind::Missing => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx {} for unknown connection (conn_id: {}), ignoring",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    continue;
                                }
                            }
                        }

                        ConnectionEvent::Message { msg, ref conn_id } => {
                            lock!(self.message_history)
                                .receive(msg.clone(), *conn_id);
                            let msg_kind = msg.kind();
                            match self.collision_conn_kind(
                                conn_id,
                                exist.conn.id(),
                                new.id(),
                            ) {
                                CollisionConnectionKind::New => {
                                    if let Message::Open(om) = msg {
                                        self.bump_msg_counter(msg_kind, false);

                                        if let Err(e) =
                                            self.handle_open(&new, &om)
                                        {
                                            collision_log!(
                                                self,
                                                warn,
                                                new,
                                                exist.conn,
                                                "new conn failed to handle open message ({e}), existing conn falls back to open confirm";
                                                "error" => format!("{e}")
                                            );
                                            // handle_open already notified and unregistered the connection.
                                            return FsmState::OpenConfirm(
                                                exist,
                                            );
                                        }

                                        break om;
                                    } else {
                                        self.bump_msg_counter(msg_kind, true);
                                        collision_log!(
                                            self,
                                            warn,
                                            new,
                                            exist.conn,
                                            "rx unexpected {msg_kind} via new conn (conn_id: {}), fsm transition existing conn back to open confirm",
                                            conn_id.short()
                                        );
                                        self.stop(
                                            Some(&new),
                                            None,
                                            StopReason::FsmError,
                                        );
                                        return FsmState::OpenConfirm(exist);
                                    }
                                }

                                CollisionConnectionKind::Exist => {
                                    // If we've hit this point, we know `new`
                                    // hasn't gotten an Open yet (otherwise we'd
                                    // have broken out of this loop) and is
                                    // still in OpenSent. So kill `new` and
                                    // transition `exist` to SessionSetup since
                                    // it's ready.
                                    //
                                    // The RFC is pretty unhelpful when it comes
                                    // to exact FSM handling for collisions
                                    // (particularly for implementations that
                                    // only use one FSM for collisions, rather
                                    // than 2) but it does say that a new
                                    // connection should be tracked until it
                                    // gets an Open.  Well if `exist` gets a
                                    // Keepalive and goes into Established
                                    // before `new` gets an Open, then the
                                    // actual collision resolution will happen
                                    // using the rules of FsmState::Established.
                                    // i.e. We aren't going to allow a non-
                                    // established connection to beat an
                                    // established one
                                    // (CollisionDetectEstablishedState), so we
                                    // send a CollisionResolution notification.
                                    if let Message::KeepAlive = msg {
                                        conn_timer!(exist.conn, hold).restart();
                                        conn_timer!(exist.conn, keepalive)
                                            .restart();
                                        self.bump_msg_counter(msg_kind, false);
                                        self.stop(
                                            Some(&new),
                                            None,
                                            StopReason::CollisionResolution,
                                        );
                                        return FsmState::SessionSetup(exist);
                                    } else {
                                        self.bump_msg_counter(msg_kind, true);
                                        collision_log!(
                                            self,
                                            warn,
                                            new,
                                            exist.conn,
                                            "rx unexpected {msg_kind} for existing connection (conn_id: {}), fsm transition new to open sent",
                                            conn_id.short()
                                        );
                                        self.stop(
                                            Some(&exist.conn),
                                            None,
                                            StopReason::FsmError,
                                        );
                                        return FsmState::OpenSent(new);
                                    }
                                }

                                CollisionConnectionKind::Unexpected(
                                    unknown,
                                ) => {
                                    // If the conn_id is known but not
                                    // involved in this collision, send an
                                    // FsmError to that connection.  We
                                    // shouldn't get to this point, because
                                    // the first connection is only accepted
                                    // (and registered) in Active or Connect,
                                    // and the second connection is only
                                    // accepted (and registered) in OpenSent
                                    // or OpenConfirm. Since the FSM
                                    // advances serially, there should be no
                                    // other opportunity for an additional
                                    // connection to have been registered.
                                    // So this error is likely indicative of
                                    // a bug in the registry handling,
                                    // probably a missing unregister call.
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx unexpected {msg_kind} for known connection (conn_id: {}) that isn't part of this collision? closing conn",
                                        conn_id.short()
                                    );
                                    self.stop(
                                        Some(&unknown),
                                        None,
                                        StopReason::FsmError,
                                    );
                                    self.bump_msg_counter(msg_kind, true);
                                    continue;
                                }

                                CollisionConnectionKind::Missing => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx unexpected {msg_kind} for unknown connection (conn_id: {}), ignoring..",
                                        conn_id.remote().ip()
                                    );
                                    self.bump_msg_counter(msg_kind, true);
                                    continue;
                                }
                            }
                        }

                        ConnectionEvent::ParseError {
                            ref conn_id,
                            ref error,
                        } => {
                            // In ConnectionCollision state, a parse error on
                            // either connection should result in that
                            // connection being closed and the other connection
                            // proceeding.
                            // All ParseError events are fatal - get error codes for NOTIFICATION.
                            let (error_code, error_subcode) =
                                error.error_codes();
                            let stop_reason = StopReason::ParseError {
                                error_code,
                                error_subcode,
                            };

                            match self.collision_conn_kind(
                                conn_id,
                                exist.conn.id(),
                                new.id(),
                            ) {
                                CollisionConnectionKind::New => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx {} on new connection (conn_id: {}): {}, keeping existing",
                                        connection_event.title(), conn_id.short(), error;
                                    );
                                    self.stop(Some(&new), None, stop_reason);
                                    return FsmState::OpenConfirm(exist);
                                }
                                CollisionConnectionKind::Exist => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx {} on existing connection (conn_id: {}): {}, keeping new",
                                        connection_event.title(), conn_id.short(), error;
                                    );
                                    self.stop(
                                        Some(&exist.conn),
                                        None,
                                        stop_reason,
                                    );
                                    return FsmState::OpenSent(new);
                                }
                                CollisionConnectionKind::Unexpected(
                                    unknown,
                                ) => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx {} for known connection (conn_id: {}) not in collision, closing",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    self.stop(
                                        Some(&unknown),
                                        None,
                                        stop_reason,
                                    );
                                    continue;
                                }
                                CollisionConnectionKind::Missing => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx {} for unknown connection (conn_id: {}), ignoring",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    continue;
                                }
                            }
                        }

                        // In ConnectionCollision state, a failed TCP connection
                        // on either connection should result in that connection
                        // being closed and the other connection proceeding.
                        ConnectionEvent::TcpConnectionFails(ref conn_id) => {
                            match self.collision_conn_kind(
                                conn_id,
                                exist.conn.id(),
                                new.id(),
                            ) {
                                CollisionConnectionKind::New => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx {} on new connection (conn_id: {}), keeping existing",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    self.stop(
                                        Some(&new),
                                        None,
                                        StopReason::IoError,
                                    );
                                    return FsmState::OpenConfirm(exist);
                                }
                                CollisionConnectionKind::Exist => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx {} on existing connection (conn_id: {}), keeping new",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    self.stop(
                                        Some(&exist.conn),
                                        None,
                                        StopReason::IoError,
                                    );
                                    return FsmState::OpenSent(new);
                                }
                                CollisionConnectionKind::Unexpected(
                                    unknown,
                                ) => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx {} for known connection (conn_id: {}) not in collision, closing",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    self.stop(
                                        Some(&unknown),
                                        None,
                                        StopReason::IoError,
                                    );
                                    continue;
                                }
                                CollisionConnectionKind::Missing => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist.conn,
                                        "rx {} for unknown connection (conn_id: {}), ignoring",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        };

        collision_log!(
            self,
            info,
            &new,
            &exist.conn,
            "collision detected: local id {}, remote id {}",
            self.id,
            om.id
        );

        let resolution = collision_resolution(
            exist.conn.direction(),
            self.id,
            om.id,
            self.asn.as_u32(),
            om.asn(),
        );
        collision_log!(
            self,
            info,
            &new,
            &exist.conn,
            "collision resolution: {resolution}"
        );

        match resolution {
            CollisionResolution::ExistWins(_) => {
                self.stop(Some(&new), None, StopReason::CollisionResolution);

                conn_timer!(exist.conn, hold).restart();
                conn_timer!(exist.conn, keepalive).restart();
                self.send_keepalive(&exist.conn);

                // Upgrade existing connection from Partial to Full in the registry
                lock!(self.connection_registry).upgrade_to_full(exist.clone());

                FsmState::OpenConfirm(exist)
            }
            CollisionResolution::NewWins(_) => {
                self.stop(
                    Some(&exist.conn),
                    None,
                    StopReason::CollisionResolution,
                );

                let caps = om.get_capabilities();
                let (ipv4_unicast, ipv6_unicast) = active_afi!(self, caps);

                let new_pc = PeerConnection {
                    conn: new,
                    id: om.id,
                    asn: om.asn(),
                    caps,
                    ipv4_unicast,
                    ipv6_unicast,
                };

                session_timer!(self, connect_retry).stop();
                conn_timer!(new_pc.conn, hold).restart();
                conn_timer!(new_pc.conn, keepalive).restart();
                self.send_keepalive(&new_pc.conn);

                // Upgrade new connection from Partial to Full in the registry
                lock!(self.connection_registry).upgrade_to_full(new_pc.clone());

                FsmState::OpenConfirm(new_pc)
            }
        }
    }

    /// Handler for collisions when existing connection was in OpenSent state
    /// when the new connection was encountered.
    ///
    /// Note: Either `new` or `exist` can progress into SessionSetup directly
    /// from here.
    ///
    /// This could happen if one of the two connections receives both an Open and
    /// a Keepalive before the other receives an Open. That would result in one
    /// connection becoming ready to move into SessionSetup before we have the
    /// required to do Collision Resolution.
    ///
    /// However, if we receive an Open from both connections before one of the
    /// connections gets both an Open and a Keepalive, we then can (and must)
    /// perform Collision Resolution.
    ///
    /// Implementation notes:
    /// =====================
    /// The existence of a received Open is used as a proxy for determining what
    /// FsmState a connection is in.
    ///   None => OpenSent,
    ///   Some(_) => OpenConfirm
    ///
    /// Each connection's Open is stored in its own Option<OpenMessage>:
    /// new_open & exist_open
    ///
    /// Example:
    /// ========
    /// A Keepalive is received by `exist`.
    /// If `exist_open.is_none()` is true, there's been an FSM error (per the
    /// rules of OpenSent).  However, if `exist_open.is_some()` is true, then
    /// `exist` is eligible to advance into SessionSetup (per the rules of
    /// OpenConfirm).
    fn connection_collision_open_sent(
        self: &Arc<Self>,
        event_rx: &Receiver<FsmEvent<Cnx>>,
        exist: Arc<Cnx>,
        new: Arc<Cnx>,
    ) -> FsmState<Cnx> {
        loop {
            // Check to see if a shutdown has been requested.
            if self.shutdown_state.is_requested() {
                return FsmState::Idle;
            }

            let event = recv_event_loop!(self, event_rx, collision, new, exist);

            match event {
                FsmEvent::Admin(admin_event) => match admin_event {
                    AdminEvent::ManualStop => {
                        collision_log!(
                            self,
                            info,
                            new,
                            exist,
                            "rx manual stop, fsm transition to idle"
                        );
                        self.stop(
                            Some(&new),
                            Some(&exist),
                            StopReason::Shutdown,
                        );
                        return FsmState::Idle;
                    }

                    AdminEvent::Reset => {
                        collision_log!(
                            self,
                            info,
                            new,
                            exist,
                            "rx fsm reset, fsm transition to idle"
                        );
                        self.stop(Some(&new), Some(&exist), StopReason::Reset);
                        return FsmState::Idle;
                    }

                    AdminEvent::Announce(_)
                    | AdminEvent::ShaperChanged(_)
                    | AdminEvent::ExportPolicyChanged(_)
                    | AdminEvent::CheckerChanged(_)
                    | AdminEvent::ManualStart
                    | AdminEvent::SendRouteRefresh(_)
                    | AdminEvent::ReAdvertiseRoutes(_) => {
                        let title = admin_event.title();
                        collision_log!(
                            self,
                            warn,
                            new,
                            exist,
                            "unexpected admin fsm event {title}, ignoring";
                            "event" => title
                        );
                        continue;
                    }
                },

                // This applies to both OpenSent and OpenConfirm
                /*
                 * In response to any other event (Events 9, 11-13, 20, 25-28), the
                 * local system:
                 *
                 *   - sends the NOTIFICATION with the Error Code Finite State
                 *     Machine Error,
                 *
                 *   - sets the ConnectRetryTimer to zero,
                 *
                 *   - releases all BGP resources,
                 *
                 *   - drops the TCP connection,
                 *
                 *   - increments the ConnectRetryCounter by 1,
                 *
                 *   - (optionally) performs peer oscillation damping if the
                 *     DampPeerOscillations attribute is set to TRUE, and
                 *
                 *   - changes its state to Idle.
                 */
                FsmEvent::Session(session_event) => match session_event {
                    // RFC 4271 FSM Event 9
                    SessionEvent::ConnectRetryTimerExpires => {
                        if !session_timer!(self, connect_retry).enabled() {
                            continue;
                        }
                        let title = session_event.title();
                        collision_log!(
                            self,
                            warn,
                            new,
                            exist,
                            "{title} event not allowed in this state, fsm transition to idle";
                            "event" => title
                        );
                        self.stop(
                            Some(&new),
                            Some(&exist),
                            StopReason::FsmError,
                        );
                        return FsmState::Idle;
                    }

                    // RFC 4271 FSM Event 13
                    SessionEvent::IdleHoldTimerExpires => {
                        if !session_timer!(self, idle_hold).enabled() {
                            continue;
                        }
                        let title = session_event.title();
                        collision_log!(
                            self,
                            warn,
                            new,
                            exist,
                            "{title} event not allowed in this state, fsm transition to idle";
                            "event" => title
                        );
                        self.stop(
                            Some(&new),
                            Some(&exist),
                            StopReason::FsmError,
                        );
                        return FsmState::Idle;
                    }

                    /*
                     * If a TcpConnection_Valid (Event 14), Tcp_CR_Acked (Event 16), or a
                     * TcpConnectionConfirmed event (Event 17) is received, a second TCP
                     * connection may be in progress.  This second TCP connection is
                     * tracked per Connection Collision processing (Section 6.8) until an
                     * OPEN message is received.
                     */
                    SessionEvent::TcpConnectionAcked(extra)
                    | SessionEvent::TcpConnectionConfirmed(extra) => {
                        match extra.direction() {
                            ConnectionDirection::Inbound => {
                                collision_log!(self, info, new, exist,
                                    "new inbound connection (peer: {}, conn_id: {}), but we're already in a collision. closing..",
                                    extra.peer(), extra.id().short();
                                );
                                self.counters
                                    .passive_connections_declined
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            ConnectionDirection::Outbound => {
                                collision_log!(self, info, new, exist,
                                    "outbound connection completed (peer: {}, conn_id: {}), but we're already in a collision. closing..",
                                    extra.peer(), extra.id().short();
                                );
                                self.counters
                                    .active_connections_declined
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        self.stop(
                            Some(&extra),
                            None,
                            StopReason::ConnectionRejected,
                        );
                        // unregister_conn() call is not needed, since we
                        // haven't registered `extra`
                        continue;
                    }
                },

                FsmEvent::Connection(connection_event) => {
                    match connection_event {
                        ConnectionEvent::Message { msg, ref conn_id } => {
                            lock!(self.message_history).receive(
                                msg.clone(),
                                *conn_id,
                            );

                            let msg_kind = msg.kind();
                            match self.collision_conn_kind(conn_id, exist.id(), new.id()) {
                                CollisionConnectionKind::Missing => {
                                    collision_log!(self, warn, new, exist,
                                        "rx unexpected {msg_kind} from peer {} for unknown connection (conn_id: {}), ignoring..",
                                        conn_id.remote().ip(), conn_id.short();
                                    );
                                    self.bump_msg_counter(msg_kind, true);
                                    continue;
                                },

                                CollisionConnectionKind::Unexpected(unknown) => {
                                    // If the conn_id is known but not
                                    // involved in this collision, send an
                                    // FsmError to that connection.  We
                                    // shouldn't get to this point, because
                                    // the first connection is only accepted
                                    // (and registered) in Active or Connect
                                    // and a second connection is only
                                    // accepted (and registered) in OpenSent
                                    // or OpenConfirm. since the FSM
                                    // advances serially, there should be no
                                    // other opportunity for an additional
                                    // connection to have been registered. So
                                    // this error is indicative of a bug in
                                    // the registry handling, probably a
                                    // missing unregister call.
                                    collision_log!(self, warn, new, exist,
                                        "rx {msg_kind} for known connection (conn_id: {}) that isn't part of this collision? closing conn",
                                        conn_id.short();
                                    );
                                    self.bump_msg_counter(msg_kind, true);
                                    self.stop(Some(&unknown), None, StopReason::FsmError);
                                    continue;
                                },

                                CollisionConnectionKind::Exist => {
                                    // RFC 4271 FSM Event 19
                                    if let Message::Open(om) = msg {
                                        self.bump_msg_counter(msg_kind, false);

                                        if let Err(e) = self.handle_open(&exist, &om) {
                                            collision_log!(self, warn, new, exist,
                                                "existing conn failed to handle {msg_kind} ({e}), fallback to new conn";
                                                "error" => format!("{e}")
                                            );

                                            // handle_open already notified and unregistered the connection.
                                            return FsmState::OpenSent(new);
                                        }

                                        // Resolve collision on first Open - don't wait for both
                                        collision_log!(self, info, new, exist,
                                            "exist conn received Open (conn_id: {}), resolving collision immediately",
                                            conn_id.short();
                                        );

                                        let resolution = collision_resolution(
                                            exist.direction(),
                                            self.id,
                                            om.id,
                                            self.asn.as_u32(),
                                            om.asn(),
                                        );
                                        collision_log!(self, info, new, exist,
                                            "collision resolution: {resolution}",
                                        );

                                        match resolution {
                                            CollisionResolution::ExistWins(_) => {
                                                self.stop(Some(&new), None, StopReason::CollisionResolution);

                                                conn_timer!(exist, hold).restart();
                                                conn_timer!(exist, keepalive).restart();

                                                let caps = om.get_capabilities();
                                                let (ipv4_unicast, ipv6_unicast) = active_afi!(self, caps);

                                                let exist_pc = PeerConnection {
                                                    conn: exist.clone(),
                                                    id: om.id,
                                                    asn: om.asn(),
                                                    caps,
                                                    ipv4_unicast,
                                                    ipv6_unicast,
                                                };

                                                // Upgrade existing connection from Partial to Full in the registry
                                                lock!(self.connection_registry).upgrade_to_full(exist_pc.clone());

                                                self.send_keepalive(&exist_pc.conn);
                                                return FsmState::OpenConfirm(exist_pc);
                                            }
                                            CollisionResolution::NewWins(_) => {
                                                self.stop(Some(&exist), None, StopReason::CollisionResolution);
                                                session_timer!(self, connect_retry).stop();

                                                return FsmState::OpenSent(new);
                                            }
                                        }
                                    } else {
                                        // Any message other than Open is an FSM error for OpenSent
                                        self.bump_msg_counter(msg_kind, true);
                                        collision_log!(
                                            self,
                                            warn,
                                            new,
                                            exist,
                                            "existing conn rx unexpected {msg_kind} (conn_id: {}), fallback to new conn",
                                            conn_id.short();
                                            "message" => msg_kind
                                        );

                                        self.stop(Some(&exist), None, StopReason::FsmError);
                                        session_timer!(self, connect_retry).stop();

                                        return FsmState::OpenSent(new);
                                    }
                                },

                                CollisionConnectionKind::New => {
                                    // RFC 4271 FSM Event 19
                                    if let Message::Open(om) = msg {
                                        self.bump_msg_counter(msg_kind, false);

                                        if let Err(e) = self.handle_open(&new, &om) {
                                            collision_log!(
                                                self,
                                                warn,
                                                new,
                                                exist,
                                                "new conn failed to handle {msg_kind} ({e}), fallback to existing conn";
                                                "error" => format!("{e}")
                                            );
                                            return FsmState::OpenSent(exist);
                                        }

                                        // Resolve collision on first Open - don't wait for both
                                        collision_log!(
                                            self,
                                            info,
                                            new,
                                            exist,
                                            "new conn received Open (conn_id: {}), resolving collision immediately",
                                            conn_id.short()
                                        );

                                        let resolution = collision_resolution(
                                            exist.direction(),
                                            self.id,
                                            om.id,
                                            self.asn.as_u32(),
                                            om.asn(),
                                        );
                                        collision_log!(self, info, new, exist,
                                            "collision resolution: {resolution}",
                                        );

                                        match resolution {
                                            CollisionResolution::ExistWins(_) => {
                                                self.stop(Some(&new), None, StopReason::CollisionResolution);
                                                session_timer!(self, connect_retry).stop();

                                                return FsmState::OpenSent(exist);
                                            }
                                            CollisionResolution::NewWins(_) => {
                                                self.stop(Some(&exist), None, StopReason::CollisionResolution);

                                                let caps = om.get_capabilities();
                                                let (ipv4_unicast, ipv6_unicast) = active_afi!(self, caps);

                                                let new_pc = PeerConnection {
                                                    conn: new.clone(),
                                                    id: om.id,
                                                    asn: om.asn(),
                                                    caps,
                                                    ipv4_unicast,
                                                    ipv6_unicast,
                                                };

                                                conn_timer!(new, hold).restart();
                                                conn_timer!(new, keepalive).restart();

                                                // Upgrade new connection from Partial to Full in the registry
                                                lock!(self.connection_registry).upgrade_to_full(new_pc.clone());

                                                self.send_keepalive(&new_pc.conn);

                                                return FsmState::OpenConfirm(new_pc);
                                            }
                                        }
                                    } else {
                                        // Any message other than Open is an FSM error for OpenSent
                                        self.bump_msg_counter(msg_kind, true);
                                        collision_log!(
                                            self,
                                            warn,
                                            new,
                                            exist,
                                            "new conn rx unexpected {msg_kind} (conn_id: {}), fallback to existing conn",
                                            conn_id.short();
                                            "message" => msg_kind
                                        );

                                        self.stop(Some(&new), None, StopReason::FsmError);
                                        session_timer!(self, connect_retry).stop();

                                        return FsmState::OpenSent(exist);
                                    }
                                },
                            }
                        }

                        /*
                         * If the HoldTimer_Expires (Event 10), the local system:
                         *
                         *   - sends a NOTIFICATION message with the error code Hold Timer
                         *     Expired,
                         *
                         *   - sets the ConnectRetryTimer to zero,
                         *
                         *   - releases all BGP resources,
                         *
                         *   - drops the TCP connection,
                         *
                         *   - increments the ConnectRetryCounter,
                         *
                         *   - (optionally) performs peer oscillation damping if the
                         *     DampPeerOscillations attribute is set to TRUE, and
                         *
                         *   - changes its state to Idle.
                         */
                        ConnectionEvent::HoldTimerExpires(ref conn_id) => {
                            let title = connection_event.title();

                            match self.collision_conn_kind(conn_id, exist.id(), new.id()) {
                                CollisionConnectionKind::New => {
                                    if !conn_timer!(new, hold).enabled() {
                                        continue;
                                    }
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "new conn rx {title} (conn_id: {}), fallback to existing conn",
                                        conn_id.short();
                                        "event" => title
                                    );
                                    self.stop(Some(&new), None, StopReason::HoldTimeExpired);
                                    return FsmState::OpenSent(exist);
                                },

                                CollisionConnectionKind::Exist => {
                                    if !conn_timer!(exist, hold).enabled() {
                                        continue;
                                    }
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "existing conn rx {title} (conn_id: {}), fallback to new conn",
                                        conn_id.short();
                                        "event" => title
                                    );
                                    self.stop(Some(&exist), None, StopReason::HoldTimeExpired);
                                    return FsmState::OpenSent(new);
                                },

                                CollisionConnectionKind::Unexpected(unknown) => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "rx {title} for known connection (conn_id: {}) that isn't part of this collision? closing conn",
                                        conn_id.short();
                                        "event" => title
                                    );
                                    self.stop(Some(&unknown), None, StopReason::HoldTimeExpired);
                                    continue;
                                },

                                CollisionConnectionKind::Missing => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "rx {title} for unknown connection (conn_id: {}), ignoring..",
                                        conn_id.short();
                                        "event" => title
                                    );
                                    continue;
                                },
                            }

                        }

                        // RFC 4271 FSM Event 11
                        ConnectionEvent::KeepaliveTimerExpires(
                            conn_id,
                        )
                        // RFC 4271 FSM Event 12
                        | ConnectionEvent::DelayOpenTimerExpires(
                            conn_id,
                        ) => {
                            let title = connection_event.title();

                            match self.collision_conn_kind(&conn_id, exist.id(), new.id()) {
                                CollisionConnectionKind::New => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "new conn rx {title}, but event not allowed in this state, fallback to existing conn";
                                        "event" => title
                                    );
                                    self.stop(Some(&new), None, StopReason::FsmError);
                                    return FsmState::OpenSent(exist);
                                },

                                CollisionConnectionKind::Exist => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "existing conn rx {title}, but event not allowed in this state, fallback to new conn";
                                        "event" => title
                                    );
                                    self.stop(Some(&exist), None, StopReason::FsmError);
                                    return FsmState::OpenSent(new);
                                },

                                CollisionConnectionKind::Unexpected(unknown) => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "rx {title} for connection that is known (conn_id: {}) but not part of this collision? closing conn",
                                        conn_id.short();
                                        "event" => title
                                    );
                                    self.stop(Some(&unknown), None, StopReason::FsmError);
                                    continue;
                                },

                                CollisionConnectionKind::Missing => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "rx {title} for unknown connection (conn_id: {}), ignoring..",
                                        conn_id.short();
                                        "event" => title
                                    );
                                    continue;
                                },
                            }
                        }

                        ConnectionEvent::ParseError {
                            ref conn_id,
                            ref error,
                        } => {
                            // In ConnectionCollision (OpenSent) state, a parse
                            // error on either connection should result in that
                            // connection being closed and the other connection
                            // proceeding.
                            // All ParseError events are fatal - get error codes for NOTIFICATION.
                            let (error_code, error_subcode) = error.error_codes();
                            let stop_reason = StopReason::ParseError {
                                error_code,
                                error_subcode,
                            };

                            match self.collision_conn_kind(
                                conn_id,
                                exist.id(),
                                new.id(),
                            ) {
                                CollisionConnectionKind::New => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "rx {} on new connection (conn_id: {}): {}, keeping existing",
                                        connection_event.title(), conn_id.short(), error;
                                    );
                                    self.stop(
                                        Some(&new),
                                        None,
                                        stop_reason,
                                    );
                                    return FsmState::OpenSent(exist);
                                }
                                CollisionConnectionKind::Exist => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "rx {} on existing connection (conn_id: {}): {}, keeping new",
                                        connection_event.title(), conn_id.short(), error;
                                    );
                                    self.stop(
                                        Some(&exist),
                                        None,
                                        stop_reason,
                                    );
                                    return FsmState::OpenSent(new);
                                }
                                CollisionConnectionKind::Unexpected(unknown) => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "rx {} for known connection (conn_id: {}) not in collision, closing",
                                        connection_event.title(), conn_id.short()
                                    );
                                    self.stop(
                                        Some(&unknown),
                                        None,
                                        stop_reason,
                                    );
                                    continue;
                                }
                                CollisionConnectionKind::Missing => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "rx {} for unknown connection (conn_id: {}), ignoring",
                                        connection_event.title(), conn_id.short()
                                    );
                                    continue;
                                }
                            }
                        }

                        // In ConnectionCollision state, a failed TCP connection
                        // on either connection should result in that connection
                        // being closed and the other connection proceeding.
                        ConnectionEvent::TcpConnectionFails(ref conn_id) => {
                            match self.collision_conn_kind(
                                conn_id,
                                exist.id(),
                                new.id(),
                            ) {
                                CollisionConnectionKind::New => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "rx {} on new connection (conn_id: {}), keeping existing",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    self.stop(
                                        Some(&new),
                                        None,
                                        StopReason::IoError,
                                    );
                                    return FsmState::OpenSent(exist);
                                }
                                CollisionConnectionKind::Exist => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "rx {} on existing connection (conn_id: {}), keeping new",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    self.stop(
                                        Some(&exist),
                                        None,
                                        StopReason::IoError,
                                    );
                                    return FsmState::OpenSent(new);
                                }
                                CollisionConnectionKind::Unexpected(
                                    unknown,
                                ) => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "rx {} for known connection (conn_id: {}) not in collision, closing",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    self.stop(
                                        Some(&unknown),
                                        None,
                                        StopReason::IoError,
                                    );
                                    continue;
                                }
                                CollisionConnectionKind::Missing => {
                                    collision_log!(
                                        self,
                                        warn,
                                        new,
                                        exist,
                                        "rx {} for unknown connection (conn_id: {}), ignoring",
                                        connection_event.title(),
                                        conn_id.short()
                                    );
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Collision Resolution logic.
    ///
    /// Performs Connection Collision Resolution per RFC 4271 6.8.
    ///
    /// The winning connection is returned to the FSM state that aligns with
    /// the messages received by the connection. We send Full connections to
    /// OpenConfirm instead of SessionSetup because they haven't received a
    /// Keepalive yet. We know this because a Full connection either:
    ///  - Came directly from OpenConfirm (waiting for Keepalive)
    ///  - Came from OpenSent and just received an Open (no Keepalive yet)
    fn collision_conn_kind(
        &self,
        rx: &ConnectionId,
        exist: &ConnectionId,
        new: &ConnectionId,
    ) -> CollisionConnectionKind<Cnx> {
        match self.get_conn(rx) {
            Some(conn) => {
                if rx == new {
                    CollisionConnectionKind::New
                } else if rx == exist {
                    CollisionConnectionKind::Exist
                } else {
                    CollisionConnectionKind::Unexpected(conn)
                }
            }
            None => CollisionConnectionKind::Missing,
        }
    }

    /// Sync up with peers.
    fn fsm_session_setup(&self, pc: PeerConnection<Cnx>) -> FsmState<Cnx> {
        // Check to see if a shutdown has been requested.
        if self.shutdown_state.is_requested() {
            return FsmState::Idle;
        }

        // Collect the prefixes this router is originating.
        let originated4 = if pc.ipv4_unicast.negotiated() {
            match self.db.get_origin4(self.asn) {
                Ok(value) => value,
                Err(e) => {
                    //TODO possible death loop. Should we just panic here?
                    session_log!(
                        self,
                        error,
                        pc.conn,
                        "failed to get originated routes from db";
                        "error" => format!("{e}")
                    );
                    return FsmState::SessionSetup(pc);
                }
            }
        } else {
            Vec::new()
        };

        let originated6 = if pc.ipv6_unicast.negotiated() {
            match self.db.get_origin6(self.asn) {
                Ok(value) => value,
                Err(e) => {
                    //TODO possible death loop. Should we just panic here?
                    session_log!(
                        self,
                        error,
                        pc.conn,
                        "failed to get originated routes from db";
                        "error" => format!("{e}")
                    );
                    return FsmState::SessionSetup(pc);
                }
            }
        } else {
            Vec::new()
        };

        // Ensure the router has a fanout entry for this peer.
        let peer_id = self.peer_id();
        if pc.ipv4_unicast.negotiated() {
            write_lock!(self.fanout4).add_egress(
                peer_id.clone(),
                Egress {
                    event_tx: Some(self.event_tx.clone()),
                    log: self.log.clone(),
                },
            );
        }
        if pc.ipv6_unicast.negotiated() {
            write_lock!(self.fanout6).add_egress(
                peer_id,
                Egress {
                    event_tx: Some(self.event_tx.clone()),
                    log: self.log.clone(),
                },
            );
        }

        self.send_keepalive(&pc.conn);

        // Send an update to our peer with the IPv4 Unicast prefixes this router
        // is originating.
        if !originated4.is_empty()
            && let Err(e) = self.send_update(
                RouteUpdate::V4(RouteUpdate4::Announce(originated4)),
                &pc,
                &ShaperApplication::Current,
            )
        {
            session_log!(
                self,
                error,
                pc.conn,
                "failed to send originated IPv4 routes: {e}";
                "error" => format!("{e}")
            );
            return self.exit_established(pc);
        }

        // Send IPv6 Unicast prefixes using MP-BGP encoding
        if !originated6.is_empty()
            && let Err(e) = self.send_update(
                RouteUpdate::V6(RouteUpdate6::Announce(originated6)),
                &pc,
                &ShaperApplication::Current,
            )
        {
            session_log!(
                self,
                error,
                pc.conn,
                "failed to send originated IPv6 routes: {e}";
                "error" => format!("{e}")
            );
            return self.exit_established(pc);
        }

        // Transition to the established state.
        FsmState::Established(pc)
    }

    fn originate_update(
        &self,
        pc: &PeerConnection<Cnx>,
        sa: &ShaperApplication,
    ) -> anyhow::Result<()> {
        // Get originated IPv4 routes
        let originated4 = match self.db.get_origin4(self.asn) {
            Ok(originated) => originated,
            Err(e) => {
                anyhow::bail!("failed to get originated IPv4 from db: {e}");
            }
        };

        if !originated4.is_empty() {
            self.send_update(
                RouteUpdate::V4(RouteUpdate4::Announce(originated4)),
                pc,
                sa,
            )?;
        }

        // Get originated IPv6 routes
        let originated6 = match self.db.get_origin6(self.asn) {
            Ok(originated) => originated,
            Err(e) => {
                anyhow::bail!("failed to get originated IPv6 from db: {e}");
            }
        };

        if !originated6.is_empty() {
            self.send_update(
                RouteUpdate::V6(RouteUpdate6::Announce(originated6)),
                pc,
                sa,
            )?;
        }

        Ok(())
    }

    /// Able to exchange update, notification and keepliave messages with peers.
    fn fsm_established(
        &self,
        event_rx: &Receiver<FsmEvent<Cnx>>,
        pc: PeerConnection<Cnx>,
    ) -> FsmState<Cnx> {
        // Check to see if a shutdown has been requested.
        if self.shutdown_state.is_requested() {
            return self.exit_established(pc);
        }

        let event = recv_event_return!(
            self,
            event_rx,
            FsmState::Established(pc),
            pc.conn
        );
        match event {
            FsmEvent::Admin(admin_event) => match admin_event {
                AdminEvent::ManualStop => {
                    self.stop(Some(&pc.conn), None, StopReason::Shutdown);
                    self.exit_established(pc)
                }

                AdminEvent::Reset => {
                    self.stop(Some(&pc.conn), None, StopReason::Reset);
                    self.exit_established(pc)
                }

                // Handle route announcements from fanout layer
                AdminEvent::Announce(route_update) => {
                    // XXX: Send a route-refresh to our peer in the event we
                    //      remove an originated route. This is needed if our
                    //      peer is advertising a route that we're originating,
                    //      and we decide to stop originating it. In other BGP
                    //      stacks, local paths coexist in the RIB with learned
                    //      paths (local having precedent) and withdrawal of the
                    //      local path would result in the learned path getting
                    //      installed. We don't do this or store routes in the
                    //      adj-rib-in pre-policy, so a route-refresh is the
                    //      only mechanism we really have to trigger a re-learn
                    //      of the route without changing the current design.
                    session_log!(
                        self,
                        debug,
                        pc.conn,
                        "received route-update event: {route_update}"
                    );

                    if let Err(e) = self.send_update(
                        route_update,
                        &pc,
                        &ShaperApplication::Current,
                    ) {
                        session_log!(
                            self,
                            error,
                            pc.conn,
                            "failed to send update from announce-routes: {e}";
                            "error" => format!("{e}")
                        );
                        return self.exit_established(pc);
                    }

                    FsmState::Established(pc)
                }

                AdminEvent::ShaperChanged(previous) => {
                    match self.originate_update(
                        &pc,
                        &ShaperApplication::Difference(previous),
                    ) {
                        Err(e) => {
                            session_log!(
                                self,
                                error,
                                pc.conn,
                                "failed to originate update, fsm transition to idle";
                                "error" => format!("{e}")
                            );
                            self.exit_established(pc)
                        }
                        Ok(()) => FsmState::Established(pc),
                    }
                }

                AdminEvent::ExportPolicyChanged(previous) => {
                    match previous {
                        ImportExportPolicy::V4(previous4) => {
                            let originated = match self.db.get_origin4(self.asn)
                            {
                                Ok(value) => value,
                                Err(e) => {
                                    session_log!(
                                        self,
                                        error,
                                        pc.conn,
                                        "failed to get originated IPv4 routes from db";
                                        "error" => format!("{e}")
                                    );
                                    return FsmState::SessionSetup(pc);
                                }
                            };

                            // Determine which routes to announce/withdraw based on policy change
                            let session = lock!(self.session);
                            let originated_before: BTreeSet<Ipv4Net> =
                                match previous4 {
                                    ImportExportPolicy4::NoFiltering => {
                                        originated.iter().cloned().collect()
                                    }
                                    ImportExportPolicy4::Allow(ref list) => {
                                        originated
                                            .iter()
                                            .cloned()
                                            .filter(|x| list.contains(x))
                                            .collect()
                                    }
                                };

                            let originated_after: BTreeSet<Ipv4Net> =
                                match session
                                    .ipv4_unicast
                                    .as_ref()
                                    .map(|c| &c.export_policy)
                                {
                                    Some(ImportExportPolicy4::NoFiltering)
                                    | None => {
                                        originated.iter().cloned().collect()
                                    }
                                    Some(ImportExportPolicy4::Allow(list)) => {
                                        originated
                                            .clone()
                                            .into_iter()
                                            .filter(|x| list.contains(x))
                                            .collect()
                                    }
                                };
                            drop(session);

                            let to_withdraw: Vec<Ipv4Net> = originated_before
                                .difference(&originated_after)
                                .cloned()
                                .collect();

                            let to_announce: Vec<Ipv4Net> = originated_after
                                .difference(&originated_before)
                                .cloned()
                                .collect();

                            // Per RFC 7606, send announcements and withdrawals as
                            // separate UPDATE messages.
                            if !to_announce.is_empty()
                                && let Err(e) = self.send_update(
                                    RouteUpdate::V4(RouteUpdate4::Announce(
                                        to_announce,
                                    )),
                                    &pc,
                                    &ShaperApplication::Current,
                                )
                            {
                                session_log!(
                                    self,
                                    error,
                                    pc.conn,
                                    "failed to send IPv4 export policy announce: {e}";
                                    "error" => format!("{e}")
                                );
                                return self.exit_established(pc);
                            }

                            if !to_withdraw.is_empty()
                                && let Err(e) = self.send_update(
                                    RouteUpdate::V4(RouteUpdate4::Withdraw(
                                        to_withdraw,
                                    )),
                                    &pc,
                                    &ShaperApplication::Current,
                                )
                            {
                                session_log!(
                                    self,
                                    error,
                                    pc.conn,
                                    "failed to send IPv4 export policy withdraw: {e}";
                                    "error" => format!("{e}")
                                );
                                return self.exit_established(pc);
                            }

                            FsmState::Established(pc)
                        }
                        ImportExportPolicy::V6(previous6) => {
                            let originated = match self.db.get_origin6(self.asn)
                            {
                                Ok(value) => value,
                                Err(e) => {
                                    session_log!(
                                        self,
                                        error,
                                        pc.conn,
                                        "failed to get originated IPv6 routes from db";
                                        "error" => format!("{e}")
                                    );
                                    return FsmState::SessionSetup(pc);
                                }
                            };

                            // Determine which routes to announce/withdraw based on policy change
                            let session = lock!(self.session);
                            let originated_before: BTreeSet<Ipv6Net> =
                                match previous6 {
                                    ImportExportPolicy6::NoFiltering => {
                                        originated.iter().cloned().collect()
                                    }
                                    ImportExportPolicy6::Allow(ref list) => {
                                        originated
                                            .iter()
                                            .cloned()
                                            .filter(|x| list.contains(x))
                                            .collect()
                                    }
                                };

                            let originated_after: BTreeSet<Ipv6Net> =
                                match session
                                    .ipv6_unicast
                                    .as_ref()
                                    .map(|c| &c.export_policy)
                                {
                                    Some(ImportExportPolicy6::NoFiltering)
                                    | None => {
                                        originated.iter().cloned().collect()
                                    }
                                    Some(ImportExportPolicy6::Allow(list)) => {
                                        originated
                                            .clone()
                                            .into_iter()
                                            .filter(|x| list.contains(x))
                                            .collect()
                                    }
                                };
                            drop(session);

                            let to_withdraw: Vec<Ipv6Net> = originated_before
                                .difference(&originated_after)
                                .cloned()
                                .collect();

                            let to_announce: Vec<Ipv6Net> = originated_after
                                .difference(&originated_before)
                                .cloned()
                                .collect();

                            // Per RFC 7606, send announcements and withdrawals as
                            // separate UPDATE messages.
                            if !to_announce.is_empty()
                                && let Err(e) = self.send_update(
                                    RouteUpdate::V6(RouteUpdate6::Announce(
                                        to_announce,
                                    )),
                                    &pc,
                                    &ShaperApplication::Current,
                                )
                            {
                                session_log!(
                                    self,
                                    error,
                                    pc.conn,
                                    "failed to send IPv6 export policy announce: {e}";
                                    "error" => format!("{e}")
                                );
                                return self.exit_established(pc);
                            }

                            if !to_withdraw.is_empty()
                                && let Err(e) = self.send_update(
                                    RouteUpdate::V6(RouteUpdate6::Withdraw(
                                        to_withdraw,
                                    )),
                                    &pc,
                                    &ShaperApplication::Current,
                                )
                            {
                                session_log!(
                                    self,
                                    error,
                                    pc.conn,
                                    "failed to send IPv6 export policy withdraw: {e}";
                                    "error" => format!("{e}")
                                );
                                return self.exit_established(pc);
                            }

                            FsmState::Established(pc)
                        }
                    }
                }

                AdminEvent::CheckerChanged(_previous) => {
                    //TODO
                    FsmState::Established(pc)
                }

                AdminEvent::SendRouteRefresh(af) => {
                    self.db.mark_bgp_peer_stale(
                        self.peer_id(),
                        AddressFamily::from(af),
                    );
                    self.send_route_refresh(&pc.conn, af);
                    FsmState::Established(pc)
                }

                AdminEvent::ReAdvertiseRoutes(af) => {
                    if let Err(e) = self.refresh_react(af, &pc) {
                        session_log!(
                            self,
                            error,
                            pc.conn,
                            "route re-advertisement error: {e}";
                            "error" => format!("{e}")
                        );
                        return self.exit_established(pc);
                    }
                    FsmState::Established(pc)
                }

                AdminEvent::ManualStart => {
                    let title = admin_event.title();
                    session_log_lite!(
                        self,
                        warn,
                        "unexpected admin fsm event {title}, ignoring";
                        "event" => title
                    );
                    FsmState::Established(pc)
                }
            },

            FsmEvent::Session(session_event) => match session_event {
                SessionEvent::ConnectRetryTimerExpires => {
                    if !session_timer!(self, connect_retry).enabled() {
                        return FsmState::Established(pc);
                    }
                    session_timer!(self, connect_retry).stop();
                    session_log!(
                        self,
                        warn,
                        pc.conn,
                        "BUG: rx {} (conn_id: {}), not expected in this state, ignoring",
                        session_event.title(),
                        pc.conn.id().short()
                    );
                    FsmState::Established(pc)
                }

                SessionEvent::IdleHoldTimerExpires => {
                    if !session_timer!(self, idle_hold).enabled() {
                        return FsmState::Established(pc);
                    }
                    session_timer!(self, idle_hold).stop();
                    session_log!(
                        self,
                        warn,
                        pc.conn,
                        "BUG: rx idle hold timer expires (conn_id: {}), not expected in this state, ignoring",
                        pc.conn.id().short()
                    );
                    FsmState::Established(pc)
                }

                SessionEvent::TcpConnectionAcked(new)
                | SessionEvent::TcpConnectionConfirmed(new) => {
                    match new.direction() {
                        ConnectionDirection::Inbound => {
                            session_log!(
                                self,
                                info,
                                new,
                                "inbound connection not allowed in established (peer: {}, conn_id: {})",
                                new.peer(),
                                new.id().short()
                            );
                            self.counters
                                .passive_connections_declined
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        ConnectionDirection::Outbound => {
                            session_log!(
                                self,
                                info,
                                new,
                                "outbound connection completed but not allowed in established (peer: {}, conn_id: {})",
                                new.peer(),
                                new.id().short()
                            );
                            self.counters
                                .active_connections_declined
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    self.stop(Some(&new), None, StopReason::ConnectionRejected);
                    FsmState::Established(pc)
                }
            },

            FsmEvent::Connection(connection_event) => match connection_event {
                /*
                 *   If the HoldTimer_Expires event occurs (Event 10), the local
                 *   system:
                 *
                 *   - sends a NOTIFICATION message with the Error Code Hold Timer
                 *     Expired,
                 *
                 *   - sets the ConnectRetryTimer to zero,
                 *
                 *   - releases all BGP resources,
                 *
                 *   - drops the TCP connection,
                 *
                 *   - increments the ConnectRetryCounter by 1,
                 *
                 *   - (optionally) performs peer oscillation damping if the
                 *     DampPeerOscillations attribute is set to TRUE, and
                 *
                 *   - changes its state to Idle.
                 */
                ConnectionEvent::HoldTimerExpires(ref conn_id) => {
                    if !self.validate_active_connection(
                        conn_id,
                        &pc.conn,
                        "hold timer expires",
                    ) {
                        return FsmState::Established(pc);
                    }

                    if !conn_timer!(pc.conn, hold).enabled() {
                        return FsmState::Established(pc);
                    }

                    session_log!(
                        self,
                        warn,
                        pc.conn,
                        "hold timer expired, fsm transition to idle"
                    );
                    self.stop(
                        Some(&pc.conn),
                        None,
                        StopReason::HoldTimeExpired,
                    );
                    self.exit_established(pc)
                }

                /*
                 *   If the KeepaliveTimer_Expires event occurs (Event 11), the local
                 *   system:
                 *
                 *     - sends a KEEPALIVE message, and
                 *
                 *     - restarts its KeepaliveTimer, unless the negotiated HoldTime
                 *       value is zero.
                 */
                ConnectionEvent::KeepaliveTimerExpires(ref conn_id) => {
                    if !self.validate_active_connection(
                        conn_id,
                        &pc.conn,
                        "keepalive timer expires",
                    ) {
                        return FsmState::Established(pc);
                    }

                    if !conn_timer!(pc.conn, keepalive).enabled() {
                        return FsmState::Established(pc);
                    }

                    self.send_keepalive(&pc.conn);
                    FsmState::Established(pc)
                }

                ConnectionEvent::DelayOpenTimerExpires(ref conn_id) => {
                    if !self.validate_active_connection(
                        conn_id,
                        &pc.conn,
                        "delay open timer expires",
                    ) {
                        return FsmState::Established(pc);
                    }

                    if !conn_timer!(pc.conn, delay_open).enabled() {
                        return FsmState::Established(pc);
                    }

                    conn_timer!(pc.conn, delay_open).stop();
                    session_log!(
                        self,
                        warn,
                        pc.conn,
                        "BUG: rx delay open timer expires (conn_id: {}), not expected in this state, ignoring",
                        pc.conn.id().short()
                    );
                    FsmState::Established(pc)
                }

                ConnectionEvent::Message { msg, ref conn_id } => {
                    lock!(self.message_history).receive(msg.clone(), *conn_id);
                    let msg_kind = msg.kind();

                    // ** Special Handling **
                    if *conn_id != *pc.conn.id() {
                        if let Some(incoming_conn) = self.get_conn(conn_id) {
                            /*
                             *  If a valid OPEN message (BGPOpen (Event 19)) is received, and if
                             *  the CollisionDetectEstablishedState optional attribute is TRUE,
                             *  the OPEN message will be checked to see if it collides (Section
                             *  6.8) with any other connection.  If the BGP implementation
                             *  determines that this connection needs to be terminated, it will
                             *  process an OpenCollisionDump event (Event 23).  If this connection
                             *  needs to be terminated, the local system:
                             *
                             *    - sends a NOTIFICATION with a Cease,
                             *
                             *    - sets the ConnectRetryTimer to zero,
                             *
                             *    - deletes all routes associated with this connection,
                             *
                             *    - releases all BGP resources,
                             *
                             *    - drops the TCP connection,
                             *
                             *    - increments the ConnectRetryCounter by 1,
                             *
                             *    - (optionally) performs peer oscillation damping if the
                             *      DampPeerOscillations is set to TRUE, and
                             *
                             *    - changes its state to Idle.
                             */
                            if let Message::Open(om) = &msg {
                                if let Err(e) =
                                    self.handle_open(&incoming_conn, om)
                                {
                                    session_log!(self, warn, incoming_conn,
                                        "colliding connection failed to handle open message ({e}), retaining established connection";
                                        "error" => e.to_string()
                                    );
                                    self.bump_msg_counter(msg_kind, false);
                                    // handle_open already unregistered the
                                    // colliding connection.
                                    return FsmState::Established(pc);
                                }

                                // Connection Collisions are fundamentally a
                                // race between two parallel BGP connections. We
                                // handle this by juggling the two connections
                                // while they race until we receive an OPEN from
                                // both of them (or one errors/times out).
                                //
                                // In the "normal" case (as much as there can
                                // be a normal for an already odd condition),
                                // both connections get an OPEN before either
                                // get a KEEPALIVE. This gives us sufficient
                                // information to perform Connection Collision
                                // Resolution (RFC 4271 §6.8 + RFC 6286 §2.3)
                                // immediately, so we do.
                                //
                                // However, it is also possible for the
                                // timing to work out such that we enter
                                // yet another corner case within the corner
                                // case we're already in (corner-ception?).
                                // e.g.
                                // 1) Connection A receives an OPEN
                                // 2) New Connection B completes
                                // 3) Connection A receives a KEEPALIVE
                                // 4) Move into Established with Connection A
                                // 5) Connection B receives an OPEN
                                //
                                // This is the exact situation we're in here.
                                //
                                // Since we're here, we have a decision we need
                                // to make. How do we want to handle an OPEN for
                                // Connection B?
                                //
                                // RFC 4271 indicates that collision
                                // resolution should be triggered by receipt
                                // of an OPEN message, and the connection
                                // receiving the OPEN should be discarded
                                // if another connection in Established
                                // exists... UNLESS an optional boolean is set.
                                // The bool (CollisionDetectEstablishedState in
                                // RFC-speak) effectively boils down to:
                                //
                                // if True:
                                //   Perform Connection Collision Resolution.
                                //   Discard the connection that lost the
                                //   collision resolution procedure.
                                //
                                // if False:
                                //    Do not perform Connection Collision
                                //    Resolution. Discard the non-Established
                                //    connection.
                                //
                                // `deterministic_collision_resolution` is mgd's
                                // configuration knob mapping to RFC 4271's
                                // CollisionDetectEstablishedState.
                                let deterministic_collision_resolution =
                                    lock!(self.session)
                                        .deterministic_collision_resolution;

                                if deterministic_collision_resolution {
                                    // Determine which connection wins using pure function
                                    let resolution = collision_resolution(
                                        pc.conn.direction(),
                                        self.id,
                                        om.id,
                                        self.asn.as_u32(),
                                        om.asn(),
                                    );

                                    session_log!(self,
                                        info,
                                        pc.conn,
                                        "collision in established state (conn_id: {}): {resolution}",
                                        conn_id.short();
                                        "deterministic_collision_resolution" => deterministic_collision_resolution,
                                        "message" => "open",
                                        "message_contents" => format!("{om}")
                                    );

                                    match resolution {
                                        CollisionResolution::ExistWins(_) => {
                                            // pc wins: close incoming_conn, stay Established
                                            self.bump_msg_counter(
                                                msg_kind, true,
                                            );
                                            self.stop(
                                                Some(&incoming_conn),
                                                None,
                                                StopReason::CollisionResolution,
                                            );
                                            return FsmState::Established(pc);
                                        }
                                        CollisionResolution::NewWins(_) => {
                                            // incoming_conn wins: close pc and wait for its KEEPALIVE.
                                            self.bump_msg_counter(
                                                msg_kind, false,
                                            );

                                            let caps = om.get_capabilities();
                                            let (ipv4_unicast, ipv6_unicast) =
                                                active_afi!(self, caps);

                                            let new_pc = PeerConnection {
                                                conn: incoming_conn.clone(),
                                                id: om.id,
                                                asn: om.asn(),
                                                caps,
                                                ipv4_unicast,
                                                ipv6_unicast,
                                            };

                                            // Clean up the old established connection
                                            self.cleanup_established(&pc);
                                            self.stop(
                                                Some(&pc.conn),
                                                None,
                                                StopReason::CollisionResolution,
                                            );

                                            // Prepare the winning connection
                                            conn_timer!(new_pc.conn, hold)
                                                .restart();
                                            conn_timer!(new_pc.conn, keepalive)
                                                .restart();
                                            self.send_keepalive(&new_pc.conn);

                                            // Upgrade new connection from
                                            // Partial to Full in the registry
                                            lock!(self.connection_registry)
                                                .upgrade_to_full(
                                                    new_pc.clone(),
                                                );

                                            return FsmState::OpenConfirm(
                                                new_pc,
                                            );
                                        }
                                    }
                                } else {
                                    session_log!(
                                        self,
                                        info,
                                        pc.conn,
                                        "collision in established state (conn_id: {}), discarding",
                                        conn_id.short();
                                        "deterministic_collision_resolution" => deterministic_collision_resolution,
                                        "message" => "open",
                                        "message_contents" => format!("{om}")
                                    );
                                    self.bump_msg_counter(msg_kind, true);
                                    self.stop(
                                        Some(&incoming_conn),
                                        None,
                                        StopReason::ConnectionRejected,
                                    );
                                    return FsmState::Established(pc);
                                }
                            } else {
                                // No special case for anything other than Open
                                session_log!(
                                    self,
                                    warn,
                                    pc.conn,
                                    "rx {msg_kind} for unexpected known connection (conn_id: {}). closing..",
                                    conn_id.short();
                                    "message" => msg_kind,
                                    "message_contents" => format!("{msg}")
                                );
                                self.stop(
                                    Some(&incoming_conn),
                                    None,
                                    StopReason::FsmError,
                                );
                            }
                        } else {
                            session_log!(
                                self,
                                warn,
                                pc.conn,
                                "rx {msg_kind} for unknown connection (conn_id: {}). ignoring..",
                                conn_id.short();
                                "message" => msg_kind,
                                "message_contents" => format!("{msg}")
                            );
                        }
                        self.bump_msg_counter(msg_kind, true);
                        return FsmState::Established(pc);
                    }

                    match msg {
                        Message::Open(om) => {
                            // Unexpected Open on the active connection while in Established.
                            // All collision cases (Open from non-active connections) are
                            // handled above before reaching this match block.
                            session_log!(
                                self,
                                warn,
                                pc.conn,
                                "unexpected {msg_kind} on active connection, fsm transition to idle";
                                "message" => "open",
                                "message_contents" => format!("{om}")
                            );
                            self.bump_msg_counter(msg_kind, true);
                            self.stop(
                                Some(&pc.conn),
                                None,
                                StopReason::FsmError,
                            );
                            self.exit_established(pc)
                        }

                        /*
                         *  If the local system receives an UPDATE message (Event 27), the
                         *  local system:
                         *
                         *    - processes the message,
                         *
                         *    - restarts its HoldTimer, if the negotiated HoldTime value is
                         *      non-zero, and
                         *
                         *    - remains in the Established state.
                         */
                        Message::Update(m) => {
                            conn_timer!(pc.conn, hold).reset();
                            session_log!(
                                self,
                                info,
                                pc.conn,
                                "received {msg_kind} (conn_id: {})",
                                conn_id.short();
                                "message" => "update",
                                "message_contents" => format!("{m}")
                            );
                            self.apply_update(m.clone(), &pc);
                            self.bump_msg_counter(msg_kind, false);
                            FsmState::Established(pc)
                        }

                        /*
                         *  If the local system receives a NOTIFICATION message (Event 24 or
                         *  Event 25) or a TcpConnectionFails (Event 18) from the underlying
                         *  TCP, the local system:
                         *
                         *    - sets the ConnectRetryTimer to zero,
                         *
                         *    - deletes all routes associated with this connection,
                         *
                         *    - releases all the BGP resources,
                         *
                         *    - drops the TCP connection,
                         *
                         *    - increments the ConnectRetryCounter by 1,
                         *
                         *    - changes its state to Idle.
                         */
                        Message::Notification(ref m) => {
                            // We've received a notification from the peer. They are
                            // displeased with us. Exit established and restart from
                            // the idle state.
                            session_log!(
                                self,
                                warn,
                                pc.conn,
                                "{msg_kind} received (conn_id: {}), fsm transition to idle",
                                conn_id.short();
                                "message" => "notification",
                                "message_contents" => format!("{m}")
                            );
                            self.bump_msg_counter(msg_kind, false);
                            self.stop(
                                Some(&pc.conn),
                                None,
                                StopReason::NotificationReceived,
                            );
                            self.exit_established(pc)
                        }

                        /*
                         *  If the local system receives a KEEPALIVE message (Event 26), the
                         *  local system:
                         *
                         *    - restarts its HoldTimer, if the negotiated HoldTime value is
                         *      non-zero, and
                         *
                         *    - remains in the Established state.
                         */
                        Message::KeepAlive => {
                            session_log!(
                                self,
                                trace,
                                pc.conn,
                                "keepalive received (conn_id: {})",
                                conn_id.short();
                                "message" => "keepalive"
                            );
                            self.bump_msg_counter(msg_kind, false);
                            conn_timer!(pc.conn, hold).reset();
                            FsmState::Established(pc)
                        }

                        /*
                         *   RFC 2918:
                         *
                         *   If a BGP speaker receives from its peer a ROUTE-REFRESH message with
                         *   the <AFI, SAFI> that the speaker didn't advertise to the peer at the
                         *   session establishment time via capability advertisement, the speaker
                         *   shall ignore such a message.  Otherwise, the BGP speaker shall re-
                         *   advertise to that peer the Adj-RIB-Out of the <AFI, SAFI> carried in
                         *   the message, based on its outbound route filtering policy.
                         */
                        Message::RouteRefresh(m) => {
                            conn_timer!(pc.conn, hold).reset();
                            session_log!(
                                self,
                                info,
                                pc.conn,
                                "received route refresh (conn_id: {})",
                                conn_id.short();
                                "message" => "route refresh",
                                "message_contents" => format!("{m}").as_str()
                            );
                            self.bump_msg_counter(msg_kind, false);
                            if let Err(e) = self.handle_refresh(m, &pc) {
                                session_log!(
                                    self,
                                    error,
                                    pc.conn,
                                    "error handling route refresh (conn_id: {}), fsm transition to idle",
                                    conn_id.short();
                                    "error" => format!("{e}")
                                );
                                self.exit_established(pc)
                            } else {
                                FsmState::Established(pc)
                            }
                        }
                    }
                }

                ConnectionEvent::ParseError {
                    ref conn_id,
                    ref error,
                } => {
                    if !self.validate_active_connection(
                        conn_id,
                        &pc.conn,
                        connection_event.title(),
                    ) {
                        return FsmState::Established(pc);
                    }

                    // All ParseError events are fatal - send NOTIFICATION and reset.
                    // TreatAsWithdraw is now handled via UpdateMessage.treat_as_withdraw flag.
                    let (error_code, error_subcode) = error.error_codes();
                    session_log!(
                        self,
                        error,
                        pc.conn,
                        "rx {} (conn_id: {}): {}, session reset",
                        connection_event.title(), conn_id.short(), error;
                        "error_code" => format!("{error_code:?}"),
                        "error_subcode" => format!("{error_subcode:?}")
                    );
                    let stop_reason = StopReason::ParseError {
                        error_code,
                        error_subcode,
                    };
                    self.stop(Some(&pc.conn), None, stop_reason);
                    self.exit_established(pc)
                }

                ConnectionEvent::TcpConnectionFails(ref conn_id) => {
                    if !self.validate_active_connection(
                        conn_id,
                        &pc.conn,
                        connection_event.title(),
                    ) {
                        return FsmState::Established(pc);
                    }

                    session_log!(
                        self,
                        warn,
                        pc.conn,
                        "rx {} (conn_id: {}), fsm transition to idle",
                        connection_event.title(), conn_id.short();
                    );
                    self.stop(Some(&pc.conn), None, StopReason::IoError);
                    self.exit_established(pc)
                }
            },
        }
    }

    // Housekeeping items to do when a session shutdown is requested.
    fn on_shutdown(&self) {
        session_log_lite!(
            self,
            info,
            "session runner (peer {}): shutdown start",
            self.peer_id()
        );

        // The outer FSM loop can observe shutdown before Established cleanup,
        // or after SessionSetup has installed fanout entries. Clean up regardless
        // of which state observed the request.
        self.router.remove_fanout(self.peer_id());
        self.db.remove_bgp_prefixes_from_peer(&self.peer_id());
        self.cleanup_connections();

        // Join the connector thread if one is running to ensure clean shutdown
        if let Some(handle) = lock!(self.connector_handle).take() {
            session_log_lite!(
                self,
                debug,
                "joining connector thread during shutdown"
            );
            self.join_connector_thread(handle, "shutdown");
        }

        // Disable session-level timers
        self.clock.stop_all();

        self.record_state_transition(self.state(), FsmStateKind::Idle);

        match self.shutdown_state.finish_shutdown() {
            Ok(()) => {
                session_log_lite!(
                    self,
                    info,
                    "session runner (peer {}): shutdown complete",
                    self.peer_id()
                );
            }
            Err(observed) => {
                // This is unreachable as of this writing. Error loudly, so it's
                // flagged in logs in case this ever changes.
                session_log_lite!(
                    self,
                    error,
                    "session runner (peer {}): shutdown housekeeping ran, \
                     but state was {observed:?}, not Requested",
                    self.peer_id()
                );
            }
        }
    }

    /// Send an event to the state machine driving this peer session.
    pub fn send_event(&self, e: FsmEvent<Cnx>) -> Result<(), Error> {
        self.event_tx
            .send(e)
            .map_err(|e| Error::ChannelSend(e.to_string()))
    }

    /// Validate an OPEN and negotiate its timers. On rejection, send a
    /// notification and unregister the connection before returning an error.
    /// Policy execution errors fail open, but do not bypass protocol checks.
    fn handle_open(&self, conn: &Cnx, om: &OpenMessage) -> Result<(), Error> {
        let remote_asn = om.asn();
        if let Some(expected_remote_asn) = lock!(self.session).remote_asn
            && remote_asn != expected_remote_asn
        {
            self.counters
                .open_handle_failures
                .fetch_add(1, Ordering::Relaxed);
            self.send_notification(conn, NotificationMessage::bad_peer_as());
            self.unregister_conn(conn.id());
            return Err(Error::UnexpectedAsn(ExpectationMismatch {
                expected: expected_remote_asn,
                got: remote_asn,
            }));
        }

        // RFC 6286:
        // ```text
        // If the BGP Identifier field of the OPEN message is zero, or if it
        // is the same as the BGP Identifier of the local BGP speaker and the
        // message is from an internal peer, then the Error Subcode is set to
        // "Bad BGP Identifier".
        // ```
        //
        // The BGP-ID is already enforced to be non-zero during deserialization.
        if remote_asn == self.asn.as_u32() && om.id == self.id {
            self.counters
                .open_handle_failures
                .fetch_add(1, Ordering::Relaxed);
            self.send_bad_bgp_id_notification(conn);
            self.unregister_conn(conn.id());
            return Err(Error::BadBgpIdentifier(Ipv4Addr::from(om.id)));
        }

        // XXX: Should user-defined policy be mutually exclusive with builtin
        //      (RFC 4271) policy? Or should it be applied in addition to the
        //      builtin policy?
        if let Some(checker) = read_lock!(self.router.policy.checker).as_ref() {
            let peer_ip = match self.neighbor.peer {
                PeerId::Ip(ip) => ip,
                PeerId::Interface(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            match crate::policy::check_incoming_open(
                om.clone(),
                checker,
                remote_asn,
                peer_ip,
                self.log.clone(),
            ) {
                Ok(result) => match result {
                    CheckerResult::Accept => {}
                    CheckerResult::Drop => {
                        self.counters
                            .open_handle_failures
                            .fetch_add(1, Ordering::Relaxed);
                        // Dropping an OPEN rejects the connection, not just
                        // the message.
                        self.send_rejected_notification(conn);
                        self.unregister_conn(conn.id());
                        return Err(Error::PolicyCheckFailed);
                    }
                },
                Err(e) => {
                    session_log!(
                        self,
                        error,
                        conn,
                        "open checker exec failed: {e}";
                        "error" => format!("{e}")
                    );
                }
            }
        }

        // RFC 4271 §4.2:
        // ```text
        // Hold Time:
        //
        //    This 2-octet unsigned integer indicates the number of seconds
        //    the sender proposes for the value of the Hold Timer.  Upon
        //    receipt of an OPEN message, a BGP speaker MUST calculate the
        //    value of the Hold Timer by using the smaller of its configured
        //    Hold Time and the Hold Time received in the OPEN message.  The
        //    Hold Time MUST be either zero or at least three seconds.  An
        //    implementation MAY reject connections on the basis of the Hold
        //    Time.  The calculated value indicates the maximum number of
        //    seconds that may elapse between the receipt of successive
        //    KEEPALIVE and/or UPDATE messages from the sender.
        // ```
        let requested = u64::from(om.hold_time);
        if requested > 0 && requested < 3 {
            self.counters
                .open_handle_failures
                .fetch_add(1, Ordering::Relaxed);
            self.send_notification(
                conn,
                NotificationMessage::unacceptable_hold_time(),
            );
            self.unregister_conn(conn.id());
            return Err(Error::HoldTimeTooSmall);
        }

        {
            let clock = conn.clock();
            let mut ht = lock!(clock.timers.hold);
            let mut kt = lock!(clock.timers.keepalive);
            let mut theirs = false;
            // XXX: handle peer sending us a holdtime of 0 (keepalives disabled)
            if requested > 0 && requested < ht.interval.as_secs() {
                theirs = true;
                ht.interval = Duration::from_secs(requested);
                ht.restart();
                // per BGP RFC section 10
                kt.interval = Duration::from_secs(requested / 3);
                kt.restart();
            }
            if !theirs {
                ht.interval = clock.timers.config_hold_time;
                ht.restart();
                kt.interval = clock.timers.config_keepalive_time;
                kt.restart();
            }
        }
        Ok(())
    }

    /// Record, log, and account for a send attempt, then return its result.
    fn send_message(&self, conn: &Cnx, msg: Message) -> Result<(), Error> {
        let kind = msg.kind();
        let title = msg.title();
        lock!(self.message_history).send(msg.clone(), *conn.id());

        if matches!(kind, MessageKind::KeepAlive) {
            session_log!(self, trace, conn, "sending {title}";
                "message" => title
            );
        } else {
            session_log!(self, info, conn, "sending {title}";
                "message" => title,
                "message_contents" => format!("{msg}")
            );
        }

        let (sent, failed) = match kind {
            MessageKind::Open => {
                (&self.counters.opens_sent, &self.counters.open_send_failure)
            }
            MessageKind::Notification => (
                &self.counters.notifications_sent,
                &self.counters.notification_send_failure,
            ),
            MessageKind::Update => (
                &self.counters.updates_sent,
                &self.counters.update_send_failure,
            ),
            MessageKind::KeepAlive => (
                &self.counters.keepalives_sent,
                &self.counters.keepalive_send_failure,
            ),
            MessageKind::RouteRefresh => (
                &self.counters.route_refresh_sent,
                &self.counters.route_refresh_send_failure,
            ),
        };
        match conn.send(msg) {
            Ok(()) => {
                sent.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                failed.fetch_add(1, Ordering::Relaxed);
                session_log!(self, error, conn, "failed to send {title}";
                    "message" => title,
                    "error" => InlineErrorChain::new(&e)
                );
                Err(e.into())
            }
        }
    }

    /// Send a keepalive message to the session peer.
    fn send_keepalive(&self, conn: &Cnx) {
        if self.send_message(conn, Message::KeepAlive).is_ok() {
            conn_timer!(conn, keepalive).restart();
        }
    }

    fn send_route_refresh(&self, conn: &Cnx, af: Afi) {
        let _ = self.send_message(conn, RouteRefreshMessage::new(af).into());
    }

    fn send_hold_timer_expired_notification(&self, conn: &Cnx) {
        self.send_notification(conn, NotificationMessage::hold_timer_expired())
    }

    fn send_collision_resolution_notification(&self, conn: &Cnx) {
        self.send_notification(
            conn,
            NotificationMessage::collision_resolution(),
        )
    }

    fn send_rejected_notification(&self, conn: &Cnx) {
        self.send_notification(conn, NotificationMessage::connection_rejected())
    }

    fn send_fsm_notification(&self, conn: &Cnx) {
        self.send_notification(conn, NotificationMessage::fsm_error())
    }

    fn send_bad_bgp_id_notification(&self, conn: &Cnx) {
        self.send_notification(conn, NotificationMessage::bad_bgp_id())
    }

    fn send_admin_shutdown_notification(&self, conn: &Cnx) {
        self.send_notification(
            conn,
            NotificationMessage::administrative_shutdown(),
        )
    }

    fn send_admin_reset_notification(&self, conn: &Cnx) {
        self.send_notification(
            conn,
            NotificationMessage::administrative_reset(),
        )
    }

    fn send_notification(&self, conn: &Cnx, notification: NotificationMessage) {
        let _ = self.send_message(conn, Message::Notification(notification));
    }

    /// Send an open message to the session peer.
    fn send_open(&self, conn: &Cnx) -> Result<(), Error> {
        let capabilities = lock!(self.caps_tx).clone();
        // pull hold_time from config, not the clock
        let hold_time = lock!(self.session).hold_time;
        let extended_nexthop = self.v4_over_v6_nexthop();
        let mut msg = match self.asn {
            Asn::FourOctet(asn) => OpenMessage::new4(
                asn,
                hold_time.as_secs() as u16,
                self.id,
                extended_nexthop,
            ),
            Asn::TwoOctet(asn) => OpenMessage::new2(
                asn,
                hold_time.as_secs() as u16,
                self.id,
                extended_nexthop,
            ),
        };
        msg.add_capabilities(&capabilities);

        let mut out = Message::from(msg.clone());
        if let Some(shaper) = read_lock!(self.router.policy.shaper).as_ref() {
            let peer_as = lock!(self.session).remote_asn.unwrap_or(0);
            let peer_ip = match self.neighbor.peer {
                PeerId::Ip(ip) => ip,
                PeerId::Interface(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            match crate::policy::shape_outgoing_open(
                msg.clone(),
                shaper,
                peer_as,
                peer_ip,
                self.log.clone(),
            ) {
                Ok(result) => match result {
                    ShaperResult::Emit(msg) => {
                        out = msg;
                    }
                    ShaperResult::Drop => {
                        return Ok(());
                    }
                },
                Err(e) => {
                    session_log!(
                        self,
                        error,
                        conn,
                        "open shaper exec failed: {e}";
                        "error" => format!("{e}")
                    );
                }
            }
        }
        drop(msg);
        self.send_message(conn, out)
    }

    fn v4_over_v6_nexthop(&self) -> bool {
        let v4_enabled = lock!(self.session).ipv4_unicast.is_some();
        let v6_peer = self.get_peer_info().remote_ip.is_ipv6();
        v4_enabled && v6_peer
    }

    fn is_ebgp(&self) -> Option<bool> {
        // Query the registry's primary connection
        if let Some(ConnectionKind::Full(pc)) =
            lock!(self.connection_registry).primary()
        {
            if pc.asn != self.asn.as_u32() {
                return Some(true);
            } else {
                return Some(false);
            }
        }
        None
    }

    fn is_ibgp(&self) -> Option<bool> {
        // Query the registry's primary connection
        if let Some(ConnectionKind::Full(pc)) =
            lock!(self.connection_registry).primary()
        {
            if pc.asn == self.asn.as_u32() {
                return Some(true);
            } else {
                return Some(false);
            }
        }
        None
    }

    fn shape_update(
        &self,
        update: UpdateMessage,
        shaper_application: &ShaperApplication,
    ) -> Result<ShaperResult, Error> {
        match shaper_application {
            ShaperApplication::Current => self.shape_update_basic(update),
            ShaperApplication::Difference(previous) => {
                self.shape_update_differential(update, previous.clone())
            }
        }
    }

    fn shape_update_basic(
        &self,
        update: UpdateMessage,
    ) -> Result<ShaperResult, Error> {
        if let Some(shaper) = read_lock!(self.router.policy.shaper).as_ref() {
            let peer_as = lock!(self.session).remote_asn.unwrap_or(0);
            let peer_ip = match self.neighbor.peer {
                PeerId::Ip(ip) => ip,
                PeerId::Interface(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            Ok(shape_outgoing_update(
                update.clone(),
                shaper,
                peer_as,
                peer_ip,
                self.log.clone(),
            )?)
        } else {
            Ok(ShaperResult::Emit(update.into()))
        }
    }

    fn shape_update_differential(
        &self,
        update: UpdateMessage,
        previous: Option<rhai::AST>,
    ) -> Result<ShaperResult, Error> {
        let peer_as = lock!(self.session).remote_asn.unwrap_or(0);
        let peer_ip = match self.neighbor.peer {
            PeerId::Ip(ip) => ip,
            PeerId::Interface(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };

        let former = match previous {
            Some(shaper) => shape_outgoing_update(
                update.clone(),
                &shaper,
                peer_as,
                peer_ip,
                self.log.clone(),
            )?,
            None => ShaperResult::Emit(update.clone().into()),
        };

        let current = self.shape_update_basic(update)?;

        Ok(former.difference(&current))
    }

    /// Derive the next-hop used in Updates carrying NLRI of this AFI/SAFI.
    /// This is a wrapper of select_nexthop which collects all the relevant
    /// state and config needed for the actual selection to occur.
    fn derive_nexthop(
        &self,
        nlri_afi: Afi,
        pc: &PeerConnection<Cnx>,
    ) -> Result<BgpNexthop, Error> {
        let configured_nexthop = match nlri_afi {
            Afi::Ipv4 => lock!(self.session)
                .ipv4_unicast
                .as_ref()
                .and_then(|cfg| cfg.nexthop),
            Afi::Ipv6 => lock!(self.session)
                .ipv6_unicast
                .as_ref()
                .and_then(|cfg| cfg.nexthop),
        };

        select_nexthop(
            nlri_afi,
            pc.conn.local().ip(),
            configured_nexthop,
            &pc.caps,
        )
    }

    /// Add peer-specific path attributes to an UPDATE message.
    /// This adds MED, LOCAL_PREF, and Communities based on session configuration.
    fn enrich_update(&self, update: &mut UpdateMessage) -> Result<(), Error> {
        let session = lock!(self.session);

        // Add MED if configured
        if let Some(med) = session.multi_exit_discriminator {
            update
                .path_attributes
                .push(PathAttributeValue::MultiExitDisc(med).into());
        }

        // Add LOCAL_PREF for iBGP
        if self.is_ibgp().unwrap_or(false) {
            let local_pref = session.local_pref.unwrap_or(0);
            update
                .path_attributes
                .push(PathAttributeValue::LocalPref(local_pref).into());
        }

        // Add communities
        let communities: Vec<Community> = session
            .communities
            .clone()
            .into_iter()
            .map(Community::from)
            .collect();

        if !communities.is_empty() {
            update
                .path_attributes
                .push(PathAttributeValue::Communities(communities).into());
        }

        Ok(())
    }

    /// Apply export policy filtering to UPDATE message.
    /// Filters NLRI based on per-AF export policy configuration.
    fn apply_export_policy(
        &self,
        update: &mut UpdateMessage,
    ) -> Result<(), Error> {
        let session = lock!(self.session);

        // Filter traditional NLRI field (IPv4) using IPv4 export policy
        if let Some(config4) = &session.ipv4_unicast
            && let ImportExportPolicy4::Allow(ref policy4) =
                config4.export_policy
        {
            update.nlri.retain(|p| policy4.contains(p));
        }

        // Filter MP_REACH_NLRI using the appropriate per-AF policy
        if let Some(reach) = update.mp_reach_mut() {
            match reach {
                MpReachNlri::Ipv4Unicast(reach4) => {
                    if let Some(config4) = &session.ipv4_unicast
                        && let ImportExportPolicy4::Allow(ref policy4) =
                            config4.export_policy
                    {
                        reach4.nlri.retain(|p| policy4.contains(p));
                    }
                }
                MpReachNlri::Ipv6Unicast(reach6) => {
                    if let Some(config6) = &session.ipv6_unicast
                        && let ImportExportPolicy6::Allow(ref policy6) =
                            config6.export_policy
                    {
                        reach6.nlri.retain(|p| policy6.contains(p));
                    }
                }
            }
        }

        Ok(())
    }

    /// Build and send a peer-specific UPDATE message.
    ///
    /// This constructs UPDATE messages from type-safe routes and handles:
    /// - Peer-specific next-hop derivation
    /// - AFI-specific encoding (Traditional for IPv4, MP-BGP for IPv6)
    /// - Addition of session-specific attributes (MED, LOCAL_PREF, Communities)
    /// - Export policy filtering
    /// - Shaper policy application
    ///
    /// # Arguments
    /// * `route_update` - Type-safe route update (V4 or V6)
    /// * `pc` - Peer connection (provides next-hop and enrichment context)
    /// * `shaper_application` - How to apply export shaper policy
    fn send_update(
        &self,
        route_update: RouteUpdate,
        pc: &PeerConnection<Cnx>,
        shaper_application: &ShaperApplication,
    ) -> Result<(), Error> {
        // XXX: Handle more originated routes than can fit in a single Update

        // Early exit if nothing to send
        if route_update.is_empty() {
            return Ok(());
        }

        // Build the UpdateMessage based on variant. RFC 7606 compliance:
        // Each RouteUpdate is either an announcement OR withdrawal, never both.
        let mut update = match route_update {
            RouteUpdate::V4(RouteUpdate4::Announce(nlri)) => {
                match self.derive_nexthop(Afi::Ipv4, pc)? {
                    BgpNexthop::Ipv4(nh4) => {
                        let mut path_attributes = self.router.base_attributes();
                        path_attributes
                            .push(PathAttributeValue::NextHop(nh4).into());

                        UpdateMessage {
                            withdrawn: vec![],
                            path_attributes,
                            nlri,
                            ..Default::default()
                        }
                    }
                    nh6 @ BgpNexthop::Ipv6Single(_)
                    | nh6 @ BgpNexthop::Ipv6Double(_) => {
                        let mut path_attrs = self.router.base_attributes();
                        let reach = MpReachNlri::ipv4_unicast(nh6, nlri);
                        path_attrs.push(
                            PathAttributeValue::MpReachNlri(reach).into(),
                        );

                        UpdateMessage {
                            withdrawn: vec![],
                            path_attributes: path_attrs,
                            nlri: vec![],
                            ..Default::default()
                        }
                    }
                }
            }
            RouteUpdate::V4(RouteUpdate4::Withdraw(withdrawn)) => {
                // Traditional withdrawals don't need path attributes
                UpdateMessage {
                    withdrawn,
                    path_attributes: vec![],
                    nlri: vec![],
                    ..Default::default()
                }
            }
            RouteUpdate::V6(RouteUpdate6::Announce(nlri)) => {
                let nh6 = self.derive_nexthop(Afi::Ipv6, pc)?;
                if matches!(nh6, BgpNexthop::Ipv4(_)) {
                    return Err(Error::InvalidAddress(
                        "IPv6 routes require IPv6 next-hop".into(),
                    ));
                }

                let mut path_attrs = self.router.base_attributes();
                let reach = MpReachNlri::ipv6_unicast(nh6, nlri);
                path_attrs.push(PathAttributeValue::MpReachNlri(reach).into());

                UpdateMessage {
                    withdrawn: vec![],
                    path_attributes: path_attrs,
                    nlri: vec![],
                    ..Default::default()
                }
            }
            RouteUpdate::V6(RouteUpdate6::Withdraw(withdrawn)) => {
                // MP_UNREACH_NLRI for IPv6 withdrawals
                let unreach = MpUnreachNlri::ipv6_unicast(withdrawn);
                let path_attrs =
                    vec![PathAttributeValue::MpUnreachNlri(unreach).into()];

                UpdateMessage {
                    withdrawn: vec![],
                    path_attributes: path_attrs,
                    nlri: vec![],
                    ..Default::default()
                }
            }
        };

        // 3. Add peer-specific enrichments
        self.enrich_update(&mut update)?;

        // 4. Apply export policy filtering
        self.apply_export_policy(&mut update)?;

        // Check if update was completely filtered out
        let has_content = !update.nlri.is_empty()
            || !update.withdrawn.is_empty()
            || update.path_attributes.iter().any(|a| {
                matches!(
                    a.value,
                    PathAttributeValue::MpReachNlri(_)
                        | PathAttributeValue::MpUnreachNlri(_)
                )
            });

        if !has_content {
            session_log!(
                self,
                debug,
                pc.conn,
                "update completely filtered by export policy";
            );
            return Ok(());
        }

        // 5. Apply shaper policy
        let shaped_update =
            match self.shape_update(update, shaper_application)? {
                ShaperResult::Emit(msg) => msg,
                ShaperResult::Drop => {
                    session_log!(
                        self,
                        debug,
                        pc.conn,
                        "update dropped by shaper policy";
                    );
                    return Ok(());
                }
            };

        // 6. Send the message
        self.send_update_message(shaped_update, pc)
    }

    /// Send a pre-constructed UPDATE message to peer.
    /// This is the LOW-LEVEL send operation extracted from old send_update().
    fn send_update_message(
        &self,
        update: Message,
        pc: &PeerConnection<Cnx>,
    ) -> Result<(), Error> {
        self.send_message(&pc.conn, update)
    }

    fn transition_from_idle(&self) -> FsmState<Cnx> {
        // peer is passive
        if lock!(self.session).passive_tcp_establishment {
            session_timer!(self, connect_retry).stop();
            return FsmState::Active;
        }

        // peer is active
        session_timer!(self, connect_retry).restart();
        session_log_lite!(self, debug, "starting connect attempt";);
        // Evaluate timeout before calling to avoid holding timer lock
        let timeout = connect_timeout!(self);
        self.initiate_connection(timeout);
        FsmState::Connect
    }

    /// Remove prefixes received from the session peer from our RIB and issue a
    /// withdraw to the peer.
    fn cleanup_established(&self, pc: &PeerConnection<Cnx>) {
        conn_timer!(pc.conn, hold).disable();
        conn_timer!(pc.conn, keepalive).disable();
        session_timer!(self, connect_retry).stop();

        let peer_id = self.peer_id();
        if pc.ipv4_unicast.negotiated() {
            write_lock!(self.fanout4).remove_egress(&peer_id);
        }
        if pc.ipv6_unicast.negotiated() {
            write_lock!(self.fanout6).remove_egress(&peer_id);
        }

        // remove peer prefixes from db
        self.db.remove_bgp_prefixes_from_peer(&self.peer_id());
    }

    /// Exit the established state into Idle.
    fn exit_established(&self, pc: PeerConnection<Cnx>) -> FsmState<Cnx> {
        self.cleanup_established(&pc);
        FsmState::Idle
    }

    fn bump_msg_counter(&self, msg: MessageKind, unexpected: bool) {
        match msg {
            MessageKind::Open => {
                self.counters.opens_received.fetch_add(1, Ordering::Relaxed);
            }
            MessageKind::Notification => {
                self.counters
                    .notifications_received
                    .fetch_add(1, Ordering::Relaxed);
            }
            MessageKind::KeepAlive => {
                self.counters
                    .keepalives_received
                    .fetch_add(1, Ordering::Relaxed);
            }
            MessageKind::Update => {
                self.counters
                    .updates_received
                    .fetch_add(1, Ordering::Relaxed);
            }
            MessageKind::RouteRefresh => {
                self.counters
                    .route_refresh_received
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        if unexpected {
            match msg {
                MessageKind::Open => {
                    self.counters
                        .unexpected_open_message
                        .fetch_add(1, Ordering::Relaxed);
                }
                MessageKind::Notification => {
                    self.counters
                        .unexpected_notification_message
                        .fetch_add(1, Ordering::Relaxed);
                }
                MessageKind::KeepAlive => {
                    self.counters
                        .unexpected_keepalive_message
                        .fetch_add(1, Ordering::Relaxed);
                }
                MessageKind::Update => {
                    self.counters
                        .unexpected_update_message
                        .fetch_add(1, Ordering::Relaxed);
                }
                MessageKind::RouteRefresh => {
                    self.counters
                        .unexpected_route_refresh_message
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Helper method to centralize the cleanup process for connections needing
    /// to be stopped. When looking at the FSM description in RFC 4271, there
    /// are a lot of commonalities as to what items need to be updated upon a
    /// given error condition, regardless of what FSM state that error condition
    /// was encountered in. This method is intended to centralize many of these
    /// situations into a single location. The StopReason enum is used to
    /// indicate which condition was encountered so we know what set of items
    /// need to be updated.
    fn stop(
        &self,
        conn1: Option<&Cnx>,
        conn2: Option<&Cnx>,
        reason: StopReason,
    ) {
        match reason {
            StopReason::Reset => {
                if let Some(c1) = conn1 {
                    self.send_admin_reset_notification(c1);
                }
                if let Some(c2) = conn2 {
                    self.send_admin_reset_notification(c2);
                }
                self.counters
                    .connection_retries
                    .fetch_add(1, Ordering::Relaxed);
                session_timer!(self, connect_retry).stop();
            }

            StopReason::Shutdown => {
                if let Some(c1) = conn1 {
                    self.send_admin_shutdown_notification(c1);
                }
                if let Some(c2) = conn2 {
                    self.send_admin_shutdown_notification(c2);
                }
                self.counters
                    .connection_retries
                    .fetch_add(1, Ordering::Relaxed);
                session_timer!(self, connect_retry).stop();
            }

            StopReason::FsmError => {
                if let Some(c1) = conn1 {
                    self.send_fsm_notification(c1)
                }
                if let Some(c2) = conn2 {
                    self.send_fsm_notification(c2)
                }
                self.counters
                    .connection_retries
                    .fetch_add(1, Ordering::Relaxed);
                session_timer!(self, connect_retry).stop();
            }

            StopReason::UnacceptableOpen => {
                self.counters
                    .connection_retries
                    .fetch_add(1, Ordering::Relaxed);
                session_timer!(self, connect_retry).stop();
            }

            StopReason::HoldTimeExpired => {
                if let Some(c1) = conn1 {
                    self.send_hold_timer_expired_notification(c1);
                    conn_timer!(c1, hold).disable();
                }
                if let Some(c2) = conn2 {
                    self.send_hold_timer_expired_notification(c2);
                    conn_timer!(c2, hold).disable();
                }
                self.counters
                    .hold_timer_expirations
                    .fetch_add(1, Ordering::Relaxed);
                self.counters
                    .connection_retries
                    .fetch_add(1, Ordering::Relaxed);
                session_timer!(self, connect_retry).stop();
            }

            StopReason::ConnectionRejected => {
                if let Some(c1) = conn1 {
                    self.send_rejected_notification(c1);
                }
                if let Some(c2) = conn2 {
                    self.send_rejected_notification(c2);
                }
            }

            StopReason::CollisionResolution => {
                if let Some(c1) = conn1 {
                    self.send_collision_resolution_notification(c1);
                }
                if let Some(c2) = conn2 {
                    self.send_collision_resolution_notification(c2);
                }
            }
            StopReason::IoError => {}

            StopReason::ParseError {
                error_code,
                error_subcode,
            } => {
                if let Some(c1) = conn1 {
                    self.send_notification(
                        c1,
                        NotificationMessage::new(error_code, error_subcode),
                    );
                }
                if let Some(c2) = conn2 {
                    self.send_notification(
                        c2,
                        NotificationMessage::new(error_code, error_subcode),
                    );
                }
                self.counters
                    .connection_retries
                    .fetch_add(1, Ordering::Relaxed);
                session_timer!(self, connect_retry).stop();
            }
            StopReason::NotificationReceived => {
                self.counters
                    .connection_retries
                    .fetch_add(1, Ordering::Relaxed);
                session_timer!(self, connect_retry).stop();
            }
        }

        if let Some(c1) = conn1 {
            self.unregister_conn(c1.id());
        }

        if let Some(c2) = conn2 {
            self.unregister_conn(c2.id());
        }
    }

    /// Apply an update by adding it to our RIB.
    fn apply_update(
        &self,
        mut update: UpdateMessage,
        pc: &PeerConnection<Cnx>,
    ) {
        if let Err(e) = self.check_update(&update, pc.asn) {
            session_log!(
                self,
                warn,
                pc.conn,
                "update check failed: {e}";
                "error" => format!("{e}"),
                "message" => "update",
                "message_contents" => format!("{update}")
            );
            return;
        }

        // Filter MP-BGP attributes based on negotiation state.
        // Attributes for unnegotiated AFI/SAFIs are silently removed.
        // Note: This function currently never fails, but we keep the error
        // handling pattern for future extensibility.
        if let Err(e) = self.check_afi_safi_negotiation(&mut update, pc) {
            session_log!(
                self,
                error,
                pc.conn,
                "AFI/SAFI negotiation check failed: {e}";
                "error" => format!("{e}"),
                "message" => "update"
            );
            return;
        }

        self.apply_static_update_policy(&mut update);

        if let Some(checker) = read_lock!(self.router.policy.checker).as_ref() {
            let peer_ip = match self.neighbor.peer {
                PeerId::Ip(ip) => ip,
                PeerId::Interface(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            match crate::policy::check_incoming_update(
                update.clone(),
                checker,
                pc.asn,
                peer_ip,
                self.log.clone(),
            ) {
                Ok(result) => match result {
                    CheckerResult::Accept => {}
                    CheckerResult::Drop => {
                        return;
                    }
                },
                Err(e) => {
                    session_log!(
                        self,
                        error,
                        pc.conn,
                        "open checker exec failed: {e}";
                        "error" => format!("{e}")
                    );
                }
            }
        }

        {
            let session = lock!(self.session);

            // Filter traditional NLRI field (IPv4) using IPv4 import policy
            if let Some(config4) = &session.ipv4_unicast
                && let ImportExportPolicy4::Allow(ref policy4) =
                    config4.import_policy
            {
                update.nlri.retain(|p| policy4.contains(p));
            }

            // Filter MP_REACH_NLRI using the appropriate per-AF policy
            if let Some(reach) = update.mp_reach_mut() {
                match reach {
                    MpReachNlri::Ipv4Unicast(reach4) => {
                        if let Some(config4) = &session.ipv4_unicast
                            && let ImportExportPolicy4::Allow(ref policy4) =
                                config4.import_policy
                        {
                            reach4.nlri.retain(|p| policy4.contains(p));
                        }
                    }
                    MpReachNlri::Ipv6Unicast(reach6) => {
                        if let Some(config6) = &session.ipv6_unicast
                            && let ImportExportPolicy6::Allow(ref policy6) =
                                config6.import_policy
                        {
                            reach6.nlri.retain(|p| policy6.contains(p));
                        }
                    }
                }
            }
        }

        self.update_rib(&update, pc);

        // NOTE: for now we are only acting as an edge router. This means we
        //       do not redistribute announcements. If this changes, uncomment
        //       the following to enable redistribution.
        //
        //    self.fanout_update(&update);
    }

    /// Filter MP-BGP attributes based on AFI/SAFI negotiation state.
    ///
    /// This checks whether the AFI/SAFI in MP_REACH_NLRI and MP_UNREACH_NLRI
    /// attributes were negotiated with the peer during capability exchange.
    /// Attributes for unnegotiated AFI/SAFIs are silently filtered out
    /// (logged as warnings but not treated as errors).
    ///
    /// This approach aligns with RFC 4760 Section 7's "AFI/SAFI disable"
    /// concept: routes for unnegotiated address families are simply ignored.
    ///
    /// ## Note on Error Handling
    ///
    /// Structural errors (duplicate attributes, malformed wire format,
    /// unsupported AFI/SAFI values) are caught during parsing in
    /// `update_message_from_wire()` and `connection/tcp.rs`, which triggers
    /// appropriate error handling per RFC 7606. This function only handles
    /// the negotiation state check.
    fn check_afi_safi_negotiation(
        &self,
        update: &mut UpdateMessage,
        pc: &PeerConnection<Cnx>,
    ) -> Result<(), Error> {
        // We'll rebuild the attributes list, filtering out unnegotiated AFI/SAFIs.
        // Note: AFI/SAFI and NLRI validation happens during parsing (from_wire),
        // so we only need to check negotiation state here.
        let mut validated_attributes = Vec::new();

        for attr in &update.path_attributes {
            match &attr.value {
                PathAttributeValue::MpReachNlri(mp_reach) => {
                    // AFI/SAFI and nexthop/NLRI are already validated during
                    // parsing (from_wire). We only need to check negotiation.
                    let afi = mp_reach.afi();
                    let safi = mp_reach.safi();

                    // RFC 4760 §3: Check reserved byte (must be 0, but must be ignored)
                    let reserved = match mp_reach {
                        MpReachNlri::Ipv4Unicast(inner) => inner.reserved,
                        MpReachNlri::Ipv6Unicast(inner) => inner.reserved,
                    };
                    if reserved != 0 {
                        session_log!(
                            self,
                            warn,
                            pc.conn,
                            "MP_REACH_NLRI reserved byte is non-zero: {} (RFC 2858 'Number of SNPAs', obsoleted by RFC 4760)",
                            reserved;
                        );
                    }

                    // Check if AFI/SAFI was negotiated
                    let afi_state = match (afi, safi) {
                        (Afi::Ipv4, Safi::Unicast) => pc.ipv4_unicast,
                        (Afi::Ipv6, Safi::Unicast) => pc.ipv6_unicast,
                    };

                    if !afi_state.negotiated() {
                        session_log!(
                            self,
                            warn,
                            pc.conn,
                            "MP_REACH_NLRI for unnegotiated AFI/SAFI: {}/{}: {:?}",
                            afi,
                            safi,
                            afi_state;
                        );

                        self.counters
                            .unnegotiated_address_family
                            .fetch_add(1, Ordering::Relaxed);

                        // Don't send notification - just filter silently
                        continue;
                    }

                    // The attribute is already validated, keep it
                    validated_attributes.push(attr.clone());
                }

                PathAttributeValue::MpUnreachNlri(mp_unreach) => {
                    // AFI/SAFI and withdrawn routes are already validated during
                    // parsing (from_wire). We only need to check negotiation.
                    let afi = mp_unreach.afi();
                    let safi = mp_unreach.safi();

                    // Check if AFI/SAFI was negotiated
                    let afi_state = match (afi, safi) {
                        (Afi::Ipv4, Safi::Unicast) => pc.ipv4_unicast,
                        (Afi::Ipv6, Safi::Unicast) => pc.ipv6_unicast,
                    };

                    if !afi_state.negotiated() {
                        session_log!(
                            self,
                            warn,
                            pc.conn,
                            "MP_UNREACH_NLRI for unnegotiated AFI/SAFI: {}/{}",
                            afi, safi;
                        );

                        self.counters
                            .unnegotiated_address_family
                            .fetch_add(1, Ordering::Relaxed);

                        // Don't send notification - just filter silently
                        continue;
                    }

                    // The attribute is already validated, keep it
                    validated_attributes.push(attr.clone());
                }

                _ => {
                    // Keep all other attributes as-is
                    validated_attributes.push(attr.clone());
                }
            }
        }

        update.path_attributes = validated_attributes;
        Ok(())
    }

    pub fn refresh_react4(
        &self,
        pc: &PeerConnection<Cnx>,
    ) -> Result<(), Error> {
        if !pc.ipv4_unicast.negotiated() {
            return Ok(());
        }

        let originated = match self.db.get_origin4(self.asn) {
            Ok(value) => value,
            Err(e) => {
                session_log!(
                    self,
                    error,
                    pc.conn,
                    "failed to get originated IPv4 routes from db";
                    "error" => format!("{e}")
                );
                // This is not a protocol level issue
                return Ok(());
            }
        };

        if !originated.is_empty() {
            self.send_update(
                RouteUpdate::V4(RouteUpdate4::Announce(originated)),
                pc,
                &ShaperApplication::Current,
            )?;
        }
        Ok(())
    }

    pub fn refresh_react6(
        &self,
        pc: &PeerConnection<Cnx>,
    ) -> Result<(), Error> {
        if !pc.ipv6_unicast.negotiated() {
            return Ok(());
        }

        let originated = match self.db.get_origin6(self.asn) {
            Ok(value) => value,
            Err(e) => {
                session_log!(
                    self,
                    error,
                    pc.conn,
                    "failed to get originated IPv6 routes from db";
                    "error" => format!("{e}")
                );
                // This is not a protocol level issue
                return Ok(());
            }
        };

        if !originated.is_empty() {
            self.send_update(
                RouteUpdate::V6(RouteUpdate6::Announce(originated)),
                pc,
                &ShaperApplication::Current,
            )?;
        }
        Ok(())
    }

    fn refresh_react(
        &self,
        af: Afi,
        pc: &PeerConnection<Cnx>,
    ) -> Result<(), Error> {
        match af {
            Afi::Ipv4 => self.refresh_react4(pc),
            Afi::Ipv6 => self.refresh_react6(pc),
        }
    }

    fn handle_refresh(
        &self,
        msg: RouteRefreshMessage,
        pc: &PeerConnection<Cnx>,
    ) -> Result<(), Error> {
        if msg.safi != u8::from(Safi::Unicast) {
            return Err(Error::UnsupportedAddressFamily(msg.afi, msg.safi));
        }

        let af = match Afi::try_from(msg.afi) {
            Ok(afi) => afi,
            Err(_) => {
                return Err(Error::UnsupportedAddressFamily(msg.afi, msg.safi));
            }
        };

        self.refresh_react(af, pc)
    }

    /// Update this router's RIB based on an update message from a peer.
    fn update_rib(&self, update: &UpdateMessage, pc: &PeerConnection<Cnx>) {
        let originated4 = match self.db.get_origin4(self.asn) {
            Ok(value) => value,
            Err(e) => {
                session_log!(
                    self,
                    error,
                    pc.conn,
                    "failed to get originated ipv4 routes from db: {e}";
                    "error" => format!("{e}")
                );
                Vec::new()
            }
        };

        let withdrawn: Vec<RibPrefix> = update
            .withdrawn
            .iter()
            .filter(|p| !originated4.contains(p) && p.valid_for_rib())
            .copied()
            .map(|p| RibPrefix::with_host_cleared(p.into()))
            .collect();

        self.db.remove_bgp_prefixes(&withdrawn, &self.peer_id());

        if let Some(nexthop) = update.nexthop4().map(IpAddr::V4) {
            let nlri: Vec<RibPrefix> = update
                .nlri
                .iter()
                .filter(|p| {
                    !originated4.contains(p)
                        && p.valid_for_rib()
                        && !self.prefix_via_self(IpNet::V4(**p), nexthop)
                })
                .copied()
                .map(|p| RibPrefix::with_host_cleared(p.into()))
                .collect();

            if !nlri.is_empty() {
                let mut as_path = Vec::new();
                if let Some(segments_list) = update.as_path() {
                    for segments in &segments_list {
                        as_path.extend(segments.value.iter());
                    }
                }
                let nexthop_interface =
                    derive_nexthop_interface(&self.peer_id(), nexthop);
                let path = mg_api_types::rdb::path::Path {
                    nexthop,
                    nexthop_interface,
                    shutdown: update.graceful_shutdown(),
                    rib_priority: DEFAULT_RIB_PRIORITY_BGP,
                    bgp: Some(BgpPathProperties {
                        origin_as: pc.asn,
                        peer: self.peer_id(),
                        id: pc.id,
                        med: update.multi_exit_discriminator(),
                        local_pref: update.local_pref(),
                        as_path,
                        stale: None,
                    }),
                    vlan_id: lock!(self.session).vlan_id,
                };

                self.db.add_bgp_prefixes(&nlri, path.clone());
            }
        } else if !update.nlri.is_empty() {
            session_log!(
                self,
                warn,
                pc.conn,
                "update has traditional nlri encoding but no nexthop4";
                "message" => "update",
                "message_contents" => format!("{update}").as_str()
            );
            self.counters
                .update_nexhop_missing
                .fetch_add(1, Ordering::Relaxed);
        }

        // Process MP_REACH_NLRI for IPv4 and IPv6 routes
        if let Some(reach) = update.mp_reach() {
            match reach {
                MpReachNlri::Ipv4Unicast(reach4) => {
                    let mp_nexthop = match &reach4.nexthop {
                        BgpNexthop::Ipv4(ip4) => IpAddr::V4(*ip4),
                        BgpNexthop::Ipv6Single(ip6) => IpAddr::V6(*ip6),
                        BgpNexthop::Ipv6Double(addrs) => {
                            if self.is_unnumbered() {
                                IpAddr::V6(addrs.link_local)
                            } else {
                                IpAddr::V6(addrs.global)
                            }
                        }
                    };

                    let mp_nlri4: Vec<RibPrefix> = reach4
                        .nlri
                        .iter()
                        .filter(|p| {
                            !originated4.contains(p)
                                && p.valid_for_rib()
                                && !self
                                    .prefix_via_self(IpNet::V4(**p), mp_nexthop)
                        })
                        .copied()
                        .map(|p| RibPrefix::with_host_cleared(p.into()))
                        .collect();

                    if !mp_nlri4.is_empty() {
                        let mut as_path = Vec::new();
                        if let Some(segments_list) = update.as_path() {
                            for segments in &segments_list {
                                as_path.extend(segments.value.iter());
                            }
                        }
                        let nexthop_interface = derive_nexthop_interface(
                            &self.peer_id(),
                            mp_nexthop,
                        );
                        let path4 = mg_api_types::rdb::path::Path {
                            nexthop: mp_nexthop,
                            nexthop_interface,
                            shutdown: update.graceful_shutdown(),
                            rib_priority: DEFAULT_RIB_PRIORITY_BGP,
                            bgp: Some(BgpPathProperties {
                                origin_as: pc.asn,
                                peer: self.peer_id(),
                                id: pc.id,
                                med: update.multi_exit_discriminator(),
                                local_pref: update.local_pref(),
                                as_path,
                                stale: None,
                            }),
                            vlan_id: lock!(self.session).vlan_id,
                        };

                        self.db.add_bgp_prefixes(&mp_nlri4, path4);
                    }
                }
                MpReachNlri::Ipv6Unicast(reach6) => {
                    let originated6 = match self.db.get_origin6(self.asn) {
                        Ok(value) => value,
                        Err(e) => {
                            session_log!(
                                self,
                                error,
                                pc.conn,
                                "failed to get originated ipv6 routes from db: {e}";
                                "error" => format!("{e}")
                            );
                            Vec::new()
                        }
                    };

                    let nexthop6 = match &reach6.nexthop {
                        BgpNexthop::Ipv6Single(ip6) => IpAddr::V6(*ip6),
                        BgpNexthop::Ipv6Double(addrs) => {
                            if self.is_unnumbered() {
                                IpAddr::V6(addrs.link_local)
                            } else {
                                IpAddr::V6(addrs.global)
                            }
                        }
                        BgpNexthop::Ipv4(ip4) => {
                            // IPv4 nexthop for IPv6 routes is unusual but possible
                            // in some configurations (e.g., IPv4-mapped IPv6)
                            session_log!(
                                self,
                                warn,
                                pc.conn,
                                "IPv4 nexthop in IPv6 MP_REACH_NLRI";
                                "nexthop" => format!("{ip4}")
                            );
                            IpAddr::V4(*ip4)
                        }
                    };

                    let nlri6: Vec<RibPrefix> = reach6
                        .nlri
                        .iter()
                        .filter(|p| {
                            !originated6.contains(p)
                                && p.valid_for_rib()
                                && !self
                                    .prefix_via_self(IpNet::V6(**p), nexthop6)
                        })
                        .copied()
                        .map(|p| RibPrefix::with_host_cleared(p.into()))
                        .collect();

                    if !nlri6.is_empty() {
                        let mut as_path = Vec::new();
                        if let Some(segments_list) = update.as_path() {
                            for segments in &segments_list {
                                as_path.extend(segments.value.iter());
                            }
                        }
                        let nexthop_interface =
                            derive_nexthop_interface(&self.peer_id(), nexthop6);
                        let path6 = mg_api_types::rdb::path::Path {
                            nexthop: nexthop6,
                            nexthop_interface,
                            shutdown: update.graceful_shutdown(),
                            rib_priority: DEFAULT_RIB_PRIORITY_BGP,
                            bgp: Some(BgpPathProperties {
                                origin_as: pc.asn,
                                peer: self.peer_id(),
                                id: pc.id,
                                med: update.multi_exit_discriminator(),
                                local_pref: update.local_pref(),
                                as_path,
                                stale: None,
                            }),
                            vlan_id: lock!(self.session).vlan_id,
                        };

                        self.db.add_bgp_prefixes(&nlri6, path6);
                    }
                }
            }
        }

        // Process MP_UNREACH_NLRI for IPv4 and IPv6 withdrawals
        if let Some(unreach) = update.mp_unreach() {
            match unreach {
                MpUnreachNlri::Ipv4Unicast(unreach4) => {
                    let mp_withdrawn4: Vec<RibPrefix> = unreach4
                        .withdrawn
                        .iter()
                        .filter(|p| {
                            !originated4.contains(p) && p.valid_for_rib()
                        })
                        .copied()
                        .map(|p| RibPrefix::with_host_cleared(p.into()))
                        .collect();

                    self.db
                        .remove_bgp_prefixes(&mp_withdrawn4, &self.peer_id());
                }
                MpUnreachNlri::Ipv6Unicast(unreach6) => {
                    let originated6 = match self.db.get_origin6(self.asn) {
                        Ok(value) => value,
                        Err(e) => {
                            session_log!(
                                self,
                                error,
                                pc.conn,
                                "failed to get originated ipv6 routes for withdrawal: {e}";
                                "error" => format!("{e}")
                            );
                            Vec::new()
                        }
                    };

                    let withdrawn6: Vec<RibPrefix> = unreach6
                        .withdrawn
                        .iter()
                        .filter(|p| {
                            !originated6.contains(p) && p.valid_for_rib()
                        })
                        .copied()
                        .map(|p| RibPrefix::with_host_cleared(p.into()))
                        .collect();

                    self.db.remove_bgp_prefixes(&withdrawn6, &self.peer_id());
                }
            }
        }
    }

    /// Perform a set of checks on an update to see if we can accept it.
    fn check_update(
        &self,
        update: &UpdateMessage,
        peer_as: u32,
    ) -> Result<(), Error> {
        // Path vector routing and prefix validation
        self.check_for_self_in_path(update)?;

        // Optional enforce-first-AS validation
        let info = lock!(self.session);
        if info.enforce_first_as {
            self.enforce_first_as(update, peer_as)?;
        }
        Ok(())
    }

    fn apply_static_update_policy(&self, update: &mut UpdateMessage) {
        if self.is_ebgp().unwrap_or(false) {
            update.clear_local_pref()
        }
        if let Some(pref) = lock!(self.session).local_pref {
            update.set_local_pref(pref);
        }
    }

    /// Do not accept routes that have our ASN in the AS_PATH e.g., do
    /// path-vector routing not distance-vector routing.
    fn check_for_self_in_path(
        &self,
        update: &UpdateMessage,
    ) -> Result<(), Error> {
        let asn = match self.asn {
            Asn::TwoOctet(asn) => asn as u32,
            Asn::FourOctet(asn) => asn,
        };
        for pa in &update.path_attributes {
            let path = match &pa.value {
                PathAttributeValue::AsPath(segments) => segments,
                PathAttributeValue::As4Path(segments) => segments,
                _ => continue,
            };
            for segment in path {
                if segment.value.contains(&asn) {
                    return Err(Error::SelfLoopDetected);
                }
            }
        }
        Ok(())
    }

    /// Do not accept routes advertised with themselves as the next-hop.
    /// e.g.
    /// Do not allow 2001::1/32 with a nexthop of 2001::1
    fn prefix_via_self(&self, prefix: IpNet, nexthop: IpAddr) -> bool {
        match (prefix, nexthop) {
            (IpNet::V4(p4), IpAddr::V4(ip4)) => {
                p4.width() == IPV4_NET_WIDTH_MAX && p4.addr() == ip4
            }
            (IpNet::V6(p6), IpAddr::V6(ip6)) => {
                p6.width() == IPV6_NET_WIDTH_MAX && p6.addr() == ip6
            }
            _ => false,
        }
    }

    fn enforce_first_as(
        &self,
        update: &UpdateMessage,
        peer_as: u32,
    ) -> Result<(), Error> {
        let path = match update.as_path() {
            Some(path) => path,
            None => return Err(Error::MissingAsPath),
        };
        let path: Vec<u32> = path.into_iter().flat_map(|x| x.value).collect();
        if path.is_empty() {
            return Err(Error::EmptyAsPath);
        }

        if path[0] != peer_as {
            return Err(Error::EnforceAsFirst(peer_as, path));
        }

        Ok(())
    }

    /// Return the current BGP peer state of this session runner.
    pub fn state(&self) -> FsmStateKind {
        *lock!(self.state)
    }

    /// Return the learned remote ASN of the peer (if any).
    pub fn remote_asn(&self) -> Option<u32> {
        // Query the registry's primary connection
        if let Some(ConnectionKind::Full(pc)) =
            lock!(self.connection_registry).primary()
        {
            return Some(pc.asn);
        }
        None
    }

    /// Return the learned remote BGP-ID of the peer (if any).
    pub fn remote_id(&self) -> Option<u32> {
        // Query the registry's primary connection
        if let Some(ConnectionKind::Full(pc)) =
            lock!(self.connection_registry).primary()
        {
            return Some(pc.id);
        }
        None
    }

    /// Return how long the BGP peer state machine has been in the current
    /// state.
    pub fn current_state_duration(&self) -> Duration {
        lock!(self.last_state_change).elapsed()
    }

    pub fn update_session_parameters(
        &self,
        cfg: PeerConfig,
        info: SessionInfo,
    ) -> Result<(), Error> {
        let mut reset_needed = self.update_session_config(cfg)?;
        reset_needed |= self.update_session_info(info)?;

        if reset_needed {
            self.event_tx
                .send(FsmEvent::Admin(AdminEvent::Reset))
                .map_err(|e| Error::EventSend(e.to_string()))?;
        }

        Ok(())
    }

    pub fn update_session_config(
        &self,
        cfg: PeerConfig,
    ) -> Result<bool, Error> {
        *lock!(self.neighbor.name) = cfg.name;
        let mut reset_needed = false;

        // We don't validate that cfg.peer matches self.neighbor.peer here.
        // Session identity is enforced by the lookup mechanism - you can only
        // update a session you found via its PeerId.

        if cfg.keepalive >= cfg.hold_time {
            return Err(Error::KeepaliveLargerThanHoldTime);
        }

        {
            let mut guard = lock!(self.session);
            if guard.hold_time.as_secs() != cfg.hold_time {
                guard.hold_time = Duration::from_secs(cfg.hold_time);
                reset_needed = true;
            }

            if guard.keepalive_time.as_secs() != cfg.keepalive {
                guard.keepalive_time = Duration::from_secs(cfg.keepalive);
                reset_needed = true;
            }

            session_timer!(self, idle_hold).interval =
                Duration::from_secs(cfg.idle_hold_time);

            guard.delay_open_time = Duration::from_secs(cfg.delay_open);
            guard.connect_retry_time = Duration::from_secs(cfg.connect_retry);
        }

        Ok(reset_needed)
    }

    pub fn update_session_info(
        &self,
        info: SessionInfo,
    ) -> Result<bool, Error> {
        let mut reset_needed = false;
        let mut readvertise_needed4 = false;
        let mut readvertise_needed6 = false;
        let mut refresh_needed4 = false;
        let mut refresh_needed6 = false;
        let mut current = lock!(self.session);

        current.passive_tcp_establishment = info.passive_tcp_establishment;
        current.deterministic_collision_resolution =
            info.deterministic_collision_resolution;

        if current.remote_asn != info.remote_asn {
            current.remote_asn = info.remote_asn;
            reset_needed = true;
        }

        if current.remote_id != info.remote_id {
            current.remote_id = info.remote_id;
            reset_needed = true;
        }

        if current.min_ttl != info.min_ttl {
            current.min_ttl = info.min_ttl;
            reset_needed = true;
        }

        if current.md5_auth_key != info.md5_auth_key {
            current.md5_auth_key = info.md5_auth_key;
            reset_needed = true;
        }

        if current.multi_exit_discriminator != info.multi_exit_discriminator {
            current.multi_exit_discriminator = info.multi_exit_discriminator;
            readvertise_needed4 = true;
            readvertise_needed6 = true;
        }

        if current.communities != info.communities {
            current.communities.clone_from(&info.communities);
            readvertise_needed4 = true;
            readvertise_needed6 = true;
        }

        if current.local_pref != info.local_pref {
            current.local_pref = info.local_pref;
            refresh_needed4 = true;
            refresh_needed6 = true;
        }

        if current.enforce_first_as != info.enforce_first_as {
            current.enforce_first_as = info.enforce_first_as;
            // XXX: handle more gracefully.
            //      disabling = send route refresh
            //      enabling = run rib walker + delete paths failing check
            reset_needed = true;
        }

        if current.vlan_id != info.vlan_id {
            current.vlan_id = info.vlan_id;
            reset_needed = true;
        }

        // Update jitter settings (no session reset required)
        if current.connect_retry_jitter != info.connect_retry_jitter {
            current.connect_retry_jitter = info.connect_retry_jitter;
            lock!(self.clock.timers.connect_retry)
                .set_jitter_range(info.connect_retry_jitter);
        }

        if current.idle_hold_jitter != info.idle_hold_jitter {
            current.idle_hold_jitter = info.idle_hold_jitter;
            lock!(self.clock.timers.idle_hold)
                .set_jitter_range(info.idle_hold_jitter);
        }

        // ===== Handle IPv4 Unicast configuration changes =====
        if current.ipv4_unicast != info.ipv4_unicast {
            let current_v4 = current.ipv4_unicast.as_ref();
            let info_v4 = info.ipv4_unicast.as_ref();

            // Import policy changed - trigger route refresh
            if current_v4.map(|c| &c.import_policy)
                != info_v4.map(|c| &c.import_policy)
            {
                refresh_needed4 = true;
            }

            // Nexthop override changed - trigger re-advertisement
            if current_v4.map(|c| c.nexthop) != info_v4.map(|c| c.nexthop) {
                readvertise_needed4 = true;
            }

            // Export policy changed - send FSM notification
            if current_v4.map(|c| &c.export_policy)
                != info_v4.map(|c| &c.export_policy)
            {
                let previous4 = current_v4
                    .map(|c| c.export_policy.clone())
                    .unwrap_or_default();
                self.event_tx
                    .send(FsmEvent::Admin(AdminEvent::ExportPolicyChanged(
                        ImportExportPolicy::V4(previous4),
                    )))
                    .map_err(|e| Error::EventSend(e.to_string()))?;
            }

            current.ipv4_unicast = info.ipv4_unicast.clone();
        }

        // ===== Handle IPv6 Unicast configuration changes =====
        if current.ipv6_unicast != info.ipv6_unicast {
            let current_v6 = current.ipv6_unicast.as_ref();
            let info_v6 = info.ipv6_unicast.as_ref();

            // Import policy changed - trigger route refresh
            if current_v6.map(|c| &c.import_policy)
                != info_v6.map(|c| &c.import_policy)
            {
                refresh_needed6 = true;
            }

            // Nexthop override changed - trigger re-advertisement
            if current_v6.map(|c| c.nexthop) != info_v6.map(|c| c.nexthop) {
                readvertise_needed6 = true;
            }

            // Export policy changed - send FSM notification
            if current_v6.map(|c| &c.export_policy)
                != info_v6.map(|c| &c.export_policy)
            {
                let previous6 = current_v6
                    .map(|c| c.export_policy.clone())
                    .unwrap_or_default();
                self.event_tx
                    .send(FsmEvent::Admin(AdminEvent::ExportPolicyChanged(
                        ImportExportPolicy::V6(previous6),
                    )))
                    .map_err(|e| Error::EventSend(e.to_string()))?;
            }

            current.ipv6_unicast = info.ipv6_unicast.clone();
        }

        drop(current);

        if readvertise_needed4 {
            self.event_tx
                .send(FsmEvent::Admin(AdminEvent::ReAdvertiseRoutes(Afi::Ipv4)))
                .map_err(|e| Error::EventSend(e.to_string()))?;
        }

        if readvertise_needed6 {
            self.event_tx
                .send(FsmEvent::Admin(AdminEvent::ReAdvertiseRoutes(Afi::Ipv6)))
                .map_err(|e| Error::EventSend(e.to_string()))?;
        }

        if refresh_needed4 {
            self.event_tx
                .send(FsmEvent::Admin(AdminEvent::SendRouteRefresh(Afi::Ipv4)))
                .map_err(|e| Error::EventSend(e.to_string()))?;
        }

        if refresh_needed6 {
            self.event_tx
                .send(FsmEvent::Admin(AdminEvent::SendRouteRefresh(Afi::Ipv6)))
                .map_err(|e| Error::EventSend(e.to_string()))?;
        }

        Ok(reset_needed)
    }

    /// Get all registered connections
    pub fn all_connections(&self) -> Vec<ConnectionKind<Cnx>> {
        lock!(self.connection_registry)
            .all_connections()
            .into_iter()
            .cloned()
            .collect()
    }

    /// Get the primary (actively managed) connection, if one exists
    pub fn primary_connection(&self) -> Option<ConnectionKind<Cnx>> {
        lock!(self.connection_registry).primary().cloned()
    }

    /// Get the number of connections owned by this SessionRunner
    pub fn connection_count(&self) -> u8 {
        lock!(self.connection_registry).count()
    }

    fn get_counters(&self) -> PeerCounters {
        PeerCounters::from(self.counters.as_ref())
    }

    pub fn get_peer_info(&self) -> PeerInfo {
        let fsm_state = self.state();
        let fsm_state_duration = self.current_state_duration();
        let counters = self.get_counters();
        let name = lock!(self.neighbor.name).clone();
        let peer_group = self.neighbor.peer_group.clone();

        // Extract config and runtime state WITHOUT holding any locks long-term
        let (ipv4_unicast, ipv6_unicast, timer_config) = {
            let session_conf = lock!(self.session);
            let ipv4 = session_conf.ipv4_unicast.clone().unwrap_or_default();
            let ipv6 = session_conf.ipv6_unicast.clone().unwrap_or_default();
            let timers = TimerConfig::from(&*session_conf);
            (ipv4, ipv6, timers)
        }; // Lock dropped here!

        // Get timer runtime state from clocks (no SessionInfo lock needed)
        let session_timers = self.clock.get_timer_snapshot();

        // Build PeerTimers from snapshots
        let timers = match self.primary_connection() {
            Some(primary) => {
                let conn_timers =
                    primary.connection().clock().get_timer_snapshot();
                PeerTimers {
                    hold: conn_timers.hold,
                    keepalive: conn_timers.keepalive,
                    connect_retry: StaticTimerInfo {
                        configured: timer_config.connect_retry_time,
                        remaining: session_timers.connect_retry_remaining,
                    },
                    connect_retry_jitter: session_timers.connect_retry_jitter,
                    idle_hold: StaticTimerInfo {
                        configured: timer_config.idle_hold_time,
                        remaining: session_timers.idle_hold_remaining,
                    },
                    idle_hold_jitter: session_timers.idle_hold_jitter,
                    delay_open: StaticTimerInfo {
                        configured: timer_config.delay_open_time,
                        remaining: conn_timers.delay_open_remaining,
                    },
                }
            }
            None => {
                // No connection - use configured values
                PeerTimers {
                    hold: DynamicTimerInfo {
                        configured: timer_config.hold_time,
                        negotiated: timer_config.hold_time,
                        remaining: timer_config.hold_time,
                    },
                    keepalive: DynamicTimerInfo {
                        configured: timer_config.keepalive_time,
                        negotiated: timer_config.keepalive_time,
                        remaining: timer_config.keepalive_time,
                    },
                    connect_retry: StaticTimerInfo {
                        configured: timer_config.connect_retry_time,
                        remaining: session_timers.connect_retry_remaining,
                    },
                    connect_retry_jitter: session_timers.connect_retry_jitter,
                    idle_hold: StaticTimerInfo {
                        configured: timer_config.idle_hold_time,
                        remaining: session_timers.idle_hold_remaining,
                    },
                    idle_hold_jitter: session_timers.idle_hold_jitter,
                    delay_open: StaticTimerInfo {
                        configured: timer_config.delay_open_time,
                        remaining: timer_config.delay_open_time,
                    },
                }
            }
        };

        // Build and return PeerInfo
        match self.primary_connection() {
            Some(pconn) => match pconn {
                ConnectionKind::Partial(conn) => {
                    let local = conn.local();
                    let remote = conn.peer();
                    PeerInfo {
                        name,
                        peer_group: peer_group.clone(),
                        fsm_state,
                        fsm_state_duration,
                        asn: None,
                        id: None,
                        local_ip: local.ip(),
                        remote_ip: remote.ip(),
                        local_tcp_port: local.port(),
                        remote_tcp_port: remote.port(),
                        received_capabilities: vec![],
                        timers,
                        counters,
                        ipv4_unicast,
                        ipv6_unicast,
                    }
                }
                ConnectionKind::Full(pc) => {
                    let local = pc.conn.local();
                    let remote = pc.conn.peer();
                    let received_capabilities = pc
                        .caps
                        .iter()
                        .map(mg_api_types::bgp::config::BgpCapability::from)
                        .collect();
                    PeerInfo {
                        name,
                        peer_group: peer_group.clone(),
                        fsm_state,
                        fsm_state_duration,
                        asn: Some(pc.asn),
                        id: Some(pc.id),
                        local_ip: local.ip(),
                        remote_ip: remote.ip(),
                        local_tcp_port: local.port(),
                        remote_tcp_port: remote.port(),
                        received_capabilities,
                        timers,
                        counters,
                        ipv4_unicast,
                        ipv6_unicast,
                    }
                }
            },
            None => {
                let remote_ip = match self.neighbor.peer {
                    PeerId::Ip(ip) => ip,
                    PeerId::Interface(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                };
                // We don't have an active connection, so just display the
                // configured next-hop if it's set or use the unspec addr if not
                let local_ip = match remote_ip {
                    IpAddr::V4(_) => ipv4_unicast
                        .nexthop
                        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                    IpAddr::V6(_) => ipv6_unicast
                        .nexthop
                        .unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                };

                PeerInfo {
                    name,
                    peer_group: peer_group.clone(),
                    fsm_state,
                    fsm_state_duration,
                    asn: None,
                    id: None,
                    local_ip,
                    remote_ip,
                    local_tcp_port: 0u16,
                    remote_tcp_port: self.neighbor.port.get(),
                    received_capabilities: vec![],
                    timers,
                    counters,
                    ipv4_unicast,
                    ipv6_unicast,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RouterConfig;
    use crate::connection::channel::{
        BgpConnectionChannel, MessageResult, channel,
    };
    use crate::messages::{
        CeaseErrorSubcode, OpenErrorSubcode, UpdateErrorSubcode,
        UpdateParseError,
    };
    use crate::test::{
        RouteExchange, create_test_session, create_test_session_info,
    };
    use mg_api_types::bgp::parse::UpdateParseErrorReason;
    use mg_common::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    // Reset exits every receive loop, including Idle. Queue it after the events
    // that should make the handler return, and require it to remain unconsumed:
    // the sentinel must not be what satisfies the test's state assertions.
    // This catches exhausted input, not deadlocks.
    fn with_fsm_sentinel<Cnx: BgpConnection, T>(
        runner: &SessionRunner<Cnx>,
        rx: &Receiver<FsmEvent<Cnx>>,
        test: impl FnOnce() -> T,
    ) -> T {
        runner
            .event_tx
            .send(FsmEvent::Admin(AdminEvent::Reset))
            .unwrap();
        let result = test();
        assert!(
            matches!(rx.try_recv(), Ok(FsmEvent::Admin(AdminEvent::Reset))),
            "FSM must return after its expected events, leaving the reset sentinel queued"
        );
        result
    }

    fn with_test_session(
        name: &str,
        test: impl FnOnce(
            Arc<SessionRunner<BgpConnectionChannel>>,
            Receiver<FsmEvent<BgpConnectionChannel>>,
        ),
    ) {
        let log = Logger::root(slog::Discard, slog::o!());
        let db = rdb::test::get_test_db(name, log.clone()).unwrap();
        let router = Arc::new(Router::new(
            RouterConfig {
                asn: Asn::FourOctet(64512),
                id: 100,
            },
            log,
            db.db().clone(),
            Arc::new(Mutex::new(crate::router::SessionMap::new())),
        ));
        let local = "192.0.2.1:179".parse().unwrap();
        let peer = "192.0.2.2:179".parse().unwrap();
        let config = create_test_session_info(
            RouteExchange::Ipv4 { nexthop: None },
            local,
            peer,
            false,
        );
        let (runner, rx) = create_test_session(&router, "peer", peer, config);
        test(runner, rx);
    }

    fn test_peer_connection(
        runner: &SessionRunner<BgpConnectionChannel>,
        direction: ConnectionDirection,
    ) -> (
        PeerConnection<BgpConnectionChannel>,
        crate::connection::channel::Endpoint<MessageResult>,
    ) {
        let (endpoint, remote) = channel();
        let conn =
            Arc::new(BgpConnectionChannel::with_conn_without_clock_thread(
                "192.0.2.1:179".parse().unwrap(),
                "192.0.2.2:179".parse().unwrap(),
                endpoint,
                runner.event_tx.clone(),
                crate::IO_TIMEOUT,
                runner.log.clone(),
                direction,
                &lock!(runner.session),
            ));
        (
            PeerConnection {
                conn,
                id: 200,
                asn: 64513,
                caps: BTreeSet::new(),
                ipv4_unicast: AfiSafiState::Negotiated,
                ipv6_unicast: AfiSafiState::Unconfigured,
            },
            remote,
        )
    }

    // Exercise the real TCP parser and FSM together: counters alone cannot
    // detect a second NOTIFICATION written directly by the receive loop.
    fn check_tcp_parse_error(packet: &[u8], expected: Option<[u8; 2]>) {
        use crate::connection::tcp::BgpConnectionTcp;
        use std::io::{Read, Write};
        use std::net::{Shutdown, TcpListener, TcpStream};

        for state in ["OpenSent", "OpenConfirm", "Established"] {
            let log = Logger::root(slog::Discard, slog::o!());
            let db =
                rdb::test::get_test_db("tcp_parse_error", log.clone()).unwrap();
            let router = Arc::new(Router::new(
                RouterConfig {
                    asn: Asn::FourOctet(64512),
                    id: 100,
                },
                log,
                db.db().clone(),
                Arc::new(Mutex::new(crate::router::SessionMap::new())),
            ));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut peer =
                TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let (stream, peer_addr) = listener.accept().unwrap();
            let config = create_test_session_info(
                RouteExchange::Ipv4 { nexthop: None },
                stream.local_addr().unwrap(),
                peer_addr,
                false,
            );
            let (runner, rx) =
                create_test_session(&router, "peer", peer_addr, config.clone());
            let conn = Arc::new(BgpConnectionTcp::test_with_conn(
                stream,
                runner.event_tx.clone(),
                &config,
            ));
            let pc = PeerConnection {
                conn: conn.clone(),
                id: 200,
                asn: 64513,
                caps: BTreeSet::new(),
                ipv4_unicast: AfiSafiState::Negotiated,
                ipv6_unicast: AfiSafiState::Unconfigured,
            };
            lock!(runner.connection_registry)
                .register(ConnectionKind::Full(pc.clone()))
                .unwrap();
            conn.start_recv_loop().unwrap();
            peer.write_all(packet).unwrap();
            peer.shutdown(Shutdown::Write).unwrap();

            let event = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            match (&event, expected) {
                (
                    FsmEvent::Connection(ConnectionEvent::ParseError {
                        conn_id,
                        ..
                    }),
                    Some(_),
                )
                | (
                    FsmEvent::Connection(ConnectionEvent::TcpConnectionFails(
                        conn_id,
                    )),
                    None,
                ) => assert_eq!(conn_id, conn.id()),
                _ => panic!("{state}: unexpected event {}", event.title()),
            }
            runner.event_tx.send(event).unwrap();
            let next = with_fsm_sentinel(&runner, &rx, || match state {
                "OpenSent" => runner.fsm_open_sent(&rx, conn.clone()),
                "OpenConfirm" => runner.fsm_open_confirm(&rx, pc.clone()),
                "Established" => runner.fsm_established(&rx, pc.clone()),
                _ => unreachable!(),
            });
            assert_eq!(next.kind(), FsmStateKind::Idle, "{state}");
            assert_eq!(runner.connection_count(), 0, "{state}");
            assert_eq!(
                runner.counters.notifications_sent.load(Ordering::Relaxed),
                u64::from(expected.is_some()),
                "{state}",
            );
            drop(pc);
            drop(conn);
            let mut replies = Vec::new();
            // Closing a socket with unread trailing input may reset TCP.
            if let Err(e) = peer.read_to_end(&mut replies) {
                assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
            }
            // Use framing only to count messages. Error-specific Data (and
            // consequently the expected NOTIFICATION length) is not checked.
            let mut remaining = replies.as_slice();
            let mut notifications = Vec::new();
            while !remaining.is_empty() {
                assert!(remaining.len() >= 21, "{state}: truncated reply");
                assert_eq!(&remaining[..16], &[0xff; 16], "{state}");
                assert_eq!(remaining[18], 3, "{state}: expected NOTIFICATION");
                let length =
                    u16::from_be_bytes([remaining[16], remaining[17]]) as usize;
                assert!((21..=remaining.len()).contains(&length), "{state}");
                notifications.push([remaining[19], remaining[20]]);
                remaining = &remaining[length..];
            }
            assert_eq!(
                notifications,
                expected.into_iter().collect::<Vec<_>>(),
                "{state}: notification count/codes"
            );
            assert!(rx.try_recv().is_err(), "{state}: extra receive event");
        }
    }

    fn tcp_test_packet(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut packet = vec![0xff; 16];
        packet.extend_from_slice(&(19 + body.len() as u16).to_be_bytes());
        packet.push(typ);
        packet.extend_from_slice(body);
        packet
    }

    #[test]
    #[serial_test::parallel]
    fn test_tcp_open_parse_errors_notify_once() {
        // Generic truncation, unsupported version, and bad BGP identifier.
        for (body, codes) in [
            (vec![], [1, 2]),
            (vec![4, 0, 1, 0, 30, 192, 0, 2, 1], [1, 2]),
            (vec![3, 0, 1, 0, 30, 192, 0, 2, 1, 0], [2, 1]),
            (vec![4, 0, 1, 0, 30, 0, 0, 0, 0, 0], [2, 3]),
        ] {
            check_tcp_parse_error(&tcp_test_packet(1, &body), Some(codes));
        }
    }

    #[test]
    #[serial_test::parallel]
    fn test_tcp_header_parse_errors_notify_once() {
        let mut bad_marker = tcp_test_packet(4, &[]);
        bad_marker[7] = 0;
        for (mut packet, codes) in
            [(bad_marker, [1, 1]), (tcp_test_packet(255, &[]), [1, 3])]
        {
            // A valid following message must not hide an invalid header.
            packet.extend_from_slice(&tcp_test_packet(4, &[]));
            check_tcp_parse_error(&packet, Some(codes));
        }
        for length in [18u16, 4097] {
            let mut packet = tcp_test_packet(4, &[]);
            packet[16..18].copy_from_slice(&length.to_be_bytes());
            check_tcp_parse_error(&packet, Some([1, 2]));
        }
    }

    #[test]
    #[serial_test::parallel]
    fn test_tcp_other_body_parse_errors_notify_once() {
        for (typ, body, codes) in [
            (2, vec![], [1, 2]),           // UPDATE too short
            (2, vec![0, 5, 0, 0], [3, 1]), // invalid withdrawn length
            (3, vec![], [1, 2]),           // NOTIFICATION missing code/subcode
            (3, vec![1], [1, 2]),          // NOTIFICATION missing subcode
            (4, vec![0], [1, 2]),          // KEEPALIVE must have no body
            (5, vec![0, 1, 0], [1, 3]),    // ROUTE_REFRESH too short
        ] {
            check_tcp_parse_error(&tcp_test_packet(typ, &body), Some(codes));
        }
    }

    #[test]
    #[serial_test::parallel]
    fn test_tcp_eof_does_not_notify() {
        check_tcp_parse_error(&[], None);
        check_tcp_parse_error(&[0xff; 18], None);
        let mut packet = tcp_test_packet(1, &[0; 10]);
        packet.pop();
        check_tcp_parse_error(&packet, None);
    }

    fn bad_bgp_id_parse_error() -> MessageParseError {
        use crate::messages::{OpenParseError, OpenParseErrorReason};

        MessageParseError::Open(OpenParseError {
            error_code: ErrorCode::Open,
            error_subcode: ErrorSubcode::Open(
                OpenErrorSubcode::BadBgpIdentifier,
            ),
            reason: OpenParseErrorReason::BadBgpIdentifier {
                id: Ipv4Addr::UNSPECIFIED,
            },
        })
    }

    fn fatal_update_parse_error() -> MessageParseError {
        // RFC 7606 §3(b): an oversized Withdrawn Routes Length requires a
        // session reset, unlike recoverable attribute errors.
        MessageParseError::Update(UpdateParseError {
            error_code: ErrorCode::Update,
            error_subcode: ErrorSubcode::Update(
                UpdateErrorSubcode::MalformedAttributeList,
            ),
            reason: UpdateParseErrorReason::InvalidWithdrawnLength {
                declared: 5,
                available: 2,
            },
        })
    }

    #[track_caller]
    fn assert_channel_messages(
        rx: &Receiver<MessageResult>,
        expected: &[Message],
    ) {
        assert_eq!(
            rx.try_iter().map(Result::unwrap).collect::<Vec<_>>(),
            expected
        );
    }

    #[track_caller]
    fn assert_connection_stopped(
        runner: &SessionRunner<BgpConnectionChannel>,
        conn: &Arc<BgpConnectionChannel>,
    ) {
        assert!(runner.get_conn(conn.id()).is_none());
        assert!(!conn_timer!(conn, hold).enabled());
        assert!(!conn_timer!(conn, keepalive).enabled());
    }

    #[track_caller]
    fn assert_connection_live(
        runner: &SessionRunner<BgpConnectionChannel>,
        conn: &Arc<BgpConnectionChannel>,
    ) {
        assert!(runner.get_conn(conn.id()).is_some());
        assert!(conn_timer!(conn, hold).enabled());
        assert!(conn_timer!(conn, keepalive).enabled());
    }

    #[track_caller]
    fn assert_notification_accounting(
        runner: &SessionRunner<BgpConnectionChannel>,
        sent: u64,
        failed: u64,
        retries: u64,
    ) {
        assert_eq!(
            runner.counters.notifications_sent.load(Ordering::Relaxed),
            sent
        );
        assert_eq!(
            runner
                .counters
                .notification_send_failure
                .load(Ordering::Relaxed),
            failed
        );
        assert_eq!(
            runner.counters.connection_retries.load(Ordering::Relaxed),
            retries
        );
        assert_eq!(
            lock!(runner.message_history)
                .all
                .sent
                .iter()
                .filter(|entry| matches!(
                    entry.message,
                    Message::Notification(_)
                ))
                .count() as u64,
            sent + failed,
            "each notification attempt must be recorded exactly once",
        );
    }

    #[track_caller]
    fn assert_connection_state(
        state: &FsmState<BgpConnectionChannel>,
        expected: FsmStateKind,
        conn: &Arc<BgpConnectionChannel>,
    ) {
        assert_eq!(state.kind(), expected);
        let retained = match state {
            FsmState::OpenSent(conn) => conn,
            FsmState::OpenConfirm(pc)
            | FsmState::SessionSetup(pc)
            | FsmState::Established(pc) => &pc.conn,
            _ => panic!("expected a connected state, got {state}"),
        };
        assert_eq!(retained.id(), conn.id());
    }

    fn inject_channel_parse_error(
        runner: &SessionRunner<BgpConnectionChannel>,
        rx: &Receiver<FsmEvent<BgpConnectionChannel>>,
        conn: &Arc<BgpConnectionChannel>,
        remote: &crate::connection::channel::Endpoint<MessageResult>,
        error: MessageParseError,
    ) {
        remote.tx.send(Err(error)).unwrap();
        conn.start_recv_loop().unwrap();
        // Bound the wait before entering an FSM handler's event loop.
        let event = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(
            &event,
            FsmEvent::Connection(ConnectionEvent::ParseError { conn_id, .. })
                if conn_id == conn.id()
        ));
        runner.event_tx.send(event).unwrap();
    }

    #[test]
    fn test_channel_parse_error_notifies_once() {
        with_test_session("channel_parse_error", |runner, rx| {
            let (pc, remote) =
                test_peer_connection(&runner, ConnectionDirection::Outbound);
            lock!(runner.connection_registry)
                .register(ConnectionKind::Partial(pc.conn.clone()))
                .unwrap();
            inject_channel_parse_error(
                &runner,
                &rx,
                &pc.conn,
                &remote,
                bad_bgp_id_parse_error(),
            );
            let state = with_fsm_sentinel(&runner, &rx, || {
                runner.fsm_open_sent(&rx, pc.conn.clone())
            });
            assert_eq!(state.kind(), FsmStateKind::Idle);
            assert_eq!(runner.connection_count(), 0);
            assert_eq!(
                remote.rx.try_iter().map(Result::unwrap).collect::<Vec<_>>(),
                vec![Message::Notification(NotificationMessage {
                    error_code: ErrorCode::Open,
                    error_subcode: ErrorSubcode::Open(
                        OpenErrorSubcode::BadBgpIdentifier,
                    ),
                    data: vec![],
                })],
            );
            assert_eq!(
                runner.counters.notifications_sent.load(Ordering::Relaxed),
                1,
            );
        });
    }

    enum CollisionPeer {
        Existing,
        Incoming,
    }

    fn connection_timer_state(
        conn: &BgpConnectionChannel,
    ) -> [(Duration, Duration); 2] {
        let hold = conn_timer!(conn, hold);
        let keepalive = conn_timer!(conn, keepalive);
        [
            (hold.interval, hold.remaining()),
            (keepalive.interval, keepalive.remaining()),
        ]
    }

    #[track_caller]
    fn assert_peer_details(
        actual: &PeerConnection<BgpConnectionChannel>,
        expected: &PeerConnection<BgpConnectionChannel>,
    ) {
        assert_eq!(
            (
                actual.id,
                actual.asn,
                &actual.caps,
                actual.ipv4_unicast,
                actual.ipv6_unicast
            ),
            (
                expected.id,
                expected.asn,
                &expected.caps,
                expected.ipv4_unicast,
                expected.ipv6_unicast
            ),
        );
    }

    fn check_collision_parse_error(
        existing_state: FsmStateKind,
        failing_peer: CollisionPeer,
        expected_survivor_state: FsmStateKind,
    ) {
        with_test_session("collision_parse_error", |runner, rx| {
            let (mut existing, existing_remote) =
                test_peer_connection(&runner, ConnectionDirection::Outbound);
            existing.id = 201;
            existing.caps.insert(Capability::RouteRefresh {});
            existing.ipv6_unicast = AfiSafiState::Advertised;
            let (incoming, incoming_remote) =
                test_peer_connection(&runner, ConnectionDirection::Inbound);
            for (pc, hold_time) in [(&existing, 90), (&incoming, 180)] {
                lock!(runner.connection_registry)
                    .register(ConnectionKind::Partial(pc.conn.clone()))
                    .unwrap();
                conn_timer!(pc.conn, hold).interval =
                    Duration::from_secs(hold_time);
                conn_timer!(pc.conn, keepalive).interval =
                    Duration::from_secs(hold_time / 3);
                conn_timer!(pc.conn, hold).restart();
                conn_timer!(pc.conn, keepalive).restart();
                conn_timer!(pc.conn, hold).tick(Duration::from_secs(7));
                conn_timer!(pc.conn, keepalive).tick(Duration::from_secs(11));
            }
            let pair = match existing_state {
                FsmStateKind::OpenSent => CollisionPair::OpenSent(
                    existing.conn.clone(),
                    incoming.conn.clone(),
                ),
                FsmStateKind::OpenConfirm => {
                    lock!(runner.connection_registry)
                        .upgrade_to_full(existing.clone());
                    CollisionPair::OpenConfirm(
                        existing.clone(),
                        incoming.conn.clone(),
                    )
                }
                _ => unreachable!(),
            };
            let (failed, failed_remote, survivor, survivor_remote) =
                match failing_peer {
                    CollisionPeer::Existing => (
                        &existing.conn,
                        &existing_remote,
                        &incoming.conn,
                        &incoming_remote,
                    ),
                    CollisionPeer::Incoming => (
                        &incoming.conn,
                        &incoming_remote,
                        &existing.conn,
                        &existing_remote,
                    ),
                };
            let survivor_timers = connection_timer_state(survivor);
            inject_channel_parse_error(
                &runner,
                &rx,
                failed,
                failed_remote,
                bad_bgp_id_parse_error(),
            );
            // A wrongly ignored error must fail, not hang the test.
            runner
                .event_tx
                .send(FsmEvent::Admin(AdminEvent::ManualStop))
                .unwrap();
            let state = runner.fsm_connection_collision(&rx, pair);

            assert_connection_state(&state, expected_survivor_state, survivor);
            assert_eq!(runner.connection_count(), 1);
            assert_connection_stopped(&runner, failed);
            assert_connection_live(&runner, survivor);
            assert_eq!(connection_timer_state(survivor), survivor_timers);
            {
                let registry = lock!(runner.connection_registry);
                match (&state, registry.primary().unwrap()) {
                    (FsmState::OpenSent(_), ConnectionKind::Partial(_)) => {}
                    (
                        FsmState::OpenConfirm(pc),
                        ConnectionKind::Full(registered),
                    ) => {
                        assert_peer_details(pc, &existing);
                        assert_peer_details(registered, &existing);
                    }
                    _ => panic!(
                        "survivor registry maturity does not match FSM state"
                    ),
                }
            }
            assert_channel_messages(
                &failed_remote.rx,
                &[NotificationMessage::bad_bgp_id().into()],
            );
            assert_channel_messages(&survivor_remote.rx, &[]);
            assert_notification_accounting(&runner, 1, 0, 1);
            assert_eq!(lock!(runner.message_history).all.sent.len(), 1);
            assert!(matches!(
                rx.try_recv().unwrap(),
                FsmEvent::Admin(AdminEvent::ManualStop)
            ));

            // The survivor must still be able to finish its handshake.
            let (message, expected_next) = match expected_survivor_state {
                FsmStateKind::OpenSent => (
                    OpenMessage::new4(64513, 30, 200, false).into(),
                    FsmStateKind::OpenConfirm,
                ),
                FsmStateKind::OpenConfirm => {
                    (Message::KeepAlive, FsmStateKind::SessionSetup)
                }
                _ => unreachable!(),
            };
            runner
                .event_tx
                .send(FsmEvent::Connection(ConnectionEvent::Message {
                    conn_id: *survivor.id(),
                    msg: message,
                }))
                .unwrap();
            let next = with_fsm_sentinel(&runner, &rx, || match state {
                FsmState::OpenSent(conn) => runner.fsm_open_sent(&rx, conn),
                FsmState::OpenConfirm(pc) => runner.fsm_open_confirm(&rx, pc),
                _ => unreachable!(),
            });
            assert_connection_state(&next, expected_next, survivor);
        });
    }

    #[test]
    fn test_channel_parse_error_on_existing_open_sent_keeps_incoming() {
        check_collision_parse_error(
            FsmStateKind::OpenSent,
            CollisionPeer::Existing,
            FsmStateKind::OpenSent,
        );
    }

    #[test]
    fn test_channel_parse_error_on_incoming_keeps_existing_open_sent() {
        check_collision_parse_error(
            FsmStateKind::OpenSent,
            CollisionPeer::Incoming,
            FsmStateKind::OpenSent,
        );
    }

    #[test]
    fn test_channel_parse_error_on_existing_open_confirm_keeps_incoming() {
        check_collision_parse_error(
            FsmStateKind::OpenConfirm,
            CollisionPeer::Existing,
            FsmStateKind::OpenSent,
        );
    }

    #[test]
    fn test_channel_parse_error_on_incoming_keeps_existing_open_confirm() {
        check_collision_parse_error(
            FsmStateKind::OpenConfirm,
            CollisionPeer::Incoming,
            FsmStateKind::OpenConfirm,
        );
    }

    #[derive(Clone, Copy)]
    enum NonActivePeer {
        Registered,
        Stale,
    }

    fn check_non_active_parse_error(peer: NonActivePeer) {
        for state in [
            FsmStateKind::OpenSent,
            FsmStateKind::OpenConfirm,
            FsmStateKind::Established,
        ] {
            with_test_session("non_active_parse_error", |runner, rx| {
                let (mut active, active_remote) = test_peer_connection(
                    &runner,
                    ConnectionDirection::Outbound,
                );
                active.ipv6_unicast = AfiSafiState::Negotiated;
                let (other, other_remote) =
                    test_peer_connection(&runner, ConnectionDirection::Inbound);
                lock!(runner.connection_registry)
                    .register(if state == FsmStateKind::OpenSent {
                        ConnectionKind::Partial(active.conn.clone())
                    } else {
                        ConnectionKind::Full(active.clone())
                    })
                    .unwrap();
                if let NonActivePeer::Registered = peer {
                    lock!(runner.connection_registry)
                        .register(ConnectionKind::Partial(other.conn.clone()))
                        .unwrap();
                }
                for pc in [&active, &other] {
                    conn_timer!(pc.conn, hold).restart();
                    conn_timer!(pc.conn, keepalive).restart();
                }
                let prefix4: Ipv4Net = "203.0.113.0/24".parse().unwrap();
                let prefix6: Ipv6Net = "2001:db8:42::/48".parse().unwrap();
                let prefixes = [
                    RibPrefix::with_host_cleared(prefix4.into()),
                    RibPrefix::with_host_cleared(prefix6.into()),
                ];
                if state == FsmStateKind::Established {
                    runner
                        .router
                        .add_fanout4(runner.peer_id(), runner.event_tx.clone());
                    runner
                        .router
                        .add_fanout6(runner.peer_id(), runner.event_tx.clone());
                    runner.update_rib(
                        &UpdateMessage {
                            nlri: vec![prefix4],
                            path_attributes: vec![
                                PathAttributeValue::NextHop(
                                    "192.0.2.2".parse().unwrap(),
                                )
                                .into(),
                                PathAttributeValue::MpReachNlri(
                                    MpReachNlri::ipv6_unicast(
                                        BgpNexthop::Ipv6Single(
                                            "2001:db8::2".parse().unwrap(),
                                        ),
                                        vec![prefix6],
                                    ),
                                )
                                .into(),
                            ],
                            ..Default::default()
                        },
                        &active,
                    );
                    for prefix in &prefixes {
                        let paths = runner.db.get_prefix_paths(prefix);
                        assert_eq!(paths.len(), 1);
                        assert_eq!(
                            paths[0].bgp.as_ref().unwrap().peer,
                            runner.peer_id()
                        );
                    }
                }
                let paths_before =
                    prefixes.map(|p| runner.db.get_prefix_paths(&p));
                inject_channel_parse_error(
                    &runner,
                    &rx,
                    &other.conn,
                    &other_remote,
                    bad_bgp_id_parse_error(),
                );
                let next = match state {
                    FsmStateKind::OpenSent => {
                        // A valid OPEN lets the handler return after ignoring the error.
                        runner
                            .event_tx
                            .send(FsmEvent::Connection(
                                ConnectionEvent::Message {
                                    conn_id: *active.conn.id(),
                                    msg: OpenMessage::new4(
                                        64513, 30, 200, false,
                                    )
                                    .into(),
                                },
                            ))
                            .unwrap();
                        let next = with_fsm_sentinel(&runner, &rx, || {
                            runner.fsm_open_sent(&rx, active.conn.clone())
                        });
                        assert_channel_messages(
                            &active_remote.rx,
                            &[Message::KeepAlive],
                        );
                        assert_connection_state(
                            &next,
                            FsmStateKind::OpenConfirm,
                            &active.conn,
                        );
                        next
                    }
                    FsmStateKind::OpenConfirm => {
                        runner.fsm_open_confirm(&rx, active.clone())
                    }
                    FsmStateKind::Established => {
                        runner.fsm_established(&rx, active.clone())
                    }
                    _ => unreachable!(),
                };
                if state != FsmStateKind::OpenSent {
                    assert_connection_state(&next, state, &active.conn);
                }
                assert_channel_messages(&active_remote.rx, &[]);
                assert_eq!(runner.connection_count(), 1);
                assert_connection_live(&runner, &active.conn);
                assert!(runner.get_conn(other.conn.id()).is_none());
                match peer {
                    NonActivePeer::Registered => {
                        assert_connection_stopped(&runner, &other.conn);
                        assert_channel_messages(
                            &other_remote.rx,
                            &[NotificationMessage::fsm_error().into()],
                        );
                        assert_notification_accounting(&runner, 1, 0, 1);
                    }
                    NonActivePeer::Stale => {
                        // The FSM must not touch a connection it doesn't own.
                        assert!(conn_timer!(other.conn, hold).enabled());
                        assert!(conn_timer!(other.conn, keepalive).enabled());
                        assert_channel_messages(&other_remote.rx, &[]);
                        assert_notification_accounting(&runner, 0, 0, 0);
                    }
                }
                if state == FsmStateKind::Established {
                    for (prefix, before) in prefixes.iter().zip(paths_before) {
                        assert_eq!(runner.db.get_prefix_paths(prefix), before);
                    }
                    read_lock!(runner.fanout4).send_all(vec![prefix4], vec![]);
                    read_lock!(runner.fanout6).send_all(vec![prefix6], vec![]);
                    assert!(matches!(
                        rx.try_recv().unwrap(),
                        FsmEvent::Admin(AdminEvent::Announce(RouteUpdate::V4(
                            RouteUpdate4::Announce(nlri)
                        ))) if nlri == vec![prefix4]
                    ));
                    assert!(matches!(
                        rx.try_recv().unwrap(),
                        FsmEvent::Admin(AdminEvent::Announce(RouteUpdate::V6(
                            RouteUpdate6::Announce(nlri)
                        ))) if nlri == vec![prefix6]
                    ));
                    assert!(rx.try_recv().is_err());
                }
            });
        }
    }

    #[test]
    fn test_channel_parse_error_from_stale_connection_is_ignored() {
        check_non_active_parse_error(NonActivePeer::Stale);
    }

    #[test]
    fn test_channel_parse_error_closes_registered_non_active_connection() {
        check_non_active_parse_error(NonActivePeer::Registered);
    }

    // Both delivery outcomes must remove only this peer's routes and fanout.
    fn with_established_parse_error(
        test: impl FnOnce(
            &Arc<SessionRunner<BgpConnectionChannel>>,
            &Receiver<FsmEvent<BgpConnectionChannel>>,
            &PeerConnection<BgpConnectionChannel>,
            crate::connection::channel::Endpoint<MessageResult>,
        ),
    ) {
        with_test_session("parse_error_routes", |runner, rx| {
            let (mut pc, remote) =
                test_peer_connection(&runner, ConnectionDirection::Outbound);
            pc.ipv6_unicast = AfiSafiState::Negotiated;
            lock!(runner.connection_registry)
                .register(ConnectionKind::Full(pc.clone()))
                .unwrap();
            conn_timer!(pc.conn, hold).restart();
            conn_timer!(pc.conn, keepalive).restart();
            session_timer!(runner, connect_retry).restart();
            runner
                .router
                .add_fanout4(runner.peer_id(), runner.event_tx.clone());
            runner
                .router
                .add_fanout6(runner.peer_id(), runner.event_tx.clone());
            let prefix4: Ipv4Net = "203.0.113.0/24".parse().unwrap();
            let prefix6: Ipv6Net = "2001:db8:42::/48".parse().unwrap();
            runner.update_rib(
                &UpdateMessage {
                    nlri: vec![prefix4],
                    path_attributes: vec![
                        PathAttributeValue::NextHop(
                            "192.0.2.2".parse().unwrap(),
                        )
                        .into(),
                        PathAttributeValue::MpReachNlri(
                            MpReachNlri::ipv6_unicast(
                                BgpNexthop::Ipv6Single(
                                    "2001:db8::2".parse().unwrap(),
                                ),
                                vec![prefix6],
                            ),
                        )
                        .into(),
                    ],
                    ..Default::default()
                },
                &pc,
            );
            let prefixes = [
                RibPrefix::with_host_cleared(prefix4.into()),
                RibPrefix::with_host_cleared(prefix6.into()),
            ];
            let other_peer = PeerId::Ip("192.0.2.9".parse().unwrap());
            for prefix in &prefixes {
                let paths = runner.db.get_prefix_paths(prefix);
                assert_eq!(paths.len(), 1);
                assert_eq!(
                    paths[0].bgp.as_ref().unwrap().peer,
                    runner.peer_id()
                );
                let mut other_path = paths[0].clone();
                other_path.bgp.as_mut().unwrap().peer = other_peer.clone();
                runner.db.add_bgp_prefixes(&[*prefix], other_path);
                assert_eq!(runner.db.get_prefix_paths(prefix).len(), 2);
            }
            assert!(!read_lock!(runner.fanout4).is_empty());
            assert!(!read_lock!(runner.fanout6).is_empty());
            let (other_tx, other_rx) = std::sync::mpsc::channel();
            runner
                .router
                .add_fanout4(other_peer.clone(), other_tx.clone());
            runner.router.add_fanout6(other_peer.clone(), other_tx);

            inject_channel_parse_error(
                &runner,
                &rx,
                &pc.conn,
                &remote,
                fatal_update_parse_error(),
            );
            test(&runner, &rx, &pc, remote);

            assert_eq!(runner.connection_count(), 0);
            assert_connection_stopped(&runner, &pc.conn);
            assert!(!session_timer!(runner, connect_retry).enabled());
            read_lock!(runner.fanout4).send_all(vec![prefix4], vec![]);
            read_lock!(runner.fanout6).send_all(vec![prefix6], vec![]);
            assert!(matches!(
                other_rx.try_recv().unwrap(),
                FsmEvent::Admin(AdminEvent::Announce(RouteUpdate::V4(
                    RouteUpdate4::Announce(nlri)
                ))) if nlri == vec![prefix4]
            ));
            assert!(matches!(
                other_rx.try_recv().unwrap(),
                FsmEvent::Admin(AdminEvent::Announce(RouteUpdate::V6(
                    RouteUpdate6::Announce(nlri)
                ))) if nlri == vec![prefix6]
            ));
            assert!(other_rx.try_recv().is_err());
            assert!(rx.try_recv().is_err(), "failed peer remains in fanout");
            for prefix in &prefixes {
                let paths = runner.db.get_prefix_paths(prefix);
                assert_eq!(paths.len(), 1);
                assert_eq!(paths[0].bgp.as_ref().unwrap().peer, other_peer);
            }
            let history = &lock!(runner.message_history).all;
            assert_eq!(history.sent.len(), 1);
            assert_eq!(
                history.sent[0].message,
                NotificationMessage::new(
                    ErrorCode::Update,
                    ErrorSubcode::Update(
                        UpdateErrorSubcode::MalformedAttributeList
                    ),
                )
                .into()
            );
            assert_eq!(history.sent[0].connection_id, *pc.conn.id());
        });
    }

    #[test]
    fn test_channel_parse_error_cleans_established_routes() {
        with_established_parse_error(|runner, rx, pc, remote| {
            assert_eq!(
                runner.fsm_established(rx, pc.clone()).kind(),
                FsmStateKind::Idle
            );
            assert_channel_messages(
                &remote.rx,
                &[NotificationMessage::new(
                    ErrorCode::Update,
                    ErrorSubcode::Update(
                        UpdateErrorSubcode::MalformedAttributeList,
                    ),
                )
                .into()],
            );
            assert_notification_accounting(runner, 1, 0, 1);
        });
    }

    #[test]
    fn test_channel_parse_error_cleans_routes_when_notification_fails() {
        with_established_parse_error(|runner, rx, pc, remote| {
            drop(remote.rx);
            assert_eq!(
                runner.fsm_established(rx, pc.clone()).kind(),
                FsmStateKind::Idle
            );
            assert_notification_accounting(runner, 0, 1, 1);
        });
    }

    fn check_late_events_after_parse_error(
        replace_connection: impl FnOnce(
            &Arc<SessionRunner<BgpConnectionChannel>>,
            &Receiver<FsmEvent<BgpConnectionChannel>>,
            &PeerConnection<BgpConnectionChannel>,
            &PeerConnection<BgpConnectionChannel>,
        ),
    ) {
        with_test_session("parse_error_late_events", |runner, rx| {
            let (old, old_remote) =
                test_peer_connection(&runner, ConnectionDirection::Outbound);
            let (live, live_remote) =
                test_peer_connection(&runner, ConnectionDirection::Inbound);
            lock!(runner.connection_registry)
                .register(ConnectionKind::Full(old.clone()))
                .unwrap();
            inject_channel_parse_error(
                &runner,
                &rx,
                &old.conn,
                &old_remote,
                bad_bgp_id_parse_error(),
            );
            with_fsm_sentinel(&runner, &rx, || {
                // Put late events after the sentinel: the first handler must
                // return on the fatal error, leaving these for its successor.
                for event in [
                    ConnectionEvent::HoldTimerExpires(*old.conn.id()),
                    ConnectionEvent::KeepaliveTimerExpires(*old.conn.id()),
                    ConnectionEvent::TcpConnectionFails(*old.conn.id()),
                    ConnectionEvent::ParseError {
                        conn_id: *old.conn.id(),
                        error: bad_bgp_id_parse_error(),
                    },
                ] {
                    runner.event_tx.send(FsmEvent::Connection(event)).unwrap();
                }
                replace_connection(&runner, &rx, &old, &live);
            });
            conn_timer!(live.conn, hold).restart();
            conn_timer!(live.conn, keepalive).restart();
            runner
                .event_tx
                .send(FsmEvent::Connection(ConnectionEvent::Message {
                    conn_id: *live.conn.id(),
                    msg: OpenMessage::new4(64513, 30, 200, false).into(),
                }))
                .unwrap();
            let state = with_fsm_sentinel(&runner, &rx, || {
                runner.fsm_open_sent(&rx, live.conn.clone())
            });
            assert_connection_state(
                &state,
                FsmStateKind::OpenConfirm,
                &live.conn,
            );
            assert_eq!(runner.connection_count(), 1);
            assert!(runner.get_conn(old.conn.id()).is_none());
            assert_connection_live(&runner, &live.conn);
            assert_channel_messages(&live_remote.rx, &[Message::KeepAlive]);
            assert_channel_messages(
                &old_remote.rx,
                &[NotificationMessage::bad_bgp_id().into()],
            );
            assert_notification_accounting(&runner, 1, 0, 1);
            assert_eq!(
                runner
                    .counters
                    .hold_timer_expirations
                    .load(Ordering::Relaxed),
                0
            );
            assert!(rx.try_recv().is_err());
        });
    }

    #[test]
    fn test_channel_parse_error_late_events_preserve_collision_survivor() {
        check_late_events_after_parse_error(|runner, rx, old, live| {
            lock!(runner.connection_registry)
                .register(ConnectionKind::Partial(live.conn.clone()))
                .unwrap();
            let state = runner.fsm_connection_collision(
                rx,
                CollisionPair::OpenConfirm(old.clone(), live.conn.clone()),
            );
            assert_connection_state(&state, FsmStateKind::OpenSent, &live.conn);
        });
    }

    #[test]
    fn test_channel_parse_error_late_events_preserve_replacement() {
        check_late_events_after_parse_error(|runner, rx, old, live| {
            assert_eq!(
                runner.fsm_established(rx, old.clone()).kind(),
                FsmStateKind::Idle
            );
            lock!(runner.connection_registry)
                .register(ConnectionKind::Partial(live.conn.clone()))
                .unwrap();
        });
    }

    #[test]
    fn test_channel_parse_error_is_ignored_before_open_sent() {
        for state in [
            FsmStateKind::Idle,
            FsmStateKind::Connect,
            FsmStateKind::Active,
        ] {
            with_test_session("early_parse_error", |runner, rx| {
                lock!(runner.session).passive_tcp_establishment = true;
                session_timer!(runner, idle_hold).interval =
                    Duration::from_secs(60);
                *lock!(runner.state) = state;
                let (old, old_remote) = test_peer_connection(
                    &runner,
                    ConnectionDirection::Outbound,
                );
                let (incoming, incoming_remote) =
                    test_peer_connection(&runner, ConnectionDirection::Inbound);
                let incoming_id = *incoming.conn.id();
                inject_channel_parse_error(
                    &runner,
                    &rx,
                    &old.conn,
                    &old_remote,
                    bad_bgp_id_parse_error(),
                );
                runner
                    .event_tx
                    .send(if state == FsmStateKind::Idle {
                        FsmEvent::Admin(AdminEvent::ManualStart)
                    } else {
                        FsmEvent::Session(SessionEvent::TcpConnectionAcked(
                            Arc::try_unwrap(incoming.conn).ok().unwrap(),
                        ))
                    })
                    .unwrap();
                let next = with_fsm_sentinel(&runner, &rx, || match state {
                    FsmStateKind::Idle => runner.fsm_idle(&rx),
                    FsmStateKind::Connect => runner.fsm_connect(&rx),
                    FsmStateKind::Active => runner.fsm_active(&rx),
                    _ => unreachable!(),
                });
                if state == FsmStateKind::Idle {
                    assert_eq!(next.kind(), FsmStateKind::Active);
                    assert_eq!(runner.connection_count(), 0);
                    assert!(incoming_remote.rx.try_recv().is_err());
                } else {
                    let FsmState::OpenSent(conn) = next else {
                        panic!("{state:?}: incoming connection rejected");
                    };
                    assert_eq!(*conn.id(), incoming_id);
                    assert_eq!(runner.connection_count(), 1);
                    let replies = incoming_remote
                        .rx
                        .try_iter()
                        .map(Result::unwrap)
                        .collect::<Vec<_>>();
                    assert!(matches!(replies.as_slice(), [Message::Open(_)]));
                }
                assert!(old_remote.rx.try_recv().is_err());
                assert_notification_accounting(&runner, 0, 0, 0);
                assert!(rx.try_recv().is_err());
                let history = lock!(runner.fsm_event_history);
                assert_eq!(history.all.len(), 2);
                let parse = history.all.back().unwrap();
                assert_eq!(parse.event_type, "parse error");
                assert_eq!(parse.current_state, state);
                assert_eq!(parse.connection_id, Some(*old.conn.id()));
            });
        }
    }

    fn with_running_fsm(
        runner: &Arc<SessionRunner<BgpConnectionChannel>>,
        rx: Receiver<FsmEvent<BgpConnectionChannel>>,
        test: impl FnOnce(),
    ) {
        let driver = FsmDriver::new(runner.clone(), rx);
        let worker = std::thread::spawn(move || driver.fsm_start());
        // Always stop the driver, including on assertion or timeout failures.
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(test));
        runner.shutdown();
        runner
            .event_tx
            .send(FsmEvent::Admin(AdminEvent::ManualStart))
            .unwrap();
        worker.join().unwrap();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[track_caller]
    fn recv_channel_message(rx: &Receiver<MessageResult>) -> Message {
        rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap()
    }

    #[test]
    fn test_channel_parse_error_run_loop_history() {
        with_test_session("parse_error_run_loop", |runner, rx| {
            lock!(runner.session).passive_tcp_establishment = true;
            let (pc, remote) =
                test_peer_connection(&runner, ConnectionDirection::Inbound);
            let (replacement, replacement_remote) =
                test_peer_connection(&runner, ConnectionDirection::Inbound);
            let conn_id = *pc.conn.id();
            let replacement_id = *replacement.conn.id();
            runner
                .event_tx
                .send(FsmEvent::Session(SessionEvent::TcpConnectionAcked(
                    Arc::try_unwrap(pc.conn).ok().unwrap(),
                )))
                .unwrap();
            with_running_fsm(&runner, rx, || {
                assert!(matches!(
                    recv_channel_message(&remote.rx),
                    Message::Open(_)
                ));
                remote
                    .tx
                    .send(Ok(OpenMessage::new4(64513, 30, 200, false).into()))
                    .unwrap();
                assert_eq!(
                    recv_channel_message(&remote.rx),
                    Message::KeepAlive
                );

                // A second OPEN has an invalid ID, unlike the accepted OPEN.
                let invalid_open = OpenMessage::new4(64513, 30, 0, false);
                let wire = crate::messages::open_message_to_wire(&invalid_open)
                    .unwrap();
                assert!(matches!(
                    crate::messages::open_message_from_wire(&wire),
                    Err(Error::BadBgpIdentifier(id))
                        if id == Ipv4Addr::from(invalid_open.id)
                ));
                remote.tx.send(Err(bad_bgp_id_parse_error())).unwrap();
                assert_eq!(
                    recv_channel_message(&remote.rx),
                    NotificationMessage::bad_bgp_id().into()
                );

                // An accepted replacement proves the parse-error transition completed.
                runner
                    .event_tx
                    .send(FsmEvent::Session(SessionEvent::TcpConnectionAcked(
                        Arc::try_unwrap(replacement.conn).ok().unwrap(),
                    )))
                    .unwrap();
                assert!(matches!(
                    recv_channel_message(&replacement_remote.rx),
                    Message::Open(_)
                ));
                assert_channel_messages(&remote.rx, &[]);
                let history = lock!(runner.fsm_event_history).clone();
                let errors = history
                    .all
                    .iter()
                    .filter(|event| event.event_type == "parse error")
                    .collect::<Vec<_>>();
                assert_eq!(errors.len(), 1);
                assert_eq!(
                    errors[0].event_category,
                    FsmEventCategory::Connection
                );
                assert_eq!(errors[0].connection_id, Some(conn_id));
                assert_eq!(errors[0].current_state, FsmStateKind::OpenConfirm);
                assert_eq!(errors[0].previous_state, None);
                let details = errors[0].details.as_ref().unwrap();
                assert!(details.starts_with("OPEN: "));
                assert!(details.ends_with("bad bgp identifier: 0.0.0.0"));
                let transitions = history
                    .major
                    .iter()
                    .rev()
                    // Check every transition before the replacement's acceptance.
                    .take_while(|event| {
                        event.connection_id != Some(replacement_id)
                    })
                    .filter(|event| {
                        event.event_category
                            == FsmEventCategory::StateTransition
                    })
                    .map(|event| {
                        (event.previous_state.unwrap(), event.current_state)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    transitions,
                    vec![
                        (FsmStateKind::Idle, FsmStateKind::Active),
                        (FsmStateKind::Active, FsmStateKind::OpenSent),
                        (FsmStateKind::OpenSent, FsmStateKind::OpenConfirm),
                        (FsmStateKind::OpenConfirm, FsmStateKind::Idle),
                        (FsmStateKind::Idle, FsmStateKind::Active),
                    ]
                );
                assert_eq!(
                    runner.counters.transitions_to_idle.load(Ordering::Relaxed),
                    1
                );
                assert_eq!(
                    runner
                        .counters
                        .transitions_to_open_confirm
                        .load(Ordering::Relaxed),
                    1
                );
            });
        });
    }

    #[test]
    fn test_shutdown_cleanup_and_transition_accounting() {
        for previous in [
            FsmStateKind::Established,
            FsmStateKind::SessionSetup,
            FsmStateKind::Idle,
        ] {
            with_test_session("shutdown_cleanup", |runner, _rx| {
                let (pc, _remote) = test_peer_connection(
                    &runner,
                    ConnectionDirection::Outbound,
                );
                lock!(runner.connection_registry)
                    .register(ConnectionKind::Full(pc.clone()))
                    .unwrap();
                conn_timer!(pc.conn, hold).restart();
                conn_timer!(pc.conn, keepalive).restart();
                session_timer!(runner, connect_retry).restart();
                session_timer!(runner, idle_hold).restart();
                runner
                    .router
                    .add_fanout4(runner.peer_id(), runner.event_tx.clone());
                runner
                    .router
                    .add_fanout6(runner.peer_id(), runner.event_tx.clone());
                let prefix: Ipv4Net = "203.0.113.0/24".parse().unwrap();
                runner.update_rib(
                    &UpdateMessage {
                        nlri: vec![prefix],
                        path_attributes: vec![
                            PathAttributeValue::NextHop(
                                "192.0.2.2".parse().unwrap(),
                            )
                            .into(),
                        ],
                        ..Default::default()
                    },
                    &pc,
                );
                let rib_prefix = RibPrefix::with_host_cleared(prefix.into());
                let mut other_path =
                    runner.db.get_prefix_paths(&rib_prefix).pop().unwrap();
                let other_peer = PeerId::Ip("192.0.2.9".parse().unwrap());
                other_path.bgp.as_mut().unwrap().peer = other_peer.clone();
                runner.db.add_bgp_prefixes(&[rib_prefix], other_path);

                *lock!(runner.state) = previous;
                let old_time = Instant::now() - Duration::from_secs(5);
                *lock!(runner.last_state_change) = old_time;
                runner.shutdown();
                runner.on_shutdown();

                assert_eq!(runner.connection_count(), 0);
                assert!(!conn_timer!(pc.conn, hold).enabled());
                assert!(!conn_timer!(pc.conn, keepalive).enabled());
                assert!(!session_timer!(runner, connect_retry).enabled());
                assert!(!session_timer!(runner, idle_hold).enabled());
                assert!(read_lock!(runner.fanout4).is_empty());
                assert!(read_lock!(runner.fanout6).is_empty());
                let paths = runner.db.get_prefix_paths(&rib_prefix);
                assert_eq!(paths.len(), 1);
                assert_eq!(paths[0].bgp.as_ref().unwrap().peer, other_peer);
                assert_eq!(runner.state(), FsmStateKind::Idle);
                assert_eq!(runner.shutdown_state(), ShutdownState::Complete);
                let transitioned = previous != FsmStateKind::Idle;
                assert_eq!(
                    runner.counters.transitions_to_idle.load(Ordering::Relaxed),
                    u64::from(transitioned)
                );
                assert_eq!(
                    *lock!(runner.last_state_change) > old_time,
                    transitioned
                );
                let history = lock!(runner.fsm_event_history);
                assert_eq!(history.major.len(), usize::from(transitioned));
                if transitioned {
                    let event = history.major.front().unwrap();
                    assert_eq!(event.previous_state, Some(previous));
                    assert_eq!(event.current_state, FsmStateKind::Idle);
                    assert_eq!(
                        event.event_category,
                        FsmEventCategory::StateTransition
                    );
                }
            });
        }
    }

    #[test]
    fn test_non_active_messages_are_counted() {
        for established in [false, true] {
            for registered in [false, true] {
                with_test_session("non_active_message", |runner, rx| {
                    let (pc, _remote) = test_peer_connection(
                        &runner,
                        ConnectionDirection::Outbound,
                    );
                    let (other, _other_remote) = test_peer_connection(
                        &runner,
                        ConnectionDirection::Inbound,
                    );
                    lock!(runner.connection_registry)
                        .register(ConnectionKind::Full(pc.clone()))
                        .unwrap();
                    if registered {
                        lock!(runner.connection_registry)
                            .register(ConnectionKind::Partial(
                                other.conn.clone(),
                            ))
                            .unwrap();
                    }
                    runner
                        .event_tx
                        .send(FsmEvent::Connection(ConnectionEvent::Message {
                            msg: Message::Update(UpdateMessage::default()),
                            conn_id: *other.conn.id(),
                        }))
                        .unwrap();
                    if established {
                        assert_eq!(
                            runner.fsm_established(&rx, pc).kind(),
                            FsmStateKind::Established
                        );
                    } else {
                        // OpenSent loops after ignoring the message; a valid OPEN lets it return.
                        runner
                            .event_tx
                            .send(FsmEvent::Connection(
                                ConnectionEvent::Message {
                                    msg: OpenMessage::new4(
                                        64513, 30, 200, false,
                                    )
                                    .into(),
                                    conn_id: *pc.conn.id(),
                                },
                            ))
                            .unwrap();
                        assert_eq!(
                            with_fsm_sentinel(&runner, &rx, || {
                                runner.fsm_open_sent(&rx, pc.conn)
                            })
                            .kind(),
                            FsmStateKind::OpenConfirm
                        );
                    }
                    assert_eq!(
                        runner
                            .counters
                            .updates_received
                            .load(Ordering::Relaxed),
                        1
                    );
                    assert_eq!(
                        runner
                            .counters
                            .unexpected_update_message
                            .load(Ordering::Relaxed),
                        1
                    );
                    assert_eq!(
                        lock!(runner.message_history)
                            .all
                            .received
                            .iter()
                            .filter(|entry| matches!(
                                entry.message,
                                Message::Update(_)
                            ))
                            .count(),
                        1
                    );
                });
            }
        }
    }

    #[test]
    fn test_same_direction_connections_are_counted_as_declined() {
        for direction in
            [ConnectionDirection::Inbound, ConnectionDirection::Outbound]
        {
            for open_confirm in [false, true] {
                with_test_session("same_direction", |runner, rx| {
                    let (pc, remote) = test_peer_connection(&runner, direction);
                    let (extra, _extra_remote) =
                        test_peer_connection(&runner, direction);
                    lock!(runner.connection_registry)
                        .register(ConnectionKind::Full(pc.clone()))
                        .unwrap();
                    let extra = Arc::try_unwrap(extra.conn).ok().unwrap();
                    runner
                        .event_tx
                        .send(FsmEvent::Session(match direction {
                            ConnectionDirection::Inbound => {
                                SessionEvent::TcpConnectionAcked(extra)
                            }
                            ConnectionDirection::Outbound => {
                                SessionEvent::TcpConnectionConfirmed(extra)
                            }
                        }))
                        .unwrap();
                    if open_confirm {
                        assert_eq!(
                            runner.fsm_open_confirm(&rx, pc.clone()).kind(),
                            FsmStateKind::OpenConfirm
                        );
                    } else {
                        runner
                            .event_tx
                            .send(FsmEvent::Connection(
                                ConnectionEvent::Message {
                                    msg: OpenMessage::new4(
                                        64513, 30, 200, false,
                                    )
                                    .into(),
                                    conn_id: *pc.conn.id(),
                                },
                            ))
                            .unwrap();
                        assert_eq!(
                            with_fsm_sentinel(&runner, &rx, || {
                                runner.fsm_open_sent(&rx, pc.conn.clone())
                            })
                            .kind(),
                            FsmStateKind::OpenConfirm
                        );
                    }
                    assert_eq!(
                        runner
                            .counters
                            .passive_connections_declined
                            .load(Ordering::Relaxed),
                        u64::from(direction == ConnectionDirection::Inbound)
                    );
                    assert_eq!(
                        runner
                            .counters
                            .active_connections_declined
                            .load(Ordering::Relaxed),
                        u64::from(direction == ConnectionDirection::Outbound)
                    );
                    assert_eq!(runner.connection_count(), 1);
                    assert!(runner.get_conn(pc.conn.id()).is_some());
                    assert!(
                        remote
                            .rx
                            .try_iter()
                            .all(|msg| matches!(msg, Ok(Message::KeepAlive)))
                    );
                });
            }
        }
    }

    #[test]
    fn test_keepalive_timer_follows_send_result_in_fsm() {
        for state in [
            FsmStateKind::OpenConfirm,
            FsmStateKind::ConnectionCollision,
            FsmStateKind::SessionSetup,
        ] {
            for connected in [false, true] {
                with_test_session("keepalive_timer", |runner, rx| {
                    let (pc, remote) = test_peer_connection(
                        &runner,
                        ConnectionDirection::Outbound,
                    );
                    lock!(runner.connection_registry)
                        .register(ConnectionKind::Full(pc.clone()))
                        .unwrap();
                    let _remote = connected.then_some(remote);
                    conn_timer!(pc.conn, keepalive).restart();
                    conn_timer!(pc.conn, keepalive)
                        .tick(Duration::from_secs(1));
                    let remaining = conn_timer!(pc.conn, keepalive).remaining();
                    if state != FsmStateKind::SessionSetup {
                        runner
                            .event_tx
                            .send(FsmEvent::Connection(
                                ConnectionEvent::KeepaliveTimerExpires(
                                    *pc.conn.id(),
                                ),
                            ))
                            .unwrap();
                    }
                    let next = match state {
                        FsmStateKind::OpenConfirm => {
                            runner.fsm_open_confirm(&rx, pc.clone())
                        }
                        FsmStateKind::ConnectionCollision => {
                            let (other, _other_remote) = test_peer_connection(
                                &runner,
                                ConnectionDirection::Inbound,
                            );
                            lock!(runner.connection_registry)
                                .register(ConnectionKind::Partial(
                                    other.conn.clone(),
                                ))
                                .unwrap();
                            // End the collision loop by expiring the other connection.
                            conn_timer!(other.conn, hold).restart();
                            runner
                                .event_tx
                                .send(FsmEvent::Connection(
                                    ConnectionEvent::HoldTimerExpires(
                                        *other.conn.id(),
                                    ),
                                ))
                                .unwrap();
                            with_fsm_sentinel(&runner, &rx, || {
                                runner.connection_collision_open_confirm(
                                    &rx,
                                    pc.clone(),
                                    other.conn,
                                )
                            })
                        }
                        FsmStateKind::SessionSetup => {
                            runner.fsm_session_setup(pc.clone())
                        }
                        _ => unreachable!(),
                    };
                    assert_eq!(
                        next.kind(),
                        if state == FsmStateKind::SessionSetup {
                            FsmStateKind::Established
                        } else {
                            FsmStateKind::OpenConfirm
                        }
                    );
                    let expected_remaining = if connected {
                        conn_timer!(pc.conn, keepalive).interval
                    } else {
                        remaining
                    };
                    assert_eq!(
                        conn_timer!(pc.conn, keepalive).remaining(),
                        expected_remaining
                    );
                    assert_eq!(
                        runner
                            .counters
                            .keepalive_send_failure
                            .load(Ordering::Relaxed),
                        u64::from(!connected)
                    );
                    assert_eq!(
                        runner.counters.keepalives_sent.load(Ordering::Relaxed),
                        u64::from(connected)
                    );
                });
            }
        }
    }

    #[test]
    fn test_send_wrappers_record_history_and_counters() {
        let log = Logger::root(slog::Discard, slog::o!());
        let db = rdb::test::get_test_db("send_history", log.clone()).unwrap();
        let router = Arc::new(Router::new(
            RouterConfig {
                asn: Asn::FourOctet(64512),
                id: 100,
            },
            log.clone(),
            db.db().clone(),
            Arc::new(Mutex::new(crate::router::SessionMap::new())),
        ));
        let local: SocketAddr = "192.0.2.1:179".parse().unwrap();
        let peer: SocketAddr = "192.0.2.2:179".parse().unwrap();
        let config = create_test_session_info(
            RouteExchange::Ipv4 { nexthop: None },
            local,
            peer,
            false,
        );
        let (runner, _rx) =
            create_test_session(&router, "peer", peer, config.clone());
        let (endpoint, remote) = channel();
        let conn =
            Arc::new(BgpConnectionChannel::with_conn_without_clock_thread(
                local,
                peer,
                endpoint,
                runner.event_tx.clone(),
                crate::IO_TIMEOUT,
                log,
                ConnectionDirection::Outbound,
                &config,
            ));
        let pc = PeerConnection {
            conn: conn.clone(),
            id: 200,
            asn: 64513,
            caps: BTreeSet::new(),
            ipv4_unicast: AfiSafiState::Unconfigured,
            ipv6_unicast: AfiSafiState::Unconfigured,
        };
        let update = Message::Update(UpdateMessage::default());
        let expected = vec![
            Message::Open(OpenMessage::new4(64512, 6, 100, false)),
            Message::KeepAlive,
            Message::RouteRefresh(RouteRefreshMessage {
                afi: Afi::Ipv6.into(),
                safi: Safi::Unicast.into(),
            }),
            Message::Notification(NotificationMessage {
                error_code: ErrorCode::Cease,
                error_subcode: ErrorSubcode::Cease(
                    CeaseErrorSubcode::ConnectionRejected,
                ),
                data: vec![],
            }),
            update.clone(),
        ];
        let mut remote = Some(remote);
        let mut expected_history = Vec::new();
        for connected in [true, false] {
            if !connected {
                drop(remote.take());
            }
            conn_timer!(conn, keepalive).stop();
            assert_eq!(runner.send_open(&conn).is_ok(), connected);
            runner.send_keepalive(&conn);
            runner.send_route_refresh(&conn, Afi::Ipv6);
            runner.send_rejected_notification(&conn);
            assert_eq!(
                runner.send_update_message(update.clone(), &pc).is_ok(),
                connected
            );

            if let Some(remote) = &remote {
                assert_eq!(
                    remote
                        .rx
                        .try_iter()
                        .map(Result::unwrap)
                        .collect::<Vec<_>>(),
                    expected,
                );
            }
            assert_eq!(conn_timer!(conn, keepalive).enabled(), connected);
            expected_history.extend(expected.iter().cloned());
            let history = lock!(runner.message_history);
            assert!(history.all.received.is_empty());
            assert_eq!(
                history
                    .all
                    .sent
                    .iter()
                    .rev()
                    .map(|entry| entry.message.clone())
                    .collect::<Vec<_>>(),
                expected_history,
                "each attempt is recorded exactly once, connected={connected}",
            );
            assert!(
                history
                    .all
                    .sent
                    .iter()
                    .all(|entry| entry.connection_id == *conn.id())
            );
            assert!(history.major.received.is_empty());
            assert_eq!(
                history
                    .major
                    .sent
                    .iter()
                    .rev()
                    .map(|entry| entry.message.clone())
                    .collect::<Vec<_>>(),
                expected_history
                    .iter()
                    .filter(|msg| !matches!(msg, Message::KeepAlive))
                    .cloned()
                    .collect::<Vec<_>>(),
                "major history omits only keepalives, connected={connected}",
            );
            drop(history);

            let failures = u64::from(!connected);
            for (sent, failed) in [
                (
                    &runner.counters.opens_sent,
                    &runner.counters.open_send_failure,
                ),
                (
                    &runner.counters.notifications_sent,
                    &runner.counters.notification_send_failure,
                ),
                (
                    &runner.counters.updates_sent,
                    &runner.counters.update_send_failure,
                ),
                (
                    &runner.counters.keepalives_sent,
                    &runner.counters.keepalive_send_failure,
                ),
                (
                    &runner.counters.route_refresh_sent,
                    &runner.counters.route_refresh_send_failure,
                ),
            ] {
                assert_eq!(sent.load(Ordering::Relaxed), 1);
                assert_eq!(failed.load(Ordering::Relaxed), failures);
            }
        }

        // A policy-dropped OPEN never reaches the send helper, even when the
        // transport would fail. It must not add history or count an attempt.
        *write_lock!(router.policy.shaper) = Some(
            crate::policy::load_shaper(
                "fn open(m, asn, addr) { ShaperResult::Drop }
             fn update(m, asn, addr) { m.emit() }",
            )
            .unwrap(),
        );
        assert!(runner.send_open(&conn).is_ok());
        assert_eq!(
            lock!(runner.message_history).all.sent.len(),
            expected_history.len()
        );
        assert_eq!(runner.counters.opens_sent.load(Ordering::Relaxed), 1);
        assert_eq!(
            runner.counters.open_send_failure.load(Ordering::Relaxed),
            1
        );
    }

    #[test]
    fn shutdown_state_transitions() {
        let s = AtomicShutdownState::new();
        assert_eq!(s.load(), ShutdownState::NotRequested);
        assert!(!s.is_requested());

        // Invalid state transition: NotRequested -> Complete.
        assert_eq!(s.finish_shutdown(), Err(ShutdownState::NotRequested));
        assert_eq!(s.load(), ShutdownState::NotRequested);

        // NotRequested -> Requested.
        s.request_shutdown();
        assert_eq!(s.load(), ShutdownState::Requested);
        assert!(s.is_requested());

        // Requested -> Requested (a no-op).
        s.request_shutdown();
        assert_eq!(s.load(), ShutdownState::Requested);

        // Requested -> Complete.
        assert_eq!(s.finish_shutdown(), Ok(()));
        assert_eq!(s.load(), ShutdownState::Complete);
        assert!(!s.is_requested());

        // Complete -> Complete (a no-op).
        assert_eq!(s.finish_shutdown(), Err(ShutdownState::Complete));
        assert_eq!(s.load(), ShutdownState::Complete);

        // Complete -> Requested.
        s.request_shutdown();
        assert_eq!(s.load(), ShutdownState::Requested);
    }

    #[test]
    fn test_collision_resolution_criteria_display() {
        for (criteria, expected) in [
            (CollisionResolutionCriteria::HighestBgpId, "highest BGP-ID"),
            (CollisionResolutionCriteria::HighestAsn, "highest ASN"),
        ] {
            assert_eq!(criteria.to_string(), expected);
        }
    }

    #[test]
    fn test_collision_resolution_display() {
        for (resolution, expected) in [
            (
                CollisionResolution::ExistWins(
                    CollisionResolutionCriteria::HighestBgpId,
                ),
                "existing connection wins (highest BGP-ID)",
            ),
            (
                CollisionResolution::NewWins(
                    CollisionResolutionCriteria::HighestBgpId,
                ),
                "new connection wins (highest BGP-ID)",
            ),
            (
                CollisionResolution::ExistWins(
                    CollisionResolutionCriteria::HighestAsn,
                ),
                "existing connection wins (highest ASN)",
            ),
            (
                CollisionResolution::NewWins(
                    CollisionResolutionCriteria::HighestAsn,
                ),
                "new connection wins (highest ASN)",
            ),
        ] {
            assert_eq!(resolution.to_string(), expected);
        }
    }

    #[test]
    fn test_resolve_collision_decision() {
        // BGP-ID takes precedence regardless of ASN ordering, including iBGP.
        for (local_asn, remote_asn) in
            [(64512, 64513), (64513, 64512), (64512, 64512)]
        {
            for (direction, local_id, remote_id, expected) in [
                (
                    ConnectionDirection::Outbound,
                    100,
                    50,
                    CollisionResolution::ExistWins(
                        CollisionResolutionCriteria::HighestBgpId,
                    ),
                ),
                (
                    ConnectionDirection::Inbound,
                    100,
                    50,
                    CollisionResolution::NewWins(
                        CollisionResolutionCriteria::HighestBgpId,
                    ),
                ),
                (
                    ConnectionDirection::Inbound,
                    50,
                    100,
                    CollisionResolution::ExistWins(
                        CollisionResolutionCriteria::HighestBgpId,
                    ),
                ),
                (
                    ConnectionDirection::Outbound,
                    50,
                    100,
                    CollisionResolution::NewWins(
                        CollisionResolutionCriteria::HighestBgpId,
                    ),
                ),
            ] {
                assert_eq!(
                    collision_resolution(
                        direction, local_id, remote_id, local_asn, remote_asn,
                    ),
                    expected,
                    "{direction:?}, IDs {local_id}/{remote_id}, ASNs {local_asn}/{remote_asn}",
                );
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum ExpectedWinner {
        Existing,
        Incoming,
    }

    #[test]
    fn test_open_sent_validation_and_policy() {
        #[derive(Clone, Copy, Debug)]
        enum OpenSentPath {
            Single,
            CollisionExisting,
            CollisionIncoming,
            CollisionIncomingOpenConfirm,
        }

        for path in [
            OpenSentPath::Single,
            OpenSentPath::CollisionExisting,
            OpenSentPath::CollisionIncoming,
            OpenSentPath::CollisionIncomingOpenConfirm,
        ] {
            for (policy, hold_time, notification) in [
                (
                    "CheckerResult::Drop",
                    30,
                    Some((
                        ErrorCode::Cease,
                        ErrorSubcode::Cease(
                            CeaseErrorSubcode::ConnectionRejected,
                        ),
                    )),
                ),
                ("CheckerResult::Accept", 30, None),
                ("throw \"script failed\"", 30, None),
                (
                    "CheckerResult::Accept",
                    2,
                    Some((
                        ErrorCode::Open,
                        ErrorSubcode::Open(
                            OpenErrorSubcode::UnacceptableHoldTime,
                        ),
                    )),
                ),
                (
                    "throw \"script failed\"",
                    2,
                    Some((
                        ErrorCode::Open,
                        ErrorSubcode::Open(
                            OpenErrorSubcode::UnacceptableHoldTime,
                        ),
                    )),
                ),
            ] {
                // Successful collision resolution is covered separately.
                if !matches!(path, OpenSentPath::Single)
                    && notification.is_none()
                {
                    continue;
                }
                let case = format!("{path:?}, {policy}, hold={hold_time}");
                let log = Logger::root(slog::Discard, slog::o!());
                let db =
                    rdb::test::get_test_db("open_sent_policy", log.clone())
                        .unwrap();
                let router = Arc::new(Router::new(
                    RouterConfig {
                        asn: Asn::FourOctet(64512),
                        id: 100,
                    },
                    log.clone(),
                    db.db().clone(),
                    Arc::new(Mutex::new(crate::router::SessionMap::new())),
                ));
                *write_lock!(router.policy.checker) = Some(
                    crate::policy::load_checker(&format!(
                        "fn open(m, asn, addr) {{ {policy} }}
                         fn update(m, asn, addr) {{ CheckerResult::Accept }}"
                    ))
                    .unwrap(),
                );
                let local: SocketAddr = "192.0.2.1:179".parse().unwrap();
                let peer: SocketAddr = "192.0.2.2:179".parse().unwrap();
                let config = create_test_session_info(
                    RouteExchange::Ipv4 { nexthop: None },
                    local,
                    peer,
                    false,
                );
                let (runner, rx) =
                    create_test_session(&router, "peer", peer, config.clone());
                let make_conn =
                    |direction| {
                        let (endpoint, remote) = channel();
                        let conn =
                        BgpConnectionChannel::with_conn_without_clock_thread(
                            local, peer, endpoint, runner.event_tx.clone(),
                            crate::IO_TIMEOUT, log.clone(), direction, &config,
                        );
                        let conn = Arc::new(conn);
                        lock!(runner.connection_registry)
                            .register(ConnectionKind::Partial(conn.clone()))
                            .unwrap();
                        conn_timer!(conn, hold).restart();
                        conn_timer!(conn, keepalive).restart();
                        (conn, remote)
                    };
                let (existing, existing_peer) =
                    make_conn(ConnectionDirection::Outbound);
                let incoming = match path {
                    OpenSentPath::Single => None,
                    OpenSentPath::CollisionExisting
                    | OpenSentPath::CollisionIncoming
                    | OpenSentPath::CollisionIncomingOpenConfirm => {
                        Some(make_conn(ConnectionDirection::Inbound))
                    }
                };
                let (target, target_peer) = match path {
                    OpenSentPath::Single | OpenSentPath::CollisionExisting => {
                        (&existing, &existing_peer)
                    }
                    OpenSentPath::CollisionIncoming
                    | OpenSentPath::CollisionIncomingOpenConfirm => {
                        let (conn, remote) = incoming.as_ref().unwrap();
                        (conn, remote)
                    }
                };
                // Collision entry leaves the connect-retry timer stopped.
                // The single-connection case also exercises stop's timer cleanup.
                if matches!(path, OpenSentPath::Single) {
                    session_timer!(runner, connect_retry).restart();
                } else {
                    session_timer!(runner, connect_retry).stop();
                }
                runner
                    .event_tx
                    .send(FsmEvent::Connection(ConnectionEvent::Message {
                        msg: Message::Open(OpenMessage::new4(
                            64513, hold_time, 200, false,
                        )),
                        conn_id: *target.id(),
                    }))
                    .unwrap();

                let state =
                    with_fsm_sentinel(&runner, &rx, || match &incoming {
                        Some((conn, _))
                            if matches!(
                                path,
                                OpenSentPath::CollisionIncomingOpenConfirm
                            ) =>
                        {
                            let pc = PeerConnection {
                                conn: existing.clone(),
                                id: 200,
                                asn: 64513,
                                caps: BTreeSet::new(),
                                ipv4_unicast: AfiSafiState::Unconfigured,
                                ipv6_unicast: AfiSafiState::Unconfigured,
                            };
                            lock!(runner.connection_registry)
                                .upgrade_to_full(pc.clone());
                            runner.connection_collision_open_confirm(
                                &rx,
                                pc,
                                conn.clone(),
                            )
                        }
                        Some((conn, _)) => runner
                            .connection_collision_open_sent(
                                &rx,
                                existing.clone(),
                                conn.clone(),
                            ),
                        None => runner.fsm_open_sent(&rx, existing.clone()),
                    });
                let replies = target_peer
                    .rx
                    .try_iter()
                    .map(Result::unwrap)
                    .collect::<Vec<_>>();
                if let Some((error_code, error_subcode)) = notification {
                    assert_eq!(
                        replies,
                        vec![Message::Notification(NotificationMessage {
                            error_code,
                            error_subcode,
                            data: vec![],
                        })],
                        "{case}: exactly one rejection, no KEEPALIVE"
                    );
                    assert!(runner.get_conn(target.id()).is_none(), "{case}");
                    assert!(!conn_timer!(target, hold).enabled(), "{case}");
                    assert!(
                        !conn_timer!(target, keepalive).enabled(),
                        "{case}"
                    );
                    assert_eq!(
                        runner
                            .counters
                            .connection_retries
                            .load(Ordering::Relaxed),
                        u64::from(matches!(path, OpenSentPath::Single)),
                        "{case}"
                    );
                    assert!(
                        !session_timer!(runner, connect_retry).enabled(),
                        "{case}"
                    );
                    if let Some((incoming, incoming_peer)) = &incoming {
                        let (survivor, survivor_peer) = if matches!(
                            path,
                            OpenSentPath::CollisionExisting
                        ) {
                            (incoming, incoming_peer)
                        } else {
                            (&existing, &existing_peer)
                        };
                        let retained = match state {
                            FsmState::OpenConfirm(pc)
                                if matches!(
                                    path,
                                    OpenSentPath::CollisionIncomingOpenConfirm
                                ) =>
                            {
                                pc.conn
                            }
                            FsmState::OpenSent(conn)
                                if !matches!(
                                    path,
                                    OpenSentPath::CollisionIncomingOpenConfirm
                                ) =>
                            {
                                conn
                            }
                            state => panic!(
                                "{case}: unexpected fallback state {state}"
                            ),
                        };
                        assert_eq!(retained.id(), survivor.id(), "{case}");
                        assert_eq!(runner.connection_count(), 1, "{case}");
                        assert!(
                            runner.get_conn(survivor.id()).is_some(),
                            "{case}"
                        );
                        assert!(
                            survivor_peer.rx.try_iter().next().is_none(),
                            "{case}"
                        );
                        assert!(
                            conn_timer!(survivor, hold).enabled(),
                            "{case}"
                        );
                        assert!(
                            conn_timer!(survivor, keepalive).enabled(),
                            "{case}"
                        );
                    } else {
                        assert_eq!(state.kind(), FsmStateKind::Idle, "{case}");
                        assert_eq!(runner.connection_count(), 0, "{case}");
                    }
                } else {
                    assert_eq!(replies, vec![Message::KeepAlive], "{case}");
                    let FsmState::OpenConfirm(pc) = state else {
                        panic!("{case}: expected OpenConfirm, got {state}");
                    };
                    assert_eq!(pc.conn.id(), target.id(), "{case}");
                    assert!(
                        matches!(
                            runner.primary_connection(),
                            Some(ConnectionKind::Full(_))
                        ),
                        "{case}"
                    );
                    assert!(conn_timer!(target, hold).enabled(), "{case}");
                }
            }
        }
    }

    /// Deliver a new4(..., false) OPEN while another connection is Established.
    /// Local BGP-ID/ASN are 100/64512; the incoming direction is opposite the
    /// existing connection's. Check both connections' messages and the returned
    /// and registered peer state, without running clocks or receive loops.
    fn check_established_open(
        existing_connection_direction: ConnectionDirection,
        incoming_open: OpenMessage,
        deterministic_collision_resolution: bool,
        expected_winner: ExpectedWinner,
        expected_notification: (ErrorCode, ErrorSubcode),
    ) {
        let case = format!(
            "{existing_connection_direction:?}, OPEN {incoming_open}, deterministic={deterministic_collision_resolution}, expected={expected_winner:?}"
        );
        let log = Logger::root(slog::Discard, slog::o!());
        let db =
            rdb::test::get_test_db("established_open", log.clone()).unwrap();
        let router = Arc::new(Router::new(
            RouterConfig {
                asn: Asn::FourOctet(64512),
                id: 100,
            },
            log.clone(),
            db.db().clone(),
            Arc::new(Mutex::new(crate::router::SessionMap::new())),
        ));
        let local: SocketAddr = "192.0.2.1:179".parse().unwrap();
        let peer: SocketAddr = "192.0.2.2:179".parse().unwrap();
        let mut config = create_test_session_info(
            RouteExchange::Ipv4 { nexthop: None },
            local,
            peer,
            false,
        );
        config.deterministic_collision_resolution =
            deterministic_collision_resolution;
        let (runner, rx) =
            create_test_session(&router, "peer", peer, config.clone());

        // One connection has already accepted an OPEN; the other is waiting
        // for the OPEN under test. Keep the peer endpoints to inspect replies.
        let make_conn = |direction| {
            let (endpoint, remote) = channel();
            let conn =
                Arc::new(BgpConnectionChannel::with_conn_without_clock_thread(
                    local,
                    peer,
                    endpoint,
                    runner.event_tx.clone(),
                    crate::IO_TIMEOUT,
                    log.clone(),
                    direction,
                    &config,
                ));
            (conn, remote)
        };
        let (existing, existing_peer) =
            make_conn(existing_connection_direction);
        let (incoming, incoming_peer) =
            make_conn(match existing_connection_direction {
                ConnectionDirection::Inbound => ConnectionDirection::Outbound,
                ConnectionDirection::Outbound => ConnectionDirection::Inbound,
            });
        let pc = PeerConnection {
            conn: existing.clone(),
            // The existing peer advertised a valid ID, distinct from ours.
            // The new OPEN may carry a different (or invalid) ID.
            id: 200,
            asn: incoming_open.asn(),
            caps: BTreeSet::new(),
            ipv4_unicast: AfiSafiState::Unconfigured,
            ipv6_unicast: AfiSafiState::Unconfigured,
        };
        lock!(runner.connection_registry)
            .register(ConnectionKind::Full(pc.clone()))
            .unwrap();
        lock!(runner.connection_registry)
            .register(ConnectionKind::Partial(incoming.clone()))
            .unwrap();
        conn_timer!(existing, hold).restart();

        let (expected_id, expected_asn, expected_caps) = match expected_winner {
            ExpectedWinner::Existing => (pc.id, pc.asn, pc.caps.clone()),
            ExpectedWinner::Incoming => (
                incoming_open.id,
                incoming_open.asn(),
                // new4 advertises this capability, independently of the FSM's
                // capability extraction and connection upgrade logic.
                BTreeSet::from([Capability::FourOctetAs {
                    asn: incoming_open.asn(),
                }]),
            ),
        };

        // No background producers: the OPEN is the only queued event.
        runner
            .event_tx
            .send(FsmEvent::Connection(ConnectionEvent::Message {
                msg: Message::Open(incoming_open),
                conn_id: *incoming.id(),
            }))
            .unwrap();

        let state = runner.fsm_established(&rx, pc);

        let rejected_open = expected_notification.0 == ErrorCode::Open;
        assert_eq!(
            runner.counters.opens_received.load(Ordering::Relaxed),
            1,
            "{case}: count the OPEN once",
        );
        assert_eq!(
            runner.counters.open_handle_failures.load(Ordering::Relaxed),
            u64::from(rejected_open),
            "{case}: count OPEN validation failures separately",
        );
        assert_eq!(
            runner
                .counters
                .unexpected_open_message
                .load(Ordering::Relaxed),
            u64::from(
                !rejected_open
                    && matches!(expected_winner, ExpectedWinner::Existing)
            ),
            "{case}: invalid OPEN on a colliding connection is not unexpected",
        );

        // Check the returned state and the surviving connection separately.
        let retained = match (expected_winner, state) {
            (ExpectedWinner::Existing, FsmState::Established(pc)) => pc,
            (ExpectedWinner::Incoming, FsmState::OpenConfirm(pc)) => pc,
            (_, other) => panic!("{case}: unexpected state {other}"),
        };
        let (winner, loser, winning_peer, rejected_peer, hold_time, replies) =
            match expected_winner {
                ExpectedWinner::Incoming => (
                    &incoming,
                    &existing,
                    &incoming_peer,
                    &existing_peer,
                    3,
                    vec![Message::KeepAlive],
                ),
                ExpectedWinner::Existing => (
                    &existing,
                    &incoming,
                    &existing_peer,
                    &incoming_peer,
                    6,
                    vec![],
                ),
            };
        assert_eq!(runner.connection_count(), 1, "{case}");
        let Some(ConnectionKind::Full(registered)) =
            runner.primary_connection()
        else {
            panic!("{case}: winner must be Full in the registry");
        };
        for pc in [&retained, &registered] {
            assert_eq!(pc.conn.id(), winner.id(), "{case}");
            assert_eq!(pc.id, expected_id, "{case}: peer BGP-ID");
            assert_eq!(pc.asn, expected_asn, "{case}: peer ASN");
            assert_eq!(pc.caps, expected_caps, "{case}: peer capabilities");
        }
        assert!(conn_timer!(winner, hold).enabled(), "{case}");
        assert!(!conn_timer!(loser, hold).enabled(), "{case}");
        // Retaining the existing connection preserves its hold time; accepting
        // the new OPEN negotiates its shorter hold time.
        assert_eq!(
            conn_timer!(winner, hold).interval,
            Duration::from_secs(hold_time),
            "{case}",
        );
        assert_eq!(
            winning_peer
                .rx
                .try_iter()
                .map(Result::unwrap)
                .collect::<Vec<_>>(),
            replies,
            "{case}: winner's messages",
        );
        assert_eq!(
            rejected_peer
                .rx
                .try_iter()
                .map(Result::unwrap)
                .collect::<Vec<_>>(),
            vec![Message::Notification(NotificationMessage {
                error_code: expected_notification.0,
                error_subcode: expected_notification.1,
                data: vec![],
            })],
            "{case}: loser's messages",
        );

        if matches!(expected_winner, ExpectedWinner::Incoming) {
            // The winning connection must receive its own KEEPALIVE before
            // session setup can advertise routes and enter Established.
            runner
                .event_tx
                .send(FsmEvent::Connection(ConnectionEvent::Message {
                    msg: Message::KeepAlive,
                    conn_id: *incoming.id(),
                }))
                .unwrap();
            let FsmState::SessionSetup(confirmed) =
                runner.fsm_open_confirm(&rx, retained)
            else {
                panic!("{case}: KEEPALIVE must complete confirmation");
            };
            assert_eq!(confirmed.conn.id(), incoming.id(), "{case}");
        }
    }

    #[test]
    fn test_established_collision_resolution() {
        for (existing_connection_direction, remote_id, expected_winner) in [
            (ConnectionDirection::Outbound, 50, ExpectedWinner::Existing),
            (ConnectionDirection::Inbound, 50, ExpectedWinner::Incoming),
            (ConnectionDirection::Inbound, 150, ExpectedWinner::Existing),
            (ConnectionDirection::Outbound, 150, ExpectedWinner::Incoming),
            (ConnectionDirection::Inbound, 100, ExpectedWinner::Existing),
            (ConnectionDirection::Outbound, 100, ExpectedWinner::Incoming),
        ] {
            check_established_open(
                existing_connection_direction,
                OpenMessage::new4(4200000001, 3, remote_id, false),
                true,
                expected_winner,
                (
                    ErrorCode::Cease,
                    ErrorSubcode::Cease(
                        CeaseErrorSubcode::ConnectionCollisionResolution,
                    ),
                ),
            );
        }
    }

    #[test]
    fn test_established_collision_resolution_disabled() {
        // Either the higher BGP-ID or, with matching IDs, the higher ASN
        // would make the incoming connection win if the flag were ignored.
        for remote_id in [150, 100] {
            check_established_open(
                ConnectionDirection::Outbound,
                OpenMessage::new4(4200000001, 3, remote_id, false),
                false,
                ExpectedWinner::Existing,
                (
                    ErrorCode::Cease,
                    ErrorSubcode::Cease(CeaseErrorSubcode::ConnectionRejected),
                ),
            );
        }
    }

    #[test]
    fn test_established_collision_rejects_matching_ibgp_id() {
        check_established_open(
            ConnectionDirection::Inbound,
            OpenMessage::new4(64512, 3, 100, false),
            false,
            ExpectedWinner::Existing,
            (
                ErrorCode::Open,
                ErrorSubcode::Open(OpenErrorSubcode::BadBgpIdentifier),
            ),
        );
    }

    #[test]
    fn test_established_collision_rejects_short_hold_time_without_deadlock() {
        for hold_time in [1, 2] {
            for deterministic_collision_resolution in [false, true] {
                let (tx, rx) = std::sync::mpsc::channel();
                let worker = std::thread::spawn(move || {
                    check_established_open(
                        ConnectionDirection::Outbound,
                        OpenMessage::new4(4200000001, hold_time, 200, false),
                        deterministic_collision_resolution,
                        ExpectedWinner::Existing,
                        (
                            ErrorCode::Open,
                            ErrorSubcode::Open(
                                OpenErrorSubcode::UnacceptableHoldTime,
                            ),
                        ),
                    );
                    tx.send(()).unwrap();
                });

                // Rejection unregisters the connection and locks its timers.
                // Bound the wait so recursive locking fails instead of hanging
                // the test suite, allowing time for database and session setup.
                // Join on success or disconnection to propagate worker panics,
                // but never on timeout: the worker may be deadlocked.
                if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                    rx.recv_timeout(Duration::from_secs(60))
                {
                    panic!(
                        "OPEN rejection did not complete within 60s; hold_time={hold_time}, deterministic_collision_resolution={deterministic_collision_resolution}"
                    );
                }
                if let Err(payload) = worker.join() {
                    std::panic::resume_unwind(payload);
                }
            }
        }
    }

    #[test]
    fn test_resolve_collision_matching_bgp_ids() {
        for (lower_asn, higher_asn) in [
            // both ASNs are 2-octet
            (64512, 64513),
            // boundary between 2-octet and 4-octet ASNs
            (65535, 65536),
            // ASNs on either side of the 2-octet/4-octet split
            (64512, 4200000001),
            // both ASNs are 4-octet
            (4200000001, 4200000002),
        ] {
            for (direction, local_asn, remote_asn, expected) in [
                (
                    ConnectionDirection::Outbound,
                    higher_asn,
                    lower_asn,
                    CollisionResolution::ExistWins(
                        CollisionResolutionCriteria::HighestAsn,
                    ),
                ),
                (
                    ConnectionDirection::Inbound,
                    higher_asn,
                    lower_asn,
                    CollisionResolution::NewWins(
                        CollisionResolutionCriteria::HighestAsn,
                    ),
                ),
                (
                    ConnectionDirection::Inbound,
                    lower_asn,
                    higher_asn,
                    CollisionResolution::ExistWins(
                        CollisionResolutionCriteria::HighestAsn,
                    ),
                ),
                (
                    ConnectionDirection::Outbound,
                    lower_asn,
                    higher_asn,
                    CollisionResolution::NewWins(
                        CollisionResolutionCriteria::HighestAsn,
                    ),
                ),
            ] {
                assert_eq!(
                    collision_resolution(
                        direction, 100, 100, local_asn, remote_asn,
                    ),
                    expected,
                    "{direction:?}, matching IDs, ASNs {local_asn}/{remote_asn}",
                );
            }
        }
    }

    #[test]
    fn test_fsm_event_history_all_buffer_rolling() {
        let mut history = FsmEventHistory::new();

        // Fill beyond capacity (1024)
        for i in 0..1500 {
            let record = FsmEventRecord {
                timestamp: chrono::Utc::now(),
                event_category: FsmEventCategory::Connection,
                event_type: format!("Event {}", i),
                current_state: FsmStateKind::Established,
                previous_state: None,
                connection_id: None,
                details: None,
            };
            history.record_all(record);
        }

        // Should be capped at 1024
        assert_eq!(history.all.len(), MAX_FSM_HISTORY_ALL);

        // Most recent should be Event 1499
        assert_eq!(history.all.front().unwrap().event_type, "Event 1499");

        // Oldest should be Event 476 (1500 - 1024)
        assert_eq!(history.all.back().unwrap().event_type, "Event 476");
    }

    #[test]
    fn test_fsm_event_history_major_buffer_rolling() {
        let mut history = FsmEventHistory::new();

        // Fill beyond capacity (1024)
        for i in 0..1500 {
            let record = FsmEventRecord {
                timestamp: chrono::Utc::now(),
                event_category: FsmEventCategory::Admin,
                event_type: format!("Major {}", i),
                current_state: FsmStateKind::Idle,
                previous_state: None,
                connection_id: None,
                details: None,
            };
            history.record_major(record);
        }

        // Should be capped at 1024
        assert_eq!(history.major.len(), MAX_FSM_HISTORY_MAJOR);

        // Most recent should be Major 1499
        assert_eq!(history.major.front().unwrap().event_type, "Major 1499");

        // Oldest should be Major 476 (1500 - 1024)
        assert_eq!(history.major.back().unwrap().event_type, "Major 476");
    }

    #[test]
    fn test_fsm_event_history_major_filtering() {
        let mut history = FsmEventHistory::new();

        // Record 100 all events, 10 major
        for i in 0..100 {
            let record = FsmEventRecord {
                timestamp: chrono::Utc::now(),
                event_category: if i % 10 == 0 {
                    FsmEventCategory::Admin
                } else {
                    FsmEventCategory::Connection
                },
                event_type: format!("Event {}", i),
                current_state: FsmStateKind::Established,
                previous_state: None,
                connection_id: None,
                details: None,
            };
            let is_major = i % 10 == 0;
            history.record(record, is_major);
        }

        // All buffer should have all 100 events
        assert_eq!(history.all.len(), 100);

        // Major buffer should have only 10 events
        assert_eq!(history.major.len(), 10);

        // Verify major events are the ones divisible by 10
        for (idx, event) in history.major.iter().enumerate() {
            // Events are in reverse order (most recent first)
            let expected_num = 90 - (idx * 10);
            assert_eq!(event.event_type, format!("Event {}", expected_num));
        }
    }

    #[test]
    fn test_fsm_event_record_creation() {
        // Test that we can create records with all fields
        let record = FsmEventRecord {
            timestamp: chrono::Utc::now(),
            event_category: FsmEventCategory::StateTransition,
            event_type: "Idle -> Connect".to_string(),
            current_state: FsmStateKind::Connect,
            previous_state: Some(FsmStateKind::Idle),
            connection_id: None,
            details: Some("State transition".to_string()),
        };

        assert_eq!(record.event_type, "Idle -> Connect");
        assert_eq!(record.current_state, FsmStateKind::Connect);
        assert_eq!(record.previous_state, Some(FsmStateKind::Idle));
        assert!(record.details.is_some());
    }

    // =========================================================================
    // RouteUpdate tests
    // =========================================================================

    #[test]
    fn route_update_is_announcement_and_withdrawal() {
        let v4_announce = RouteUpdate::V4(RouteUpdate4::Announce(vec![
            Ipv4Net::new_unchecked(ip!("10.0.0.0"), 8),
        ]));
        assert!(v4_announce.is_announcement());
        assert!(!v4_announce.is_withdrawal());

        let v4_withdraw = RouteUpdate::V4(RouteUpdate4::Withdraw(vec![
            Ipv4Net::new_unchecked(ip!("10.0.0.0"), 8),
        ]));
        assert!(!v4_withdraw.is_announcement());
        assert!(v4_withdraw.is_withdrawal());

        let v6_announce = RouteUpdate::V6(RouteUpdate6::Announce(vec![
            Ipv6Net::new_unchecked(ip!("2001:db8::"), 32),
        ]));
        assert!(v6_announce.is_announcement());
        assert!(!v6_announce.is_withdrawal());

        let v6_withdraw = RouteUpdate::V6(RouteUpdate6::Withdraw(vec![
            Ipv6Net::new_unchecked(ip!("2001:db8::"), 32),
        ]));
        assert!(!v6_withdraw.is_announcement());
        assert!(v6_withdraw.is_withdrawal());
    }

    #[test]
    fn test_select_nexthop_ipv4_configured() {
        // When IPv4 nexthop is configured, it should be used (takes precedence)
        let configured_nh = ip!("10.0.0.1");
        let local_ip = ip!("10.0.0.2");

        let result = select_nexthop(
            Afi::Ipv4,
            local_ip,
            Some(configured_nh),
            &BTreeSet::default(),
        );
        assert!(result.is_ok());
        match result.unwrap() {
            BgpNexthop::Ipv4(addr) => {
                let expected: Ipv4Addr = ip!("10.0.0.1");
                assert_eq!(addr, expected);
            }
            _ => panic!("Expected IPv4 nexthop"),
        }
    }

    #[test]
    fn test_select_nexthop_ipv6_configured() {
        // When IPv6 nexthop is configured, it should be used (takes precedence)
        let configured_nh = ip!("2001:db8::1");
        let local_ip = ip!("2001:db8::2");

        let result = select_nexthop(
            Afi::Ipv6,
            local_ip,
            Some(configured_nh),
            &BTreeSet::default(),
        );
        assert!(result.is_ok());
        match result.unwrap() {
            BgpNexthop::Ipv6Single(addr) => {
                let expected: Ipv6Addr = ip!("2001:db8::1");
                assert_eq!(addr, expected);
            }
            _ => panic!("Expected IPv6 nexthop"),
        }
    }

    #[test]
    fn test_select_nexthop_ipv4_fallback_pure_ipv4() {
        // No nexthop configured, pure IPv4 local_ip should be used for IPv4 routes
        let local_ip = ip!("10.0.0.1");

        let result =
            select_nexthop(Afi::Ipv4, local_ip, None, &BTreeSet::default());
        assert!(result.is_ok());
        match result.unwrap() {
            BgpNexthop::Ipv4(addr) => {
                let expected: Ipv4Addr = ip!("10.0.0.1");
                assert_eq!(addr, expected);
            }
            _ => panic!("Expected IPv4 nexthop"),
        }
    }

    #[test]
    fn test_select_nexthop_ipv4_fallback_mapped_ipv4() {
        // No nexthop configured, IPv4-mapped IPv6 local_ip should be canonicalized
        // internally by select_nexthop. This is the common case when listening on
        // [::]:179 with v6_only=false.
        let mapped = ip!("::ffff:10.0.0.1");

        let result =
            select_nexthop(Afi::Ipv4, mapped, None, &BTreeSet::default());
        assert!(result.is_ok());
        match result.unwrap() {
            BgpNexthop::Ipv4(addr) => {
                let expected: Ipv4Addr = ip!("10.0.0.1");
                assert_eq!(addr, expected);
            }
            _ => panic!("Expected IPv4 nexthop from canonicalized address"),
        }
    }

    #[test]
    fn test_select_nexthop_ipv6_fallback_pure_ipv6() {
        // No nexthop configured, pure IPv6 local_ip should be used for IPv6 routes
        let local_ip = ip!("2001:db8::1");

        let result =
            select_nexthop(Afi::Ipv6, local_ip, None, &BTreeSet::default());
        assert!(result.is_ok());
        match result.unwrap() {
            BgpNexthop::Ipv6Single(addr) => {
                let expected: Ipv6Addr = ip!("2001:db8::1");
                assert_eq!(addr, expected);
            }
            _ => panic!("Expected IPv6 nexthop"),
        }
    }

    #[test]
    fn test_select_nexthop_wrong_af_ipv4_route_ipv6_nexthop() {
        // IPv4 route with IPv6 nexthop configured is a mismatch (error)
        let nexthop = ip!("2001:db8::1");
        let local_ip = ip!("10.0.0.1");

        let result = select_nexthop(
            Afi::Ipv4,
            local_ip,
            Some(nexthop),
            &BTreeSet::default(),
        );
        // Should error because IPv4 route needs IPv4 nexthop
        assert!(result.is_err());
    }

    #[test]
    fn test_select_nexthop_wrong_af_ipv6_route_ipv4_nexthop() {
        // IPv6 route with IPv4 nexthop configured is a mismatch (error)
        let nexthop = ip!("10.0.0.1");
        let local_ip = ip!("2001:db8::1");

        let result = select_nexthop(
            Afi::Ipv6,
            local_ip,
            Some(nexthop),
            &BTreeSet::default(),
        );
        // Should error because IPv6 route needs IPv6 nexthop
        assert!(result.is_err());
    }

    #[test]
    fn test_select_nexthop_cross_af_ipv4_routes_ipv6_local_ip_error() {
        // IPv4 route with pure IPv6 local_ip and no configured nexthop = error
        let local_ip = ip!("2001:db8::1");

        let result =
            select_nexthop(Afi::Ipv4, local_ip, None, &BTreeSet::default());
        // Should error because cannot derive IPv4 nexthop from IPv6 connection
        assert!(result.is_err());
    }

    #[test]
    fn test_select_nexthop_cross_af_ipv6_routes_ipv4_local_ip_error() {
        // IPv6 route with pure IPv4 local_ip and no configured nexthop = error
        let local_ip = ip!("10.0.0.1");

        let result =
            select_nexthop(Afi::Ipv6, local_ip, None, &BTreeSet::default());
        // Should error because cannot derive IPv6 nexthop from IPv4 connection
        assert!(result.is_err());
    }
}
