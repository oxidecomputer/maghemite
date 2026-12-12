// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Routing state machine implementation. The `Init` -> `Solicit` ->
//! `Exchange` lifecycle maintains the desired routes in the [`crate::db`],
//! which the reconcilers converge the dataplane onto, and reads interface
//! addressing through `libnet`. This module is illumos-only.

use super::{
    AdminEvent, DiscoveryEvent, Event, ExchangeSession, FsmState, PeerEvent,
    PeerIdentity, PrefixSet, SmContext, SmError, StateMachine,
};
use crate::discovery::Version;
use crate::exchange::{PullOutcome, PullSections, UpdateMode};
use crate::{dbg, discovery, err, exchange, inf, wrn};
use ddm_api_types::db::RouterKind;
use ddm_api_types::net::{MulticastDestination, TunnelOrigin};
use ddm_protocol::v3::{
    MulticastPathVector, MulticastUpdate, PathVector, TunnelUpdate,
    UnderlayUpdate, Update,
};
use libnet::get_ipaddr_info;
use slog::Logger;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::thread::{JoinHandle, park_timeout, sleep, spawn};
use std::time::Duration;

/// Interval at which a session pulls multicast routes from a v3 peer.
///
/// Unicast and tunnel routes rely on pushes after the initial pull. A failed
/// push expires the peer, and the next session pulls everything again.
/// Multicast keeps the session up in two cases, so it needs this pull to
/// repair them. A push that fails with
/// [`exchange::ExchangeError::MulticastUpdateTooLarge`] is not sent, and the
/// peer recovers it with its own pull. A pull superseded by a non-empty
/// multicast push drops its multicast section until the next pull.
const MULTICAST_PULL_INTERVAL: Duration = Duration::from_secs(10);

impl StateMachine {
    pub fn run(&mut self) -> Result<(), SmError> {
        let ctx = self.ctx.clone();
        let mut rx = self.rx.take().unwrap();
        let log = self.ctx.log.clone();
        spawn(move || {
            let mut state: Option<Box<dyn State>> =
                Some(Box::new(Init::new(ctx.clone(), log.clone())));
            loop {
                (state, rx) = match &mut state {
                    Some(st) => st.run(rx),
                    None => break,
                }
            }
        });

        Ok(())
    }
}

trait State {
    fn run(
        &mut self,
        event: Receiver<Event>,
    ) -> (Option<Box<dyn State>>, Receiver<Event>);
}

struct Init {
    ctx: SmContext,
    log: Logger,
}

impl Init {
    fn new(ctx: SmContext, log: Logger) -> Self {
        Self { ctx, log }
    }
}

impl State for Init {
    fn run(
        &mut self,
        event: Receiver<Event>,
    ) -> (Option<Box<dyn State>>, Receiver<Event>) {
        self.ctx.iface.transition(FsmState::Init);
        loop {
            // Check for shutdown or new peers
            while let Ok(e) = event.try_recv() {
                match e {
                    Event::Admin(AdminEvent::Shutdown) => {
                        return (None, event);
                    }
                    Event::Admin(AdminEvent::NewExternalPeer {
                        aobj_name,
                        tx,
                    }) => {
                        self.ctx.event_channels.insert(aobj_name, tx);
                    }
                    Event::Peer(PeerEvent::Redistribute { update, .. }) => {
                        self.ctx.redistribute_withdrawals(update);
                    }
                    _ => {
                        wrn!(
                            self.log,
                            self.ctx.config.aobj_name,
                            "event unhandled in init state: {e:?}"
                        );
                    }
                }
            }
            let info = match get_ipaddr_info(&self.ctx.config.aobj_name) {
                Ok(info) => info,
                Err(e) => {
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "failed to get IPv6 address for interface {}: {}",
                        &self.ctx.config.aobj_name,
                        e
                    );
                    sleep(self.ctx.config.ip_addr_wait);
                    continue;
                }
            };
            let addr = match info.addr {
                IpAddr::V6(a) => a,
                IpAddr::V4(_) => {
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "specified address {} is not IPv6",
                        &self.ctx.config.aobj_name
                    );
                    sleep(self.ctx.config.ip_addr_wait);
                    continue;
                }
            };
            self.ctx.config.if_name.clone_from(&info.ifname);
            self.ctx.config.if_index = info.index as u32;
            self.ctx.config.addr = addr;
            self.ctx
                .iface
                .set_if_info(info.index as u32, info.ifname.clone());
            inf!(
                self.log,
                self.ctx.config.if_name,
                "sm initialized with addr {} on if {} index {}",
                &addr,
                &info.ifname,
                info.index,
            );

            // Now that we have an ip address to run discovery on, start the
            // discovery handler and jump into the solicit state.
            let discovery_stop = match discovery::handler(
                self.ctx.router_id.clone(),
                self.ctx.config.clone(),
                self.ctx.tx.clone(),
                self.ctx.stats.clone(),
                self.ctx.log.clone(),
            ) {
                Ok(stop) => stop,
                Err(e) => {
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "failed to start discovery handler: {e}",
                    );
                    sleep(self.ctx.config.solicit_interval);
                    continue;
                }
            };
            self.ctx.discovery_stop = Some(discovery_stop);
            return (
                Some(Box::new(Solicit::new(
                    self.ctx.clone(),
                    self.log.clone(),
                ))),
                event,
            );
        }
    }
}

struct Solicit {
    ctx: SmContext,
    log: Logger,
}

impl Solicit {
    fn new(ctx: SmContext, log: Logger) -> Self {
        Self { ctx, log }
    }
}

impl State for Solicit {
    fn run(
        &mut self,
        event: Receiver<Event>,
    ) -> (Option<Box<dyn State>>, Receiver<Event>) {
        self.ctx.iface.transition(FsmState::Solicit);
        loop {
            let e = match event.recv() {
                Ok(e) => e,
                Err(e) => {
                    err!(
                        self.log,
                        self.ctx.config.if_name,
                        "solicit event recv: {}",
                        e
                    );
                    continue;
                }
            };
            match e {
                Event::Discovery(DiscoveryEvent::Advertise(peer)) => {
                    dbg!(
                        self.log,
                        self.ctx.config.if_name,
                        "transition solicit -> exchange"
                    );
                    return (
                        Some(Box::new(Exchange::new(
                            self.ctx.clone(),
                            peer,
                            self.log.clone(),
                        ))),
                        event,
                    );
                }
                Event::Discovery(DiscoveryEvent::Expire) => {}
                Event::Discovery(DiscoveryEvent::SolicitFail) => {
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "exiting solicit state due to failed solicit",
                    );
                    return (
                        Some(Box::new(Init::new(
                            self.ctx.clone(),
                            self.log.clone(),
                        ))),
                        event,
                    );
                }
                Event::Admin(AdminEvent::NewExternalPeer { aobj_name, tx }) => {
                    self.ctx.event_channels.insert(aobj_name, tx);
                }
                Event::Admin(AdminEvent::Shutdown) => {
                    if let Some(x) = self.ctx.discovery_stop.as_mut() {
                        x.store(true, Ordering::Relaxed);
                    }
                    return (None, event);
                }
                Event::Admin(e) => {
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "admin event in solicit state: {:?}",
                        e
                    );
                }
                Event::Peer(PeerEvent::Redistribute { update, .. }) => {
                    self.ctx.redistribute_withdrawals(update);
                }
                Event::Peer(e) => {
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "peer event in solicit state: {:?}",
                        e
                    );
                }
            }
        }
    }
}

struct Exchange {
    peer: PeerIdentity,
    session: Arc<ExchangeSession>,
    ctx: SmContext,
    log: Logger,
}

impl Exchange {
    fn new(ctx: SmContext, peer: PeerIdentity, log: Logger) -> Self {
        let session = Arc::new(ExchangeSession::default());
        Self {
            ctx,
            peer,
            session,
            log,
        }
    }

    fn initial_pull(&mut self, stop: Arc<AtomicBool>) -> JoinHandle<()> {
        let peer = self.peer.clone();
        let session = self.session.clone();
        let rt = self.ctx.rt.clone();
        let log = self.log.clone();
        let interval = self.ctx.config.solicit_interval;
        let if_name = self.ctx.config.if_name.clone();
        let ctx = self.ctx.clone();

        spawn(move || {
            let outcome = loop {
                match crate::exchange::pull(
                    &ctx,
                    &peer,
                    &session,
                    rt.clone(),
                    stop.clone(),
                    UpdateMode::Redistribute,
                    PullSections::All,
                ) {
                    Ok(outcome) => break outcome,
                    Err(e) => {
                        sleep(interval);
                        wrn!(log, if_name, "exchange pull: {e}");
                        if stop.load(Ordering::Relaxed) {
                            return;
                        }
                    }
                }
            };

            if outcome == PullOutcome::MulticastSuperseded
                && let Err(e) = crate::exchange::pull(
                    &ctx,
                    &peer,
                    &session,
                    rt.clone(),
                    stop.clone(),
                    UpdateMode::Redistribute,
                    PullSections::Multicast,
                )
            {
                wrn!(log, if_name, "exchange multicast pull: {e}");
            }

            if peer.version < Version::V3 {
                return;
            }
            loop {
                park_timeout(MULTICAST_PULL_INTERVAL);
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                if let Err(e) = crate::exchange::pull(
                    &ctx,
                    &peer,
                    &session,
                    rt.clone(),
                    stop.clone(),
                    UpdateMode::ImportOnly,
                    PullSections::Multicast,
                ) {
                    wrn!(log, if_name, "periodic multicast pull: {e}");
                }
            }
        })
    }

    fn refresh_push(&self, push: MulticastUpdate) -> MulticastUpdate {
        if push.is_empty() {
            return push;
        }

        let destinations = push
            .announce
            .iter()
            .chain(&push.withdraw)
            .map(|pv| &pv.destination);

        let paths = if self.ctx.config.kind == RouterKind::Transit {
            self.ctx
                .db
                .snapshot_mcast_paths(destinations, &self.peer.hostname)
        } else {
            self.ctx.db.snapshot_local_mcast_paths(destinations)
        };

        crate::exchange::refresh_multicast_update(
            push,
            &paths,
            &self.ctx.router_id,
        )
    }

    fn announce_multicast(&self, groups: HashSet<MulticastPathVector>) -> bool {
        if groups.is_empty() {
            return false;
        }
        let res = crate::exchange::announce_multicast(
            &self.ctx,
            self.ctx.config.clone(),
            groups,
            &self.peer,
            self.ctx.rt.clone(),
            self.log.clone(),
        );
        self.push_error_expires_peer(res, "multicast announce")
    }

    fn withdraw_multicast(&self, groups: HashSet<MulticastPathVector>) -> bool {
        if groups.is_empty() {
            return false;
        }
        let res = crate::exchange::withdraw_multicast(
            &self.ctx,
            self.ctx.config.clone(),
            groups,
            &self.peer,
            self.ctx.rt.clone(),
            self.log.clone(),
        );
        self.push_error_expires_peer(res, "multicast withdraw")
    }

    fn push_error_expires_peer(
        &self,
        res: Result<(), exchange::ExchangeError>,
        what: &str,
    ) -> bool {
        let Err(e) = res else {
            return false;
        };
        if let exchange::ExchangeError::MulticastUpdateTooLarge { .. } = e {
            wrn!(
                self.log,
                self.ctx.config.if_name,
                "{what}: {e}; the peer's periodic pull will repair it",
            );
            return false;
        }
        err!(self.log, self.ctx.config.if_name, "{what}: {e}");
        wrn!(
            self.log,
            self.ctx.config.if_name,
            "expiring peer {} due to failed {what}",
            self.peer,
        );
        true
    }

    fn push_multicast(&self, push: MulticastUpdate) -> bool {
        let push = self.refresh_push(push);
        self.announce_multicast(push.announce)
            || self.withdraw_multicast(push.withdraw)
    }

    fn announce_local_multicast(
        &self,
        destinations: HashSet<MulticastDestination>,
    ) -> bool {
        let path_vectors = destinations
            .into_iter()
            .map(|destination| MulticastPathVector {
                destination,
                path: vec![self.ctx.router_id.clone()],
            })
            .collect();
        self.announce_multicast(path_vectors)
    }

    fn withdraw_local_multicast(
        &self,
        destinations: HashSet<MulticastDestination>,
    ) -> bool {
        self.push_multicast(MulticastUpdate::withdraw(
            destinations
                .into_iter()
                .map(|destination| MulticastPathVector {
                    destination,
                    path: Vec::new(),
                })
                .collect(),
        ))
    }

    fn redistribute_peer_update(
        &mut self,
        update: Arc<Update>,
        session: &Arc<ExchangeSession>,
    ) {
        if !session.is_canceled() && Arc::ptr_eq(&self.session, session) {
            self.ctx.redistribute(Arc::unwrap_or_clone(update));
        } else {
            self.ctx.redistribute_withdrawals(update);
        }
    }

    fn wait_for_exchange_server_to_start(&self) {
        inf!(
            self.log,
            self.ctx.config.if_name,
            "waiting for exchange server to start"
        );
        let interval = 250; // TODO as parameter
        loop {
            match exchange::do_pull(
                &self.ctx,
                self.ctx.config.addr,
                PullSections::All,
                &self.ctx.rt,
            ) {
                Ok(_) => break,
                Err(e) => {
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "exchange server not started: {e}",
                    );
                    inf!(
                        self.log,
                        self.ctx.config.if_name,
                        "retrying in {interval} ms",
                    );
                    sleep(Duration::from_millis(interval))
                }
            }
        }
    }

    fn expire_peer(
        &mut self,
        exchange_thread: &tokio::task::JoinHandle<()>,
        pull_stop: &AtomicBool,
        initial_pull: JoinHandle<()>,
    ) {
        self.session.cancel();
        // Stop other threads that may update the rib after we clear for expiry.
        pull_stop.store(true, Ordering::Relaxed);
        initial_pull.thread().unpark();
        if let Err(e) = initial_pull.join() {
            err!(
                self.log,
                self.ctx.config.if_name,
                "failed to join initial pull thread: {e:?}",
            );
        }

        exchange_thread.abort();
        let (mut to_remove, to_remove_tnl, to_remove_mcast) = {
            let mut session = self.ctx.iface.session();
            self.session.drain_updates();
            *session = None;
            let (underlay, tunnel) =
                self.ctx.db.remove_nexthop_routes(self.peer.addr);
            let multicast = self
                .ctx
                .db
                .remove_nexthop_mcast(self.peer.addr, &self.ctx.config.if_name);
            (underlay, tunnel, multicast)
        };

        // if we're a transit router propagate withdraws for the
        // expired peer.
        if self.ctx.config.kind != RouterKind::Transit {
            return;
        }

        dbg!(
            self.log,
            self.ctx.config.if_name,
            "redistributing expire to {} peers",
            self.ctx.event_channels.len()
        );

        // Only send withdraws for expirations that result in a total loss
        // of reachability to a destination for the given path.
        let imported = self.ctx.db.imported();
        dbg!(self.log, self.ctx.config.if_name, "imported: {imported:#?}");
        dbg!(
            self.log,
            self.ctx.config.if_name,
            "to_remove: {to_remove:#?}"
        );
        to_remove.retain(|x| {
            !imported
                .iter()
                .any(|y| y.destination == x.destination && y.path == x.path)
        });
        dbg!(
            self.log,
            self.ctx.config.if_name,
            "to_remove (retained): {to_remove:#?}"
        );

        let underlay = if to_remove.is_empty() {
            None
        } else {
            Some(UnderlayUpdate::withdraw(
                to_remove
                    .iter()
                    .map(|x| PathVector {
                        destination: x.destination,
                        path: {
                            let mut ps = x.path.clone();
                            ps.push(self.ctx.router_id.clone());
                            ps
                        },
                    })
                    .collect(),
            ))
        };

        let tunnel = if to_remove_tnl.is_empty() {
            None
        } else {
            Some(TunnelUpdate::withdraw(
                to_remove_tnl.iter().cloned().map(Into::into).collect(),
            ))
        };

        let multicast = if to_remove_mcast.is_empty() {
            None
        } else {
            Some(MulticastUpdate::withdraw(
                to_remove_mcast
                    .iter()
                    .map(|route| MulticastPathVector {
                        destination: route.destination,
                        path: Vec::new(),
                    })
                    .collect(),
            ))
        };

        let push = Update {
            underlay,
            tunnel,
            multicast,
        };
        super::send(
            Event::Peer(PeerEvent::Push(Arc::new(push))),
            &mut self.ctx.event_channels,
        );
    }
}

impl State for Exchange {
    fn run(
        &mut self,
        event: Receiver<Event>,
    ) -> (Option<Box<dyn State>>, Receiver<Event>) {
        self.ctx
            .iface
            .transition(FsmState::Exchange(self.peer.clone()));
        *self.ctx.iface.session() = Some(self.session.clone());

        let exchange_thread = loop {
            match exchange::handler(
                self.ctx.clone(),
                self.ctx.config.addr,
                self.peer.clone(),
                self.session.clone(),
                self.log.clone(),
            ) {
                Ok(handle) => break handle,
                Err(e) => {
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "exchange handler start: {e}",
                    );
                    inf!(self.log, self.ctx.config.if_name, "retrying in 1 s",);
                    sleep(Duration::from_secs(1));
                    continue;
                }
            }
        };

        self.wait_for_exchange_server_to_start();

        let pull_stop = Arc::new(AtomicBool::new(false));

        // Do an initial pull, in the event that exchange events are fired while
        // this pull is taking place, they will be queued and handled in the
        // loop below.
        let initial_pull = self.initial_pull(pull_stop.clone());

        if self.ctx.iface.snapshot().external && self.ctx.first_run {
            self.ctx.first_run = false;
            crate::sm::send(
                Event::Admin(AdminEvent::NewExternalPeer {
                    aobj_name: self.ctx.config.aobj_name.clone(),
                    tx: self.ctx.tx.clone(),
                }),
                &mut self.ctx.event_channels,
            );
        }

        loop {
            let e = match event.recv() {
                Ok(e) => e,
                Err(e) => {
                    err!(
                        self.log,
                        self.ctx.config.if_name,
                        "exchange event recv: {}",
                        e
                    );
                    continue;
                }
            };
            match e {
                Event::Admin(AdminEvent::Announce(PrefixSet::Underlay(
                    prefixes,
                ))) => {
                    let pv: HashSet<PathVector> = prefixes
                        .iter()
                        .map(|x| PathVector {
                            destination: *x,
                            path: vec![self.ctx.router_id.clone()],
                        })
                        .collect();
                    let Err(e) = crate::exchange::announce_underlay(
                        &self.ctx,
                        self.ctx.config.clone(),
                        pv,
                        &self.peer,
                        self.ctx.rt.clone(),
                        self.log.clone(),
                    ) else {
                        continue;
                    };

                    err!(self.log, self.ctx.config.if_name, "announce: {}", e,);
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "expiring peer {} due to failed announce",
                        self.peer,
                    );
                    self.expire_peer(
                        &exchange_thread,
                        &pull_stop,
                        initial_pull,
                    );

                    return (
                        Some(Box::new(Solicit::new(
                            self.ctx.clone(),
                            self.log.clone(),
                        ))),
                        event,
                    );
                }
                Event::Admin(AdminEvent::Announce(PrefixSet::Tunnel(
                    endpoints,
                ))) => {
                    let tv: HashSet<TunnelOrigin> = endpoints.clone();
                    let Err(e) = crate::exchange::announce_tunnel(
                        &self.ctx,
                        self.ctx.config.clone(),
                        tv,
                        &self.peer,
                        self.ctx.rt.clone(),
                        self.log.clone(),
                    ) else {
                        continue;
                    };

                    err!(
                        self.log,
                        self.ctx.config.if_name,
                        "announce tunnel: {}",
                        e,
                    );
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "expiring peer {} due to failed tunnel announce",
                        self.peer,
                    );
                    self.expire_peer(
                        &exchange_thread,
                        &pull_stop,
                        initial_pull,
                    );

                    return (
                        Some(Box::new(Solicit::new(
                            self.ctx.clone(),
                            self.log.clone(),
                        ))),
                        event,
                    );
                }
                Event::Admin(AdminEvent::Withdraw(PrefixSet::Underlay(
                    prefixes,
                ))) => {
                    let pv: HashSet<PathVector> = prefixes
                        .iter()
                        .map(|x| PathVector {
                            destination: *x,
                            path: vec![self.ctx.router_id.clone()],
                        })
                        .collect();
                    let Err(e) = crate::exchange::withdraw_underlay(
                        &self.ctx,
                        self.ctx.config.clone(),
                        pv,
                        &self.peer,
                        self.ctx.rt.clone(),
                        self.log.clone(),
                    ) else {
                        continue;
                    };

                    err!(self.log, self.ctx.config.if_name, "withdraw: {}", e,);
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "expiring peer {} due to failed withdraw",
                        self.peer,
                    );
                    self.expire_peer(
                        &exchange_thread,
                        &pull_stop,
                        initial_pull,
                    );

                    return (
                        Some(Box::new(Solicit::new(
                            self.ctx.clone(),
                            self.log.clone(),
                        ))),
                        event,
                    );
                }
                Event::Admin(AdminEvent::Withdraw(PrefixSet::Tunnel(
                    endpoints,
                ))) => {
                    let tv: HashSet<TunnelOrigin> = endpoints.clone();

                    let Err(e) = crate::exchange::withdraw_tunnel(
                        &self.ctx,
                        self.ctx.config.clone(),
                        tv,
                        &self.peer,
                        self.ctx.rt.clone(),
                        self.log.clone(),
                    ) else {
                        continue;
                    };

                    err!(
                        self.log,
                        self.ctx.config.if_name,
                        "withdraw tunnel: {}",
                        e,
                    );
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "expiring peer {} due to failed tunnel withdraw",
                        self.peer,
                    );
                    self.expire_peer(
                        &exchange_thread,
                        &pull_stop,
                        initial_pull,
                    );

                    return (
                        Some(Box::new(Solicit::new(
                            self.ctx.clone(),
                            self.log.clone(),
                        ))),
                        event,
                    );
                }
                Event::Admin(AdminEvent::Announce(PrefixSet::Multicast(
                    destinations,
                ))) => {
                    if !self.announce_local_multicast(destinations) {
                        continue;
                    }
                    self.expire_peer(
                        &exchange_thread,
                        &pull_stop,
                        initial_pull,
                    );
                    return (
                        Some(Box::new(Solicit::new(
                            self.ctx.clone(),
                            self.log.clone(),
                        ))),
                        event,
                    );
                }
                Event::Admin(AdminEvent::Withdraw(PrefixSet::Multicast(
                    destinations,
                ))) => {
                    if !self.withdraw_local_multicast(destinations) {
                        continue;
                    }
                    self.expire_peer(
                        &exchange_thread,
                        &pull_stop,
                        initial_pull,
                    );
                    return (
                        Some(Box::new(Solicit::new(
                            self.ctx.clone(),
                            self.log.clone(),
                        ))),
                        event,
                    );
                }
                Event::Admin(AdminEvent::Expire(peer)) => {
                    if self.peer.addr != peer {
                        continue;
                    }

                    inf!(
                        self.log,
                        self.ctx.config.if_name,
                        "administratively expiring peer {}",
                        peer,
                    );
                    self.expire_peer(
                        &exchange_thread,
                        &pull_stop,
                        initial_pull,
                    );
                    return (
                        Some(Box::new(Solicit::new(
                            self.ctx.clone(),
                            self.log.clone(),
                        ))),
                        event,
                    );
                }
                Event::Admin(AdminEvent::Sync) => {
                    let rt = self.ctx.rt.clone();
                    if let Err(e) = crate::exchange::pull(
                        &self.ctx,
                        &self.peer,
                        &self.session,
                        rt,
                        pull_stop.clone(),
                        UpdateMode::Redistribute,
                        PullSections::All,
                    ) {
                        err!(
                            self.log,
                            self.ctx.config.if_name,
                            "exchange pull: {}",
                            e
                        );
                    }
                }
                Event::Admin(AdminEvent::NewExternalPeer { aobj_name, tx }) => {
                    // Send the new peer only the routes learned from our own
                    // peer. Every sibling does the same, so together they send
                    // one copy of the imported table rather than one each.
                    //
                    // Sending and registering in this one step keeps our share
                    // consistent: routes we imported before now are in this
                    // push, and later ones reach the new peer through our
                    // Redistribute fan-out once it is registered.
                    if tx
                        .send(Event::Peer(PeerEvent::Push(Arc::new(Update {
                            underlay: Some(
                                UnderlayUpdate {
                                    announce: self
                                        .ctx
                                        .db
                                        .imported_from(self.peer.addr)
                                        .into_iter()
                                        .map(Into::into)
                                        .collect(),
                                    withdraw: HashSet::default(),
                                }
                                .with_path_element(self.ctx.router_id.clone()),
                            ),
                            tunnel: None,
                            multicast: None,
                        }))))
                        .is_ok()
                    {
                        self.ctx.event_channels.insert(aobj_name, tx);
                    }
                }
                Event::Admin(AdminEvent::Shutdown) => {
                    if let Some(x) = self.ctx.discovery_stop.as_mut() {
                        x.store(true, Ordering::Relaxed);
                    }
                    self.expire_peer(
                        &exchange_thread,
                        &pull_stop,
                        initial_pull,
                    );
                    return (None, event);
                }
                Event::Peer(PeerEvent::Push(update)) => {
                    inf!(
                        self.log,
                        self.ctx.config.if_name,
                        "push to {}: {:#?}",
                        self.peer,
                        update,
                    );

                    let update = Arc::unwrap_or_clone(update);
                    if let Some(push) = update.multicast
                        && self.push_multicast(push)
                    {
                        self.expire_peer(
                            &exchange_thread,
                            &pull_stop,
                            initial_pull,
                        );
                        return (
                            Some(Box::new(Solicit::new(
                                self.ctx.clone(),
                                self.log.clone(),
                            ))),
                            event,
                        );
                    }

                    let Some(push) = update.underlay else {
                        continue;
                    };

                    if !push.announce.is_empty()
                        && let Err(e) = crate::exchange::announce_underlay(
                            &self.ctx,
                            self.ctx.config.clone(),
                            push.announce,
                            &self.peer,
                            self.ctx.rt.clone(),
                            self.log.clone(),
                        )
                    {
                        err!(
                            self.log,
                            self.ctx.config.if_name,
                            "announce: {}",
                            e,
                        );
                        wrn!(
                            self.log,
                            self.ctx.config.if_name,
                            "expiring peer {} due to failed announce",
                            self.peer,
                        );
                        self.expire_peer(
                            &exchange_thread,
                            &pull_stop,
                            initial_pull,
                        );
                        return (
                            Some(Box::new(Solicit::new(
                                self.ctx.clone(),
                                self.log.clone(),
                            ))),
                            event,
                        );
                    }
                    if !push.withdraw.is_empty()
                        && let Err(e) = crate::exchange::withdraw_underlay(
                            &self.ctx,
                            self.ctx.config.clone(),
                            push.withdraw,
                            &self.peer,
                            self.ctx.rt.clone(),
                            self.log.clone(),
                        )
                    {
                        err!(
                            self.log,
                            self.ctx.config.if_name,
                            "withdraw: {}",
                            e,
                        );
                        wrn!(
                            self.log,
                            self.ctx.config.if_name,
                            "expiring peer {} due to failed withdraw",
                            self.peer,
                        );
                        self.expire_peer(
                            &exchange_thread,
                            &pull_stop,
                            initial_pull,
                        );
                        return (
                            Some(Box::new(Solicit::new(
                                self.ctx.clone(),
                                self.log.clone(),
                            ))),
                            event,
                        );
                    }
                }
                Event::Peer(PeerEvent::Redistribute { update, session }) => {
                    self.redistribute_peer_update(update, &session);
                }
                Event::Discovery(DiscoveryEvent::SolicitFail) => {
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "expiring peer {} due to failed solicit",
                        self.peer,
                    );
                    self.expire_peer(
                        &exchange_thread,
                        &pull_stop,
                        initial_pull,
                    );
                    return (
                        Some(Box::new(Init::new(
                            self.ctx.clone(),
                            self.log.clone(),
                        ))),
                        event,
                    );
                }
                Event::Discovery(DiscoveryEvent::Advertise(peer)) => {
                    // Discovery re-announces the current neighbor
                    // periodically, so most of these are for our own peer.
                    if peer == self.peer {
                        continue;
                    }
                    // The neighbor has changed out from under us. Tear down
                    // the old session and return to Solicit, which enters
                    // Exchange with the new peer on discovery's next
                    // announcement.
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "discovered peer changed to {peer}, expiring peer {}",
                        self.peer,
                    );
                    self.expire_peer(
                        &exchange_thread,
                        &pull_stop,
                        initial_pull,
                    );
                    return (
                        Some(Box::new(Solicit::new(
                            self.ctx.clone(),
                            self.log.clone(),
                        ))),
                        event,
                    );
                }
                Event::Discovery(DiscoveryEvent::Expire) => {
                    // Our peer has expired. Return to Solicit.
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "peer {} expired by discovery subsystem",
                        self.peer,
                    );
                    self.expire_peer(
                        &exchange_thread,
                        &pull_stop,
                        initial_pull,
                    );
                    return (
                        Some(Box::new(Solicit::new(
                            self.ctx.clone(),
                            self.log.clone(),
                        ))),
                        event,
                    );
                }
            }
        }
    }
}

impl SmContext {
    fn redistribute_withdrawals(&mut self, update: Arc<Update>) {
        let update = Arc::unwrap_or_clone(update).withdrawals_only();
        if update.is_empty() {
            return;
        }
        self.redistribute(update);
    }

    fn redistribute(&mut self, mut update: Update) {
        dbg!(
            self.log,
            self.config.if_name,
            "redistributing update to {} peers",
            self.event_channels.len()
        );
        update.underlay = update.underlay.map(|u| {
            let sans_loops = u.break_loops(&self.router_id);

            let announce_loop = u.announce.difference(&sans_loops.announce);
            let withdraw_loop = u.withdraw.difference(&sans_loops.withdraw);

            for x in announce_loop {
                wrn!(
                    self.log,
                    self.config.if_name,
                    "loop detected: dropping announcement: {x:?}",
                )
            }
            for x in withdraw_loop {
                wrn!(
                    self.log,
                    self.config.if_name,
                    "loop detected: dropping withdraw {x:?}",
                )
            }

            sans_loops.with_path_element(self.router_id.clone())
        });
        super::send(
            Event::Peer(PeerEvent::Push(Arc::new(update))),
            &mut self.event_channels,
        );
    }
}
