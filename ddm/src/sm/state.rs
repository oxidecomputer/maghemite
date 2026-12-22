// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Routing state machine implementation. The `Init` -> `Solicit` ->
//! `Exchange` lifecycle maintains the desired routes in the [`crate::db`],
//! which the reconcilers converge the dataplane onto, and reads interface
//! addressing through `libnet`. This module is illumos-only.

use super::{
    AdminEvent, DiscoveryEvent, Event, ExchangeSession, FsmState, PeerEvent,
    PeerIdentity, SmContext, SmError, StateMachine,
};
use crate::discovery::Version;
use crate::{dbg, discovery, err, exchange, inf, wrn};
use ddm_api_types::db::RouterKind;
use ddm_protocol::v3::{
    MulticastPathVector, MulticastUpdate, TunnelUpdate, UnderlayUpdate, Update,
};
use libnet::get_ipaddr_info;
use slog::Logger;
use slog_error_chain::InlineErrorChain;
use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvError, RecvTimeoutError, TryRecvError};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

/// The per-interface event queue shared by `Init`, `Solicit` and `Exchange`.
///
/// Suppose that a new external peer B pulls prefix P from transit router T
/// before T processes the registration for B. Meanwhile, server S
/// withdraws P and announces Q in the same push. By the time T's
/// session with S expires, T has already applied the push to its RIB,
/// but the `Redistribute` event is still in `rx`.
///
/// ```text
/// rx (oldest first)                     during expiry
/// Advertise(S)                          defer
/// NewExternalPeer(B)                    register B
/// Redistribute(withdraw P, announce Q)  queue withdraw(P) for B
/// Shutdown                              defer
/// DrainComplete                         stop draining
/// Push from another interface           leave in rx
/// ```
///
/// T removes Q on expiry and queues its withdrawal after P's withdrawal.
/// If we processed `Advertise(S)` first, we could wait indefinitely for the
/// next exchange server to start before queuing either withdrawal.
///
/// We read `Advertise(S)` and `Shutdown` from `deferred` (in that order).
/// Sending them back via `tx` would put them behind newer queued events.
struct Events {
    rx: Receiver<Event>,
    deferred: VecDeque<Event>,
}

impl Events {
    fn recv(&mut self) -> Result<Event, RecvError> {
        match self.deferred.pop_front() {
            Some(event) => Ok(event),
            None => self.rx.recv(),
        }
    }

    fn recv_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<Event, RecvTimeoutError> {
        match self.deferred.pop_front() {
            Some(event) => Ok(event),
            None => self.rx.recv_timeout(timeout),
        }
    }

    fn try_recv(&mut self) -> Result<Event, TryRecvError> {
        match self.deferred.pop_front() {
            Some(event) => Ok(event),
            None => self.rx.try_recv(),
        }
    }
}

impl StateMachine {
    pub fn run(&mut self) -> Result<(), SmError> {
        let ctx = self.ctx.clone();
        let mut events = Events {
            rx: self.rx.take().unwrap(),
            deferred: VecDeque::new(),
        };
        let log = self.ctx.log.clone();
        spawn(move || {
            let mut state: Option<Box<dyn State>> =
                Some(Box::new(Init::new(ctx.clone(), log.clone())));
            while let Some(mut current) = state {
                state = current.run(&mut events);
            }
        });

        Ok(())
    }
}

trait State {
    fn run(&mut self, events: &mut Events) -> Option<Box<dyn State>>;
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
    fn run(&mut self, events: &mut Events) -> Option<Box<dyn State>> {
        self.ctx.iface.transition(FsmState::Init);
        loop {
            // Check for shutdown or new peers
            while let Ok(e) = events.try_recv() {
                match e {
                    Event::Admin(AdminEvent::Shutdown) => return None,
                    Event::Admin(AdminEvent::NewExternalPeer {
                        aobj_name,
                        tx,
                    }) => {
                        self.ctx.event_channels.insert(aobj_name, tx);
                    }
                    Event::Peer(PeerEvent::Push(update)) => {
                        self.ctx.queue_push(update);
                    }
                    // Queue origin changes for the next entry into Exchange.
                    // The peer may still hold our routes from a session it
                    // hasn't noticed is gone, and pulls only add routes, so a
                    // dropped withdraw would leave it with a stale route.
                    Event::Admin(AdminEvent::Announce(set)) => {
                        let update = set.into_announcement(&self.ctx.router_id);
                        self.ctx.pending_update.merge(update);
                    }
                    Event::Admin(AdminEvent::Withdraw(set)) => {
                        let update = set.into_withdrawal(&self.ctx.router_id);
                        self.ctx.pending_update.merge(update);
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
            return Some(Box::new(Solicit::new(
                self.ctx.clone(),
                self.log.clone(),
            )));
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
    fn run(&mut self, events: &mut Events) -> Option<Box<dyn State>> {
        self.ctx.iface.transition(FsmState::Solicit);
        loop {
            let e = match events.recv() {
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
                    return Some(Box::new(Exchange::new(
                        self.ctx.clone(),
                        peer,
                        self.log.clone(),
                    )));
                }
                Event::Discovery(DiscoveryEvent::Expire) => {}
                Event::DrainComplete => {}
                Event::Discovery(DiscoveryEvent::SolicitFail) => {
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "exiting solicit state due to failed solicit",
                    );
                    return Some(Box::new(Init::new(
                        self.ctx.clone(),
                        self.log.clone(),
                    )));
                }
                Event::Admin(AdminEvent::NewExternalPeer { aobj_name, tx }) => {
                    self.ctx.event_channels.insert(aobj_name, tx);
                }
                Event::Admin(AdminEvent::Shutdown) => {
                    if let Some(x) = self.ctx.discovery_stop.as_mut() {
                        x.store(true, Ordering::Relaxed);
                    }
                    return None;
                }
                // Queue origin changes for the next entry into Exchange. The
                // peer may still hold our routes from a session it hasn't
                // noticed is gone, and pulls only add routes, so a dropped
                // withdraw would leave it with a stale route.
                Event::Admin(AdminEvent::Announce(set)) => {
                    let update = set.into_announcement(&self.ctx.router_id);
                    self.ctx.pending_update.merge(update);
                }
                Event::Admin(AdminEvent::Withdraw(set)) => {
                    let update = set.into_withdrawal(&self.ctx.router_id);
                    self.ctx.pending_update.merge(update);
                }
                Event::Admin(e) => {
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "admin event in solicit state: {:?}",
                        e
                    );
                }
                Event::Peer(PeerEvent::Push(update)) => {
                    self.ctx.queue_push(update);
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

    fn refresh_push(&self, push: MulticastUpdate) -> MulticastUpdate {
        if push.is_empty() {
            return push;
        }

        let dsts = push
            .announce
            .iter()
            .chain(&push.withdraw)
            .map(|pv| &pv.destination);

        let elem = self.ctx.mcast_path_element();
        let paths = if elem.is_some() {
            self.ctx.db.snapshot_mcast_paths(
                dsts,
                self.peer.mcast_peer(&self.ctx.config.if_name),
            )
        } else {
            self.ctx.db.snapshot_local_mcast_paths(dsts)
        };

        crate::exchange::refresh_multicast_update(push, &paths, elem)
    }

    fn log_failed_push(
        &self,
        res: Result<(), exchange::ExchangeError>,
        what: &str,
    ) -> Result<(), exchange::ExchangeError> {
        res.inspect_err(|e| {
            err!(
                self.log,
                self.ctx.config.if_name,
                "expiring peer {} due to failed {what}: {}",
                self.peer,
                InlineErrorChain::new(e),
            )
        })
    }

    fn push_multicast(
        &self,
        push: MulticastUpdate,
    ) -> Result<(), exchange::ExchangeError> {
        if self.peer.version < Version::V3 {
            return Ok(());
        }
        let push = self.refresh_push(push);
        if !push.is_empty() {
            inf!(
                self.log,
                self.ctx.config.if_name,
                "multicast push to {} ({} to announce, {} to withdraw)",
                self.peer,
                push.announce.len(),
                push.withdraw.len(),
            );
        }
        if !push.announce.is_empty() {
            let res = crate::exchange::announce_multicast(
                &self.ctx,
                self.ctx.config.clone(),
                push.announce,
                &self.peer,
                self.ctx.rt.clone(),
                self.log.clone(),
            );
            self.log_failed_push(res, "multicast announce")?;
        }
        if push.withdraw.is_empty() {
            return Ok(());
        }

        let res = crate::exchange::withdraw_multicast(
            &self.ctx,
            self.ctx.config.clone(),
            push.withdraw,
            &self.peer,
            self.ctx.rt.clone(),
            self.log.clone(),
        );
        self.log_failed_push(res, "multicast withdraw")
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
                self.peer.version,
            ) {
                Ok(_) => break,
                Err(e) => {
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "exchange server not started: {}",
                        InlineErrorChain::new(&e),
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
        events: &mut Events,
        exchange_thread: &tokio::task::JoinHandle<()>,
    ) {
        self.session.cancel();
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
                to_remove.into_iter().map(Into::into).collect(),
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

        self.ctx.drain_withdrawals(events);
        let update = Update {
            underlay,
            tunnel,
            multicast,
        };
        if !update.is_empty() {
            self.ctx.redistribute(update);
        }
    }

    fn send_pending(&mut self) -> Result<(), ()> {
        self.do_push(&self.ctx.pending_update)?;
        self.ctx.pending_update = Update::default();
        Ok(())
    }

    fn do_push(&self, update: &Update) -> Result<(), ()> {
        let Update {
            underlay,
            tunnel,
            multicast,
        } = update;
        if let Some(push) = underlay {
            if !push.announce.is_empty()
                && let Err(e) = crate::exchange::announce_underlay(
                    &self.ctx,
                    self.ctx.config.clone(),
                    push.announce.clone(),
                    &self.peer,
                    self.ctx.rt.clone(),
                    self.log.clone(),
                )
            {
                err!(
                    self.log,
                    self.ctx.config.if_name,
                    "announce: {}",
                    InlineErrorChain::new(&e),
                );
                wrn!(
                    self.log,
                    self.ctx.config.if_name,
                    "expiring peer {} due to failed announce",
                    self.peer,
                );
                return Err(());
            }
            if !push.withdraw.is_empty()
                && let Err(e) = crate::exchange::withdraw_underlay(
                    &self.ctx,
                    self.ctx.config.clone(),
                    push.withdraw.clone(),
                    &self.peer,
                    self.ctx.rt.clone(),
                    self.log.clone(),
                )
            {
                err!(
                    self.log,
                    self.ctx.config.if_name,
                    "withdraw: {}",
                    InlineErrorChain::new(&e),
                );
                wrn!(
                    self.log,
                    self.ctx.config.if_name,
                    "expiring peer {} due to failed withdraw",
                    self.peer,
                );
                return Err(());
            }
        }
        if let Some(push) = tunnel {
            if !push.announce.is_empty()
                && let Err(e) = crate::exchange::announce_tunnel(
                    &self.ctx,
                    self.ctx.config.clone(),
                    push.announce.clone(),
                    &self.peer,
                    self.ctx.rt.clone(),
                    self.log.clone(),
                )
            {
                err!(
                    self.log,
                    self.ctx.config.if_name,
                    "announce tunnel: {}",
                    InlineErrorChain::new(&e),
                );
                wrn!(
                    self.log,
                    self.ctx.config.if_name,
                    "expiring peer {} due to failed tunnel announce",
                    self.peer,
                );
                return Err(());
            }
            if !push.withdraw.is_empty()
                && let Err(e) = crate::exchange::withdraw_tunnel(
                    &self.ctx,
                    self.ctx.config.clone(),
                    push.withdraw.clone(),
                    &self.peer,
                    self.ctx.rt.clone(),
                    self.log.clone(),
                )
            {
                err!(
                    self.log,
                    self.ctx.config.if_name,
                    "withdraw tunnel: {}",
                    InlineErrorChain::new(&e),
                );
                wrn!(
                    self.log,
                    self.ctx.config.if_name,
                    "expiring peer {} due to failed tunnel withdraw",
                    self.peer,
                );
                return Err(());
            }
        }
        if let Some(push) = multicast {
            self.push_multicast(push.clone()).map_err(|_| ())?;
        }
        Ok(())
    }
}

impl State for Exchange {
    fn run(&mut self, events: &mut Events) -> Option<Box<dyn State>> {
        self.ctx
            .iface
            .transition(FsmState::Exchange(self.peer.clone()));
        *self.ctx.iface.session() = Some(self.session.clone());
        self.ctx.register_external_peer();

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

        let mut last_attempted_pull: Option<Instant> = None;
        let mut pull_has_succeeded = false;
        let mut failed_initial_pulls = 0;

        loop {
            // Transition to slower interval after the first pull succeeds.
            let interval = if pull_has_succeeded {
                self.ctx.config.exchange_periodic_pull_interval
            } else {
                self.ctx.config.exchange_initial_pull_interval
            };

            if last_attempted_pull.is_none_or(|time| time.elapsed() > interval)
            {
                match crate::exchange::pull(
                    &self.ctx,
                    &self.peer,
                    &self.session,
                ) {
                    Ok(()) => {
                        pull_has_succeeded = true;
                    }
                    Err(e) if pull_has_succeeded => {
                        // Periodic pulls do not drop the FSM out of Exchange.
                        wrn!(
                            self.log,
                            self.ctx.config.if_name,
                            "exchange periodic pull error: {}",
                            InlineErrorChain::new(&e),
                        );
                    }
                    Err(e) => {
                        // The peer's exchange server may still be starting up:
                        // we limit the number of attempts because we hold
                        // pushes until a scheduled pull succeeds.
                        failed_initial_pulls += 1;
                        wrn!(
                            self.log,
                            self.ctx.config.if_name,
                            "exchange initial pull error ({}/{}): {}",
                            failed_initial_pulls,
                            self.ctx.config.exchange_initial_pull_attempts,
                            InlineErrorChain::new(&e),
                        );
                        if failed_initial_pulls
                            >= self.ctx.config.exchange_initial_pull_attempts
                        {
                            wrn!(
                                self.log,
                                self.ctx.config.if_name,
                                "expiring peer {} due to failed initial pulls",
                                self.peer,
                            );
                            break;
                        }
                    }
                }
                last_attempted_pull = Some(Instant::now());
            }

            // A push could fail and send us back to Solicit if the peer
            // has yet to start its exchange server. After the first
            // scheduled pull succeeds, we send pending updates before
            // reading the next event.
            if pull_has_succeeded && self.send_pending().is_err() {
                break;
            }

            let e = match events
                .recv_timeout(self.ctx.config.exchange_event_timeout)
            {
                Ok(event) => event,
                Err(RecvTimeoutError::Disconnected) => {
                    // This should never happen. `self.ctx` owns a Sender copy.
                    err!(
                        self.log,
                        self.ctx.config.if_name,
                        "BUG! FSM event queue disconnected"
                    );
                    unreachable!(
                        "All FSM event senders for {} were dropped",
                        self.ctx.config.if_name
                    );
                }
                Err(RecvTimeoutError::Timeout) => continue,
            };

            match e {
                Event::Admin(AdminEvent::Announce(set)) => {
                    let update = set.into_announcement(&self.ctx.router_id);
                    self.ctx.pending_update.merge(update);
                }
                Event::Admin(AdminEvent::Withdraw(set)) => {
                    let update = set.into_withdrawal(&self.ctx.router_id);
                    self.ctx.pending_update.merge(update);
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
                    break;
                }
                Event::Admin(AdminEvent::Sync) => {
                    // If `ddmadm sync` succeeds between attempts at the
                    // initial pull, we apply the response and keep pending
                    // pushes queued until a scheduled pull succeeds.
                    //
                    // The retry count and schedule remain unchanged for
                    // this sync.
                    if let Err(e) =
                        exchange::pull(&self.ctx, &self.peer, &self.session)
                    {
                        err!(
                            self.log,
                            self.ctx.config.if_name,
                            "exchange pull: {}",
                            InlineErrorChain::new(&e),
                        );
                    }
                }
                Event::Admin(AdminEvent::NewExternalPeer { aobj_name, tx }) => {
                    // Each state machine in Exchange sends the new peer the
                    // underlay routes it learned from its own peer. We queue
                    // the push and register the new peer in the same event
                    // handler to ensure that the next redistribution
                    // includes it.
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
                    self.expire_peer(events, &exchange_thread);
                    return None;
                }
                Event::Peer(PeerEvent::Push(update)) => {
                    self.ctx.queue_push(update);
                }
                Event::Peer(PeerEvent::Redistribute(update)) => {
                    self.ctx.redistribute(*update);
                }
                Event::Discovery(DiscoveryEvent::SolicitFail) => {
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "expiring peer {} due to failed solicit",
                        self.peer,
                    );
                    self.expire_peer(events, &exchange_thread);
                    return Some(Box::new(Init::new(
                        self.ctx.clone(),
                        self.log.clone(),
                    )));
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
                    break;
                }
                Event::Discovery(DiscoveryEvent::Expire) => {
                    // Our peer has expired. Return to Solicit.
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "peer {} expired by discovery subsystem",
                        self.peer,
                    );
                    break;
                }
                Event::DrainComplete => {}
            }
        }
        self.expire_peer(events, &exchange_thread);
        Some(Box::new(Solicit::new(self.ctx.clone(), self.log.clone())))
    }
}

impl SmContext {
    fn queue_push(&mut self, update: Arc<Update>) {
        let mut update = Arc::unwrap_or_clone(update);
        // NOTE: tunnel routes do not go through redistribution currently.
        update.tunnel = None;
        self.pending_update.merge(update);
    }

    fn register_external_peer(&mut self) {
        if !self.first_run || !self.iface.snapshot().external {
            return;
        }
        self.first_run = false;
        super::send(
            Event::Admin(AdminEvent::NewExternalPeer {
                aobj_name: self.config.aobj_name.clone(),
                tx: self.tx.clone(),
            }),
            &mut self.event_channels,
        );
    }

    pub(crate) fn queue_redistribution(&self, update: Update) {
        if update.is_empty() {
            return;
        }
        let event = PeerEvent::Redistribute(Box::new(update));
        if let Err(e) = self.tx.send(event.into()) {
            wrn!(
                self.log,
                self.config.if_name,
                "failed to send update to SM: {e:?}"
            );
        }
    }

    /// Read the events ahead of `DrainComplete` in `rx` without blocking.
    /// We register new external peers, forward the withdrawals from each
    /// `Redistribute` and move the other events to `deferred` in the order
    /// they arrived (see `Events`).
    ///
    /// In `expire_peer`, `drain_updates` waits for any update in progress
    /// before we queue `DrainComplete`. Each state machine drains sessions
    /// sequentially, and `rx` contains one `DrainComplete` during this drain.
    /// Its position in `rx` is considered the high watermark, even if pushes
    /// from other interfaces keep `rx` nonempty.
    fn drain_withdrawals(&mut self, events: &mut Events) {
        self.tx
            .send(Event::DrainComplete)
            .expect("the state machine holds the receiver");
        for event in events.rx.try_iter() {
            match event {
                Event::DrainComplete => break,
                Event::Admin(AdminEvent::NewExternalPeer { aobj_name, tx }) => {
                    self.event_channels.insert(aobj_name, tx);
                }
                Event::Peer(PeerEvent::Redistribute(update)) => {
                    let withdrawals = update.withdrawals_only();
                    if !withdrawals.is_empty() {
                        self.redistribute(withdrawals);
                    }
                }
                other => events.deferred.push_back(other),
            }
        }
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

#[cfg(test)]
mod tests {
    use std::collections::{HashSet, VecDeque};
    use std::net::Ipv6Addr;
    use std::sync::Arc;
    use std::sync::mpsc::{TryRecvError, channel};
    use std::time::Duration;

    use ddm_api_types::db::{MulticastRoute, RouterKind};
    use ddm_api_types::net::{
        ExternalMulticastIp, MulticastDestination, MulticastRouteKey,
        UnderlayMulticastIpv6,
    };
    use ddm_protocol::v3::{
        MulticastPathVector, MulticastUpdate, PathVector, UnderlayUpdate,
    };
    use slog::{Discard, Logger, o};
    use tokio::runtime::Runtime;

    use super::{Events, Exchange};
    use crate::db::{MulticastPeer, Route};
    use crate::defaults::{
        EXCHANGE_EVENT_TIMEOUT, EXCHANGE_INITIAL_PULL_ATTEMPTS,
        EXCHANGE_INITIAL_PULL_INTERVAL, EXCHANGE_PERIODIC_PULL_INTERVAL,
    };
    use crate::discovery::Version;
    use crate::sm::{
        AdminEvent, Config, DiscoveryEvent, Event, Interface, InterfaceState,
        PeerEvent, PeerIdentity, SmContext,
    };

    fn transit_exchange(rt: &Runtime) -> (Exchange, Events) {
        let log = Logger::root(Discard, o!());
        let (tx, rx) = channel();
        let ctx = SmContext {
            config: Config {
                if_index: 1,
                if_name: "test0".into(),
                aobj_name: "test0/v6".into(),
                addr: Ipv6Addr::LOCALHOST,
                solicit_interval: Duration::from_secs(1),
                discovery_read_timeout: Duration::from_secs(1),
                ip_addr_wait: Duration::from_secs(1),
                expire_threshold: Duration::from_secs(3),
                exchange_timeout: Duration::from_secs(5),
                exchange_initial_pull_interval: EXCHANGE_INITIAL_PULL_INTERVAL,
                exchange_initial_pull_attempts: EXCHANGE_INITIAL_PULL_ATTEMPTS,
                exchange_periodic_pull_interval:
                    EXCHANGE_PERIODIC_PULL_INTERVAL,
                exchange_event_timeout: EXCHANGE_EVENT_TIMEOUT,
                kind: RouterKind::Transit,
                exchange_port: 0,
                rack_id: None,
                sled_id: None,
            },
            db: Default::default(),
            tx,
            event_channels: Default::default(),
            rt: Arc::new(rt.handle().clone()),
            router_id: "T".into(),
            iface: Interface::new(Default::default()),
            stats: Arc::default(),
            log: log.clone(),
            discovery_stop: None,
            first_run: false,
            pending_update: Default::default(),
        };
        let peer = PeerIdentity {
            addr: "fe80::2".parse().unwrap(),
            hostname: "S".into(),
            kind: RouterKind::Server,
            version: Version::V3,
        };
        let exchange = Exchange::new(ctx, peer, log);
        *exchange.ctx.iface.session() = Some(exchange.session.clone());
        let events = Events {
            rx,
            deferred: VecDeque::new(),
        };
        (exchange, events)
    }

    fn multicast_vector(group: &str, underlay: &str) -> MulticastPathVector {
        MulticastPathVector {
            destination: MulticastDestination {
                key: MulticastRouteKey::any_source(
                    ExternalMulticastIp::new(group.parse().unwrap()).unwrap(),
                )
                .unwrap(),
                underlay_group: UnderlayMulticastIpv6::new(
                    underlay.parse().unwrap(),
                )
                .unwrap(),
            },
            path: Vec::new(),
        }
    }

    #[test]
    fn expiry_drain_stops_at_marker() {
        let rt = Runtime::new().unwrap();
        let (mut exchange, mut events) = transit_exchange(&rt);
        let ctx = &mut exchange.ctx;
        ctx.event_channels
            .insert("loopback/v6".into(), ctx.tx.clone());
        let withdrawal =
            UnderlayUpdate::withdraw(HashSet::from([PathVector {
                destination: "fd00:1::/64".parse().unwrap(),
                path: vec!["S".into()],
            }]));
        ctx.tx.send(AdminEvent::Shutdown.into()).unwrap();
        ctx.queue_redistribution(withdrawal.into());

        let server = rt.spawn(async {});
        exchange.expire_peer(&mut events, &server);

        assert!(matches!(
            events.try_recv(),
            Ok(Event::Admin(AdminEvent::Shutdown))
        ));
        assert!(matches!(
            events.rx.try_recv(),
            Ok(Event::Peer(PeerEvent::Push(_)))
        ));
        assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn expiry_forwards_multicast_withdrawals() {
        let rt = Runtime::new().unwrap();
        let (mut exchange, mut events) = transit_exchange(&rt);
        let ctx = &exchange.ctx;
        let queued = multicast_vector("ff0e::1", "ff04::1");
        let rem = multicast_vector("ff0e::2", "ff04::2");
        let route = |vector: &MulticastPathVector| MulticastRoute {
            destination: vector.destination,
            nexthop: exchange.peer.addr,
            ifname: ctx.config.if_name.clone(),
            path: Vec::new(),
        };
        ctx.db.update_imported_mcast(
            &HashSet::from([route(&queued)]),
            &HashSet::new(),
        );
        ctx.tx.send(AdminEvent::Shutdown.into()).unwrap();
        let (tx, sibling) = channel();
        let mut external = ctx.clone();
        external.tx = tx;
        external.iface = Interface::new(InterfaceState::external());
        external.config.aobj_name = "external/v6".into();
        external.config.if_name = "external".into();
        external.first_run = true;
        external
            .event_channels
            .insert(ctx.config.aobj_name.clone(), ctx.tx.clone());
        external.register_external_peer();

        let peer = MulticastPeer {
            router_id: "B",
            nexthop: "fe80::b".parse().unwrap(),
            ifname: &external.config.if_name,
        };
        let paths = external.db.snapshot_all_mcast_paths(peer);
        assert!(paths.contains_key(&queued.destination));

        ctx.db.update_imported_mcast(
            &HashSet::from([route(&rem)]),
            &HashSet::from([route(&queued)]),
        );
        let update = MulticastUpdate {
            announce: HashSet::from([rem.clone()]),
            withdraw: HashSet::from([queued.clone()]),
        };
        ctx.queue_redistribution(update.into());
        let server = rt.spawn(async {});
        exchange.expire_peer(&mut events, &server);

        for vector in [queued, rem] {
            let Event::Peer(PeerEvent::Push(update)) =
                sibling.try_recv().unwrap()
            else {
                panic!("expected a push to the external peer");
            };
            let multicast = update.multicast.as_ref().unwrap();
            assert!(multicast.announce.is_empty());
            assert_eq!(multicast.withdraw, HashSet::from([vector]));
        }
        assert!(matches!(sibling.try_recv(), Err(TryRecvError::Empty)));
        assert!(matches!(
            events.try_recv().unwrap(),
            Event::Admin(AdminEvent::Shutdown)
        ));
    }

    #[test]
    fn expiry_forwards_withdrawals_before_reconnect() {
        let rt = Runtime::new().unwrap();
        let (mut exchange, mut events) = transit_exchange(&rt);
        let peer = exchange.peer.clone();
        let ctx = &exchange.ctx;
        let queued = "fd00:1::/64".parse().unwrap();
        let rem = "fd00:2::/64".parse().unwrap();
        ctx.db.import(&HashSet::from([Route {
            destination: rem,
            nexthop: peer.addr,
            ifname: ctx.config.if_name.clone(),
            path: vec!["S".into()],
        }]));

        ctx.tx
            .send(DiscoveryEvent::Advertise(peer.clone()).into())
            .unwrap();
        let (tx, sibling) = channel();
        let registration = AdminEvent::NewExternalPeer {
            aobj_name: "external/v6".into(),
            tx,
        };
        ctx.tx.send(registration.into()).unwrap();
        let path = |destination| PathVector {
            destination,
            path: vec!["S".into()],
        };
        let update = UnderlayUpdate {
            announce: HashSet::from([path(rem)]),
            withdraw: HashSet::from([path(queued)]),
        };
        ctx.queue_redistribution(update.into());
        ctx.tx.send(AdminEvent::Shutdown.into()).unwrap();

        let server = rt.spawn(async {});
        exchange.expire_peer(&mut events, &server);

        for dst in [queued, rem] {
            let Event::Peer(PeerEvent::Push(update)) =
                sibling.try_recv().unwrap()
            else {
                panic!("expected a push to the external peer");
            };
            let underlay = update.underlay.as_ref().unwrap();
            assert!(underlay.announce.is_empty());
            assert_eq!(
                underlay.withdraw,
                HashSet::from([PathVector {
                    destination: dst,
                    path: vec!["S".into(), "T".into()],
                }]),
            );
        }
        assert!(matches!(sibling.try_recv(), Err(TryRecvError::Empty)));
        assert!(matches!(
            events.try_recv().unwrap(),
            Event::Discovery(DiscoveryEvent::Advertise(p)) if p == peer
        ));
        assert!(matches!(
            events.try_recv().unwrap(),
            Event::Admin(AdminEvent::Shutdown)
        ));
    }
}
