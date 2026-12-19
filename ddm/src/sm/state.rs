// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Routing state machine implementation. The `Init` -> `Solicit` ->
//! `Exchange` lifecycle maintains the desired routes in the [`crate::db`],
//! which the reconcilers converge the dataplane onto, and reads interface
//! addressing through `libnet`. This module is illumos-only.

use super::{
    AdminEvent, DiscoveryEvent, Event, FsmState, PeerEvent, PeerIdentity,
    SmContext, SmError, StateMachine,
};
use crate::exchange::ExchangeError;
use crate::{dbg, discovery, err, exchange, inf, wrn};
use ddm_api_types::db::RouterKind;
use ddm_protocol::v3::{PathVector, TunnelUpdate, UnderlayUpdate, Update};
use libnet::get_ipaddr_info;
use slog::Logger;
use slog_error_chain::InlineErrorChain;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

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
                    Event::Peer(PeerEvent::Push(mut update)) => {
                        // NOTE: tunnel routes do not go through
                        // redistribution currently.
                        update.tunnel = None;
                        self.ctx.pending_update.merge(update);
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
                Event::Peer(PeerEvent::Push(mut update)) => {
                    // NOTE: tunnel routes do not go through redistribution
                    // currently.
                    update.tunnel = None;
                    self.ctx.pending_update.merge(update);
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
    ctx: SmContext,
    log: Logger,
}

impl Exchange {
    fn new(ctx: SmContext, peer: PeerIdentity, log: Logger) -> Self {
        Self { ctx, peer, log }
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
                &self.ctx.rt,
            ) {
                Ok(_)
                | Err(
                    ExchangeError::Http(_)
                    | ExchangeError::SerdeJson(_)
                    | ExchangeError::PullBodyIdleTimeout(_)
                    | ExchangeError::PullTotalTimeout(_)
                    | ExchangeError::PullBodyTooLarge { .. },
                ) => break,
                Err(
                    e @ (ExchangeError::Io(_)
                    | ExchangeError::Hyper(_)
                    | ExchangeError::HyperClient(_)
                    | ExchangeError::Timeout(_)
                    | ExchangeError::PullHeaderTimeout(_)),
                ) => {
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

    fn expire_peer(&mut self, exchange_thread: &tokio::task::JoinHandle<()>) {
        // Stop other threads that may update the rib after we clear for expiry.
        exchange_thread.abort();

        let (mut to_remove, to_remove_tnl) =
            self.ctx.db.remove_nexthop_routes(self.peer.addr);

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

        let push = Update { underlay, tunnel };
        super::send(
            Event::Peer(PeerEvent::Push(push.clone())),
            &mut self.ctx.event_channels,
        );
    }

    fn send_pending(&mut self) -> Result<(), ()> {
        self.do_push(&self.ctx.pending_update)?;
        self.ctx.pending_update = Update::default();
        Ok(())
    }

    fn do_push(&self, update: &Update) -> Result<(), ()> {
        let Update { underlay, tunnel } = update;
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
        Ok(())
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

        let exchange_thread = loop {
            match exchange::handler(
                self.ctx.clone(),
                self.ctx.config.addr,
                self.peer.clone(),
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
                    self.ctx.rt.clone(),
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
                        // Until a pull succeeds, we have no evidence that
                        // the peer's Exchange Server is running, and we hold
                        // all updates for it. Give up after a few attempts
                        // rather than wait in Exchange indefinitely.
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
                            self.expire_peer(&exchange_thread);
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
                last_attempted_pull = Some(Instant::now());
            }

            // Defer transmission of pending update until after a Pull has
            // succeeded. This gives the peer time to start their Exchange
            // Server before we emit a Push that could fail and kick us back
            // into Solicit. After a pull has succeeded, all sent Updates
            // come from here prior to reading the FSM event queue.
            if pull_has_succeeded && self.send_pending().is_err() {
                self.expire_peer(&exchange_thread);
                return (
                    Some(Box::new(Solicit::new(
                        self.ctx.clone(),
                        self.log.clone(),
                    ))),
                    event,
                );
            };

            let e = match event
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
                    self.expire_peer(&exchange_thread);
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
                    if let Err(e) =
                        crate::exchange::pull(&self.ctx, &self.peer, rt)
                    {
                        err!(
                            self.log,
                            self.ctx.config.if_name,
                            "exchange pull: {}",
                            InlineErrorChain::new(&e),
                        );
                    }

                    // Admin syncs trigger a pull, but they don't interact
                    // with the state related to periodic syncs
                    // i.e.
                    // Don't poke `pull_has_succeeded` or `last_attempted_pull`.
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
                        .send(Event::Peer(PeerEvent::Push(Update {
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
                        })))
                        .is_ok()
                    {
                        self.ctx.event_channels.insert(aobj_name, tx);
                    }
                }
                Event::Admin(AdminEvent::Shutdown) => {
                    if let Some(x) = self.ctx.discovery_stop.as_mut() {
                        x.store(true, Ordering::Relaxed);
                    }
                    self.expire_peer(&exchange_thread);
                    return (None, event);
                }
                Event::Peer(PeerEvent::Push(mut update)) => {
                    inf!(
                        self.log,
                        self.ctx.config.if_name,
                        "push to {}: {:#?}",
                        self.peer,
                        update,
                    );

                    // XXX(MR): this must be updated to include tunnel routes.
                    update.tunnel = None;

                    self.ctx.pending_update.merge(update);
                }
                Event::Peer(PeerEvent::Redistribute(mut update)) => {
                    dbg!(
                        self.log,
                        self.ctx.config.if_name,
                        "redistributing update to {} peers",
                        self.ctx.event_channels.len()
                    );
                    update.underlay = update.underlay.map(|u| {
                        let sans_loops = u.break_loops(&self.ctx.router_id);

                        let announce_loop =
                            u.announce.difference(&sans_loops.announce);
                        let withdraw_loop =
                            u.withdraw.difference(&sans_loops.withdraw);

                        for x in announce_loop {
                            wrn!(
                                self.log,
                                self.ctx.config.if_name,
                                "loop detected: dropping announcement: {:?}",
                                x,
                            )
                        }
                        for x in withdraw_loop {
                            wrn!(
                                self.log,
                                self.ctx.config.if_name,
                                "loop detected: dropping withdraw {:?}",
                                x,
                            )
                        }

                        sans_loops.with_path_element(self.ctx.router_id.clone())
                    });
                    super::send(
                        Event::Peer(PeerEvent::Push(update)),
                        &mut self.ctx.event_channels,
                    );
                }
                Event::Discovery(DiscoveryEvent::SolicitFail) => {
                    wrn!(
                        self.log,
                        self.ctx.config.if_name,
                        "expiring peer {} due to failed solicit",
                        self.peer,
                    );
                    self.expire_peer(&exchange_thread);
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
                    self.expire_peer(&exchange_thread);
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
                    self.expire_peer(&exchange_thread);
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
