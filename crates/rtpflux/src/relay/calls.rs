//! Creating, restoring, updating and deleting relay calls.

#[allow(clippy::wildcard_imports)]
use super::*;
use rtpflux_core::relay::Slot;

/// A side's RTP and RTCP sockets (none for a side never bound).
pub(super) type Pair = (Option<UdpSocket>, Option<UdpSocket>);

/// A pair taken: its port and its sockets.
type Taken = (u16, Pair);

/// The sockets a call binds: two per bound side.
fn sockets_of(bound: [bool; 2]) -> usize {
    bound.iter().filter(|&&b| b).count() * 2
}

impl Relay {
    pub(super) fn bind_pair(ip: IpAddr, port: u16) -> std::io::Result<(UdpSocket, UdpSocket)> {
        let rtp = UdpSocket::bind((ip, port))?;
        let rtcp = UdpSocket::bind((ip, port + 1))?;
        rtp.set_nonblocking(true)?;
        rtcp.set_nonblocking(true)?;
        Ok((rtp, rtcp))
    }

    /// Bind a pair, or (`bind` false) none: the side is never advertised,
    /// so nothing can reach its ports.
    fn bind_pair_if(ip: IpAddr, port: u16, bind: bool) -> Result<Pair, RelayError> {
        if !bind {
            return Ok((None, None));
        }
        let (rtp, rtcp) = Self::bind_pair(ip, port).map_err(RelayError::from_bind)?;
        Ok((Some(rtp), Some(rtcp)))
    }

    /// Allocate a pair in `shard` and bind it (unless `bind` is false),
    /// skipping ports something else holds.
    pub(super) fn take_pair(
        &mut self,
        shard: usize,
        ip: IpAddr,
        bind: bool,
    ) -> Result<(u16, Pair), RelayError> {
        for _ in 0..16 {
            let port = self.shards[shard]
                .alloc
                .alloc()
                .ok_or(RelayError::PortsExhausted)?;
            match Self::bind_pair_if(ip, port, bind) {
                Ok(pair) => return Ok((port, pair)),
                Err(RelayError::Io(e)) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    log::warn!("port {port} on {ip} is in use outside rtpflux; skipping it");
                    // Keep it marked as allocated so it is not retried.
                }
                Err(e) => {
                    self.shards[shard].alloc.free(port);
                    return Err(e);
                }
            }
        }
        Err(RelayError::PortsExhausted)
    }

    /// Room in the socket budget for `n` more sockets.
    fn sockets_fit(&self, n: usize) -> Result<(), RelayError> {
        match self.counts.socket_budget {
            Some(budget) if self.counts.sockets + n > budget => {
                Err(RelayError::DescriptorsExhausted)
            }
            _ => Ok(()),
        }
    }

    /// Create a call between sides `a` and `b`.
    ///
    /// # Errors
    ///
    /// [`RelayError`] when an interface is unknown, ports are exhausted,
    /// sockets cannot be bound or the worker is saturated.
    pub fn create_call(&mut self, a: Side, b: Side) -> Result<CallPorts, RelayError> {
        self.create_call_near(a, b, None)
    }

    /// Create a call on the same worker as call `near`, or on the next
    /// worker: [`Relay::create_call_bound`] with both sides bound.
    ///
    /// # Errors
    ///
    /// As [`Relay::create_call`].
    pub fn create_call_near(
        &mut self,
        a: Side,
        b: Side,
        near: Option<CallId>,
    ) -> Result<CallPorts, RelayError> {
        self.create_call_bound(a, b, near, [true, true])
    }

    /// Create a call on the same worker as call `near` (the members of a
    /// BUNDLE group must share one), or on the next worker. A side whose
    /// `bound` is false gets its ports but no sockets: one that is never
    /// advertised (a native endpoint's hidden side), so it saves two file
    /// descriptors; nothing reaches it and what is sent to it is dropped.
    ///
    /// # Errors
    ///
    /// As [`Relay::create_call`], and
    /// [`RelayError::DescriptorsExhausted`] past the socket budget.
    pub fn create_call_bound(
        &mut self,
        a: Side,
        b: Side,
        near: Option<CallId>,
        bound: [bool; 2],
    ) -> Result<CallPorts, RelayError> {
        self.reap();
        self.sockets_fit(sockets_of(bound))?;
        let ia = self
            .interfaces
            .get(a.interface.get())
            .ok_or(RelayError::UnknownInterface(a.interface))?
            .clone();
        let ib = self
            .interfaces
            .get(b.interface.get())
            .ok_or(RelayError::UnknownInterface(b.interface))?
            .clone();
        // A BUNDLE member goes on its group's worker; anything else on the
        // next worker in turn, or, when that one is out of ports, the
        // first after it that has some.
        let candidates: Vec<usize> = if let Some(c) = near.and_then(|id| self.calls.get(&id)) {
            vec![c.shard]
        } else {
            let first = self.next_shard;
            self.next_shard = (self.next_shard + 1) % self.shards.len();
            (0..self.shards.len())
                .map(|k| (first + k) % self.shards.len())
                .collect()
        };
        let mut last = RelayError::PortsExhausted;
        for shard in candidates {
            match self.take_pairs(shard, (ia.address, ib.address), bound) {
                Ok(((pa, a_pair), (pb, b_pair))) => {
                    return self.install(shard, (&a, pa, a_pair), (&b, pb, b_pair));
                }
                Err(RelayError::PortsExhausted) => last = RelayError::PortsExhausted,
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }

    /// Two pairs in `shard` (side A's on `ip_a`, side B's on `ip_b`), or
    /// neither.
    fn take_pairs(
        &mut self,
        shard: usize,
        (ip_a, ip_b): (IpAddr, IpAddr),
        [bind_a, bind_b]: [bool; 2],
    ) -> Result<(Taken, Taken), RelayError> {
        let a = self.take_pair(shard, ip_a, bind_a)?;
        match self.take_pair(shard, ip_b, bind_b) {
            Ok(b) => Ok((a, b)),
            Err(e) => {
                self.shards[shard].alloc.free(a.0);
                Err(e)
            }
        }
    }

    /// Recreate a call on its old ports `port_a` and `port_b` (restoring
    /// state after a restart).
    ///
    /// # Errors
    ///
    /// [`RelayError::PortsExhausted`] when the ports are outside the range,
    /// in different shards or taken; otherwise as [`Relay::create_call`].
    pub fn restore_call(
        &mut self,
        a: Side,
        b: Side,
        port_a: u16,
        port_b: u16,
    ) -> Result<CallPorts, RelayError> {
        self.restore_call_bound(a, b, (port_a, port_b), [true, true])
    }

    /// [`Relay::restore_call`], with `bound` as in
    /// [`Relay::create_call_bound`].
    ///
    /// # Errors
    ///
    /// As [`Relay::restore_call`], and
    /// [`RelayError::DescriptorsExhausted`] past the socket budget.
    pub fn restore_call_bound(
        &mut self,
        a: Side,
        b: Side,
        (port_a, port_b): (u16, u16),
        [bind_a, bind_b]: [bool; 2],
    ) -> Result<CallPorts, RelayError> {
        self.reap();
        self.sockets_fit(sockets_of([bind_a, bind_b]))?;
        let ia = self
            .interfaces
            .get(a.interface.get())
            .ok_or(RelayError::UnknownInterface(a.interface))?
            .clone();
        let ib = self
            .interfaces
            .get(b.interface.get())
            .ok_or(RelayError::UnknownInterface(b.interface))?
            .clone();
        let shard = self
            .shards
            .iter()
            .position(|s| s.alloc.contains(port_a) && s.alloc.contains(port_b))
            .ok_or(RelayError::PortsExhausted)?;
        if !self.shards[shard].alloc.take(port_a) {
            return Err(RelayError::PortsExhausted);
        }
        if !self.shards[shard].alloc.take(port_b) {
            self.shards[shard].alloc.free(port_a);
            return Err(RelayError::PortsExhausted);
        }
        let bound = Self::bind_pair_if(ia.address, port_a, bind_a)
            .and_then(|x| Self::bind_pair_if(ib.address, port_b, bind_b).map(|y| (x, y)));
        match bound {
            Ok((a_pair, b_pair)) => self.install(shard, (&a, port_a, a_pair), (&b, port_b, b_pair)),
            Err(e) => {
                self.shards[shard].alloc.free(port_a);
                self.shards[shard].alloc.free(port_b);
                Err(e)
            }
        }
    }

    /// Hand a call with bound sockets to its worker.
    pub(super) fn install(
        &mut self,
        shard: usize,
        (a, pa, (a_rtp, a_rtcp)): (&Side, u16, Pair),
        (b, pb, (b_rtp, b_rtcp)): (&Side, u16, Pair),
    ) -> Result<CallPorts, RelayError> {
        let sockets = [&a_rtp, &a_rtcp, &b_rtp, &b_rtcp]
            .iter()
            .filter(|s| s.is_some())
            .count();
        let (a, b) = (*a, *b);
        let advertised = |s: &Side| self.interfaces[s.interface.get()].advertised();
        let (adv_a, adv_b) = (advertised(&a), advertised(&b));
        let first = self.shards[shard].first_port;
        let slot = |port: u16| Slot::new(u32::from(port - first));
        let rtcp_of = |s: &Side| {
            s.rtcp.or_else(|| {
                s.rtp
                    .map(|r| SocketAddr::new(r.ip(), r.port().wrapping_add(1)))
            })
        };
        let id = self.next_id;
        self.next_id = id.next();
        // Ports are given again after a restart only: `kept` is empty but then.
        let mut kept = |port: u16| self.kept.remove(&port).map(Box::new);
        // Legs: what arrives from A on A's sockets goes to B, and vice versa.
        let legs = [
            LegInit {
                slot: slot(pa),
                socket: a_rtp,
                latch: latch_of(&a, a.rtp),
                partner: slot(pb),
                media: Media::of(&a),
                kept: kept(pa),
            },
            LegInit {
                slot: slot(pa).rtcp(),
                socket: a_rtcp,
                latch: latch_of(&a, rtcp_of(&a)),
                partner: slot(pb).rtcp(),
                media: Media::of(&a),
                kept: kept(pa.wrapping_add(1)),
            },
            LegInit {
                slot: slot(pb),
                socket: b_rtp,
                latch: latch_of(&b, b.rtp),
                partner: slot(pa),
                media: Media::of(&b),
                kept: kept(pb),
            },
            LegInit {
                slot: slot(pb).rtcp(),
                socket: b_rtcp,
                latch: latch_of(&b, rtcp_of(&b)),
                partner: slot(pa).rtcp(),
                media: Media::of(&b),
                kept: kept(pb.wrapping_add(1)),
            },
        ];
        let cmd = Command::AddCall {
            call: id,
            legs: Box::new(legs),
            timeout_ms: self.timeout_ms,
        };
        let s = &self.shards[shard];
        if let Err(e) = s.commands.try_send(cmd) {
            let alloc = &mut self.shards[shard].alloc;
            alloc.free(pa);
            alloc.free(pb);
            return Err(e.into());
        }
        self.calls.insert(
            id,
            CallEntry {
                shard,
                port_a: pa,
                port_b: pb,
                sockets,
                ending: false,
            },
        );
        self.counts.sockets += sockets;
        // The worker has the call: a failed wake-up only delays it (the
        // worker looks at its queue every 100 ms anyway).
        if let Err(e) = s.wake.write(1) {
            log::warn!("waking media worker {shard}: {e}");
        }
        Ok(CallPorts {
            id,
            a: SocketAddr::new(adv_a, pa),
            b: SocketAddr::new(adv_b, pb),
        })
    }

    /// Set new peer addresses and SRTP keys for side A or B of a call (an
    /// SDP answer or a re-offer); unchanged keys keep their SRTP state.
    /// Returns `false` for an unknown or ending call.
    ///
    /// # Errors
    ///
    /// [`RelayError::Busy`] when the worker's queue is full,
    /// [`RelayError::WorkerGone`] when the worker has stopped.
    pub fn update_side(
        &mut self,
        id: CallId,
        leg: CallLeg,
        side: &Side,
    ) -> Result<bool, RelayError> {
        self.reap();
        let Some(c) = self.calls.get(&id).filter(|c| !c.ending) else {
            return Ok(false);
        };
        let rtcp = side.rtcp.or_else(|| {
            side.rtp
                .map(|r| SocketAddr::new(r.ip(), r.port().wrapping_add(1)))
        });
        let cmd = Command::UpdatePeer {
            call: id,
            leg,
            latches: Box::new([latch_of(side, side.rtp), latch_of(side, rtcp)]),
            media: Box::new(Media::of(side)),
        };
        let s = &self.shards[c.shard];
        s.commands.try_send(cmd).map_err(RelayError::from)?;
        s.wake.write(1)?;
        Ok(true)
    }

    /// `connect`: join leg `x.1` of call `x.0` with leg `y.1` of call
    /// `y.0` (calls on one worker or on two); each call's other party is
    /// detached. Returns `false` when either call is unknown or ending.
    ///
    /// # Errors
    ///
    /// [`RelayError`] when a worker cannot be told.
    pub fn connect(
        &mut self,
        x: (CallId, CallLeg),
        y: (CallId, CallLeg),
        transcode: [Option<super::Transcode>; 2],
    ) -> Result<bool, RelayError> {
        self.reap();
        let slot_of = |calls: &std::collections::HashMap<CallId, super::CallEntry>,
                       shards: &[super::Shard],
                       (id, leg): (CallId, CallLeg)| {
            let c = calls.get(&id).filter(|c| !c.ending)?;
            let port = if leg == CallLeg::B {
                c.port_b
            } else {
                c.port_a
            };
            Some((
                c.shard,
                Slot::new(u32::from(port - shards[c.shard].first_port)),
            ))
        };
        let (Some((wx, sx)), Some((wy, sy))) = (
            slot_of(&self.calls, &self.shards, x),
            slot_of(&self.calls, &self.shards, y),
        ) else {
            return Ok(false);
        };
        if wx == wy {
            let s = &self.shards[wx];
            s.commands
                .try_send(Command::ConnectLocal {
                    x: sx,
                    y: sy,
                    transcode,
                })
                .map_err(RelayError::from)?;
            s.wake.write(1)?;
            return Ok(true);
        }
        let cells = [(); 2].map(|()| std::sync::Arc::default());
        let (tx_xy, rx_xy) = std::sync::mpsc::sync_channel(super::worker::FORWARD_QUEUE);
        let (tx_yx, rx_yx) = std::sync::mpsc::sync_channel(super::worker::FORWARD_QUEUE);
        let ends = [
            (
                wx,
                super::worker::RemoteEnd {
                    call: x.0,
                    local: sx,
                    peer: sy,
                    tx: tx_xy,
                    rx: rx_yx,
                    peer_wake: std::sync::Arc::clone(&self.shards[wy].wake),
                    mine: std::sync::Arc::clone(&cells[0]),
                    theirs: std::sync::Arc::clone(&cells[1]),
                    transcode: transcode[0],
                },
            ),
            (
                wy,
                super::worker::RemoteEnd {
                    call: y.0,
                    local: sy,
                    peer: sx,
                    tx: tx_yx,
                    rx: rx_xy,
                    peer_wake: std::sync::Arc::clone(&self.shards[wx].wake),
                    mine: std::sync::Arc::clone(&cells[1]),
                    theirs: std::sync::Arc::clone(&cells[0]),
                    transcode: transcode[1],
                },
            ),
        ];
        // The first end refused leaves nothing changed. Once it is taken,
        // its worker has detached its party's former peer: the second end
        // is waited for (briefly) rather than refused at the first full
        // queue, so a connection is not left half made.
        for (i, (w, end)) in ends.into_iter().enumerate() {
            // Tests only: the second end refused, the first taken.
            #[cfg(feature = "fault-injection")]
            if i == 1 && std::env::var("RTPFLUX_FAULT").is_ok_and(|v| v == "connect_half") {
                return Err(RelayError::Busy);
            }
            let s = &self.shards[w];
            let mut cmd = Command::ConnectRemote(Box::new(end));
            let mut tries = if i == 0 { 1 } else { SECOND_END_TRIES };
            loop {
                match s.commands.try_send(cmd) {
                    Ok(()) => break,
                    Err(TrySendError::Full(back)) if tries > 1 => {
                        tries -= 1;
                        cmd = back;
                        let _ = s.wake.write(1);
                        std::thread::sleep(std::time::Duration::from_micros(200));
                    }
                    Err(e) => return Err(RelayError::from(e)),
                }
            }
            s.wake.write(1)?;
        }
        Ok(true)
    }

    /// Detach leg `x.1` of call `x.0` from whatever it is joined to (the
    /// reverse of [`Relay::connect`]): its media goes nowhere and nothing
    /// is sent to it, until it is connected again. Returns `false` when
    /// the call is unknown or ending.
    ///
    /// # Errors
    ///
    /// [`RelayError`] when the worker cannot be told.
    pub fn detach(&mut self, x: (CallId, CallLeg)) -> Result<bool, RelayError> {
        self.reap();
        let Some(c) = self.calls.get(&x.0).filter(|c| !c.ending) else {
            return Ok(false);
        };
        let port = if x.1 == CallLeg::B {
            c.port_b
        } else {
            c.port_a
        };
        let s = &self.shards[c.shard];
        let slot = Slot::new(u32::from(port - s.first_port));
        s.commands
            .try_send(Command::Detach { slot })
            .map_err(RelayError::from)?;
        s.wake.write(1)?;
        Ok(true)
    }

    /// The RTP slot of leg `x.1` of call `x.0`, and its shard; `None` for
    /// an unknown or ending call.
    fn slot_of(&self, x: (CallId, CallLeg)) -> Option<(usize, Slot)> {
        let c = self.calls.get(&x.0).filter(|c| !c.ending)?;
        let port = if x.1 == CallLeg::B {
            c.port_b
        } else {
            c.port_a
        };
        let first = self.shards[c.shard].first_port;
        Some((c.shard, Slot::new(u32::from(port.checked_sub(first)?))))
    }

    /// Give leg `x.1` of call `x.0` a video router's tap (`None`: take it
    /// away). Returns `false` for an unknown or ending call.
    ///
    /// # Errors
    ///
    /// [`RelayError`] when the worker cannot be told.
    pub fn video_tap(
        &mut self,
        x: (CallId, CallLeg),
        tap: Option<super::worker::VideoTap>,
    ) -> Result<bool, RelayError> {
        self.reap();
        let Some((shard, slot)) = self.slot_of(x) else {
            return Ok(false);
        };
        let s = &self.shards[shard];
        s.commands
            .try_send(Command::Video {
                slot,
                tap: tap.map(Box::new),
            })
            .map_err(RelayError::from)?;
        s.wake.write(1)?;
        Ok(true)
    }

    /// A way for another thread to send packets out of leg `x.1` of call
    /// `x.0` (SRTP-protected by its worker); `None` for an unknown or
    /// ending call. It lasts as long as the call.
    ///
    /// # Errors
    ///
    /// [`RelayError`] when the worker cannot be told.
    pub fn video_out(&mut self, x: (CallId, CallLeg)) -> Result<Option<VideoOut>, RelayError> {
        self.reap();
        let Some((shard, slot)) = self.slot_of(x) else {
            return Ok(None);
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(super::worker::FORWARD_QUEUE);
        let s = &self.shards[shard];
        s.commands
            .try_send(Command::ListenIncoming(Box::new(
                super::worker::ListenEnd { call: x.0, rx },
            )))
            .map_err(RelayError::from)?;
        s.wake.write(1)?;
        Ok(Some(VideoOut {
            slot,
            tx,
            wake: std::sync::Arc::clone(&s.wake),
        }))
    }

    /// Start (`Some`) or stop a PCM stream on leg `x.1` of call `x.0`.
    /// Returns `false` when the call is unknown or ending.
    ///
    /// # Errors
    ///
    /// [`RelayError`] when the worker cannot be told.
    pub fn pcm_stream(
        &mut self,
        x: (CallId, CallLeg),
        end: Option<crate::pcm::stream::WorkerEnd>,
    ) -> Result<bool, RelayError> {
        self.pcm_stream_as(x, end, None)
    }

    /// [`Self::pcm_stream`], its frames played under `ssrc` (the one the
    /// endpoint's SDP declares) rather than the leg's own play stream's.
    ///
    /// # Errors
    ///
    /// [`RelayError`] when the worker cannot be told.
    pub fn pcm_stream_as(
        &mut self,
        x: (CallId, CallLeg),
        end: Option<crate::pcm::stream::WorkerEnd>,
        ssrc: Option<rtpflux_core::rtp::Ssrc>,
    ) -> Result<bool, RelayError> {
        self.reap();
        let Some(c) = self.calls.get(&x.0).filter(|c| !c.ending) else {
            return Ok(false);
        };
        let port = if x.1 == CallLeg::B {
            c.port_b
        } else {
            c.port_a
        };
        let s = &self.shards[c.shard];
        let slot = Slot::new(u32::from(port - s.first_port));
        s.commands
            .try_send(Command::Pcm {
                call: x.0,
                slot,
                end: end.map(Box::new),
                ssrc,
            })
            .map_err(RelayError::from)?;
        s.wake.write(1)?;
        Ok(true)
    }

    /// Clone of the sending end of media events (for a PCM stream's
    /// threads).
    #[must_use]
    pub fn media_event_sender(&self) -> super::media_events::MediaEvents {
        self.media_sender.clone()
    }

    /// `connect` with `directional`: copy (`on`) what leg `source` sends
    /// to leg `dest`, which keeps its own media, or stop. On one worker a
    /// tap; across workers a channel like `connect`'s, the listener's end
    /// first (so no copy arrives before it). Returns `false` for an unknown
    /// or ending call. Copies are converted with `transcode` (to the
    /// listener's codec), if given.
    ///
    /// # Errors
    ///
    /// [`RelayError`] when a worker cannot be told.
    pub fn listen(
        &mut self,
        source: (CallId, CallLeg),
        dest: (CallId, CallLeg),
        on: bool,
        transcode: Option<super::Transcode>,
    ) -> Result<bool, RelayError> {
        self.reap();
        let slot_of = |(id, leg): (CallId, CallLeg)| {
            let c = self.calls.get(&id).filter(|c| !c.ending)?;
            let port = if leg == CallLeg::B {
                c.port_b
            } else {
                c.port_a
            };
            Some((
                c.shard,
                Slot::new(u32::from(port - self.shards[c.shard].first_port)),
            ))
        };
        let (Some((ws, ss)), Some((wd, sd))) = (slot_of(source), slot_of(dest)) else {
            return Ok(false);
        };
        let tell = |w: usize, cmd: Command| -> Result<(), RelayError> {
            let s = &self.shards[w];
            s.commands.try_send(cmd).map_err(RelayError::from)?;
            s.wake.write(1)?;
            Ok(())
        };
        if ws == wd {
            tell(
                ws,
                Command::Listen {
                    source: ss,
                    dest: sd,
                    on,
                    transcode,
                },
            )?;
            return Ok(true);
        }
        if !on {
            tell(
                ws,
                Command::Unlisten {
                    source: ss,
                    worker: wd,
                    peer: sd,
                },
            )?;
            return Ok(true);
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(super::worker::FORWARD_QUEUE);
        tell(
            wd,
            Command::ListenIncoming(Box::new(super::worker::ListenEnd { call: dest.0, rx })),
        )?;
        tell(
            ws,
            Command::ListenRemote(Box::new(super::worker::RemoteListen {
                source: ss,
                worker: wd,
                peer: sd,
                tx,
                wake: std::sync::Arc::clone(&self.shards[wd].wake),
                transcode,
            })),
        )?;
        Ok(true)
    }

    /// `media echo`: each side's media (legs A, B) relayed, echoed or
    /// dropped. Returns `false` for an unknown or ending call.
    ///
    /// # Errors
    ///
    /// [`RelayError`] when the worker cannot be told.
    pub fn echo(&mut self, id: CallId, modes: [super::Echo; 2]) -> Result<bool, RelayError> {
        self.reap();
        let Some(c) = self.calls.get(&id).filter(|c| !c.ending) else {
            return Ok(false);
        };
        let first = self.shards[c.shard].first_port;
        let slots = [c.port_a, c.port_b].map(|p| Slot::new(u32::from(p - first)));
        let s = &self.shards[c.shard];
        s.commands
            .try_send(Command::Echo { slots, modes })
            .map_err(RelayError::from)?;
        s.wake.write(1)?;
        Ok(true)
    }

    /// DTMF security (and delay) of the keys leg `leg` of call `id` sends
    /// (`None`: none). Returns `false` for an unknown or ending call.
    ///
    /// # Errors
    ///
    /// [`RelayError`] when the worker cannot be told.
    pub fn secure_dtmf(
        &mut self,
        id: CallId,
        leg: CallLeg,
        security: Option<super::dtmf_security::DtmfSecurity>,
    ) -> Result<bool, RelayError> {
        self.reap();
        let Some(c) = self.calls.get(&id).filter(|c| !c.ending) else {
            return Ok(false);
        };
        let s = &self.shards[c.shard];
        s.commands
            .try_send(Command::SecureDtmf {
                call: id,
                leg,
                security: security.map(Box::new),
            })
            .map_err(RelayError::from)?;
        s.wake.write(1)?;
        Ok(true)
    }

    /// End a call. Returns `false` for an unknown or already ending call.
    /// Its ports are reused once the worker has closed the sockets.
    ///
    /// # Errors
    ///
    /// [`RelayError`] when the worker cannot be told.
    pub fn delete_call(&mut self, id: CallId) -> Result<bool, RelayError> {
        self.reap();
        let Some(c) = self.calls.get_mut(&id).filter(|c| !c.ending) else {
            return Ok(false);
        };
        let shard = c.shard;
        c.ending = true;
        self.counts.ending += 1;
        // A full queue does not block the control thread: the delete is
        // kept and sent again until it goes through (never dropped, which
        // would leave the call relaying).
        let s = &self.shards[shard];
        match s.commands.try_send(Command::RemoveCall { call: id }) {
            Ok(()) => {
                let _ = s.wake.write(1);
            }
            Err(TrySendError::Full(_)) => self.unsent_deletes.push(id),
            Err(TrySendError::Disconnected(_)) => {
                self.forget_call(id);
                return Err(RelayError::WorkerGone);
            }
        }
        Ok(true)
    }

    /// Forget call `id`, whose worker has stopped (and with it the call's
    /// sockets): its ports go back to the shard, as when a worker reports
    /// a call closed.
    fn forget_call(&mut self, id: CallId) {
        if let Some(c) = self.calls.remove(&id) {
            if c.ending {
                self.counts.ending = self.counts.ending.saturating_sub(1);
            }
            self.counts.sockets = self.counts.sockets.saturating_sub(c.sockets);
            let alloc = &mut self.shards[c.shard].alloc;
            alloc.free(c.port_a);
            alloc.free(c.port_b);
        }
    }

    /// Send again the deletes a full queue refused.
    pub(super) fn retry_deletes(&mut self) {
        let mut left = Vec::new();
        for id in std::mem::take(&mut self.unsent_deletes) {
            let Some(c) = self.calls.get(&id) else {
                continue;
            };
            let s = &self.shards[c.shard];
            match s.commands.try_send(Command::RemoveCall { call: id }) {
                Ok(()) => {
                    let _ = s.wake.write(1);
                }
                Err(TrySendError::Full(_)) => left.push(id),
                // Its worker stopped: nothing relays the call any more.
                Err(TrySendError::Disconnected(_)) => {
                    log::warn!("call {id}: its media worker stopped");
                    self.forget_call(id);
                }
            }
        }
        self.unsent_deletes = left;
    }
}

/// How many times (200 µs apart) the second end of a `connect` across
/// workers is offered to a full queue: 20 ms in all.
const SECOND_END_TRIES: u32 = 100;

/// The latch of a leg of `side` whose SDP address is `expected`.
fn latch_of(side: &Side, expected: Option<SocketAddr>) -> Latch {
    let l = Latch::new(expected, side.learning, side.strict_source);
    if side.handover { l.with_handover() } else { l }
}

/// Packets sent out of one leg by another thread (a video router): queued
/// for the leg's worker, which protects them (SRTP) and sends them.
#[derive(Debug)]
pub struct VideoOut {
    slot: Slot,
    tx: std::sync::mpsc::SyncSender<super::worker::Forwarded>,
    wake: std::sync::Arc<nix::sys::eventfd::EventFd>,
}

impl VideoOut {
    /// Queue `packet` (RTP, or RTCP with `rtcp`); `false` when the queue
    /// is full or the call is gone (the packet is dropped).
    #[must_use]
    pub fn send(&self, packet: &[u8], rtcp: bool) -> bool {
        let slot = if rtcp { self.slot.rtcp() } else { self.slot };
        self.tx
            .try_send(super::worker::Forwarded::new(slot, packet))
            .is_ok()
    }

    /// An output for unit tests, and what was queued to it since the last
    /// call.
    #[cfg(test)]
    pub(crate) fn test(n: u32) -> (Self, impl Fn() -> Vec<Vec<u8>>) {
        let (tx, rx) = std::sync::mpsc::sync_channel::<super::worker::Forwarded>(64);
        let wake = std::sync::Arc::new(nix::sys::eventfd::EventFd::new().unwrap());
        let slot = Slot::new(n);
        let queued = move || rx.try_iter().map(|f| f.packet().to_vec()).collect();
        (VideoOut { slot, tx, wake }, queued)
    }

    /// Wake the worker for what was queued (once per batch).
    pub fn wake(&self) {
        let _ = self.wake.write(1);
    }
}
