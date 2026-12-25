//! How well a peer's RTP reaches the relay: packets lost before it and
//! their jitter (RFC 3550 §6.4.1, appendix A.3 and A.8), from the headers
//! alone.
//!
//! Endpoints report what *they* receive, if they send RTCP at all; this is
//! the other half, and needs nothing from them.

/// A step in sequence numbers beyond this is another stream (the sender
/// restarted, RFC 3550 appendix A.1), not a loss.
const MAX_DROPOUT: u16 = 3000;

/// Clock rates of audio and video formats (RFC 3551, RFC 7587, RFC 3267).
const CLOCKS: [u32; 4] = [8_000, 16_000, 48_000, 90_000];

/// How long a stream is watched before its clock rate is told (ms).
const CLOCK_AFTER_MS: u64 = 400;

/// What was received of a peer's RTP.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reception {
    /// Of the streams before the current one.
    past: Counts,
    stream: Option<Stream>,
}

/// What a [`Reception`] says.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Packets the sequence numbers announce.
    pub expected: u64,
    /// Those that did not arrive.
    pub lost: u64,
    /// The interarrival jitter now, in microseconds (`None`: not known
    /// yet).
    pub jitter_us: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stream {
    ssrc: u32,
    first_ts: u32,
    first_ms: u64,
    last_seq: u16,
    last_ts: u32,
    last_ms: u64,
    expected: u64,
    received: u64,
    /// The clock rate, once told from the timestamps' pace.
    clock: Option<u32>,
    jitter_us: u32,
}

impl Stream {
    const fn new(ssrc: u32, seq: u16, ts: u32, now_ms: u64) -> Self {
        Stream {
            ssrc,
            first_ts: ts,
            first_ms: now_ms,
            last_seq: seq,
            last_ts: ts,
            last_ms: now_ms,
            expected: 1,
            received: 1,
            clock: None,
            jitter_us: 0,
        }
    }

    /// The packet after `last_seq` (or later): its spacing against its
    /// timestamp's.
    fn pace(&mut self, ts: u32, now_ms: u64) {
        let elapsed = now_ms.saturating_sub(self.first_ms);
        if self.clock.is_none() && elapsed >= CLOCK_AFTER_MS {
            self.clock = nearest_clock(ts.wrapping_sub(self.first_ts), elapsed);
        }
        let step = ts.wrapping_sub(self.last_ts);
        // A step back, or silence (nothing was sent): no spacing to judge.
        if let Some(clock) = self.clock
            && step <= clock / 4
        {
            let sent_us = u64::from(step)
                .saturating_mul(1_000_000)
                .checked_div(u64::from(clock))
                .unwrap_or(0);
            let came_us = now_ms.saturating_sub(self.last_ms).saturating_mul(1000);
            let off = u32::try_from(came_us.abs_diff(sent_us)).unwrap_or(u32::MAX);
            // J += (|D| - J) / 16
            self.jitter_us = if off >= self.jitter_us {
                self.jitter_us
                    .saturating_add(off.saturating_sub(self.jitter_us) >> 4)
            } else {
                self.jitter_us
                    .saturating_sub(self.jitter_us.saturating_sub(off) >> 4)
            };
        }
        self.last_ts = ts;
        self.last_ms = now_ms;
    }
}

/// The clock rate that `ticks` in `ms` is closest to, if within a quarter.
fn nearest_clock(ticks: u32, ms: u64) -> Option<u32> {
    let rate = u64::from(ticks).saturating_mul(1000).checked_div(ms)?;
    CLOCKS
        .into_iter()
        .find(|&c| rate.abs_diff(u64::from(c)) <= u64::from(c / 4))
}

impl Reception {
    /// A packet of the peer arrived at `now_ms`.
    pub fn packet(&mut self, ssrc: u32, seq: u16, ts: u32, now_ms: u64) {
        let Some(s) = self.stream.as_mut().filter(|s| s.ssrc == ssrc) else {
            self.start(Stream::new(ssrc, seq, ts, now_ms));
            return;
        };
        let ahead = seq.wrapping_sub(s.last_seq);
        let behind = s.last_seq.wrapping_sub(seq);
        if ahead == 0 {
            // The same one again: neither expected nor received.
        } else if ahead <= MAX_DROPOUT {
            s.expected = s.expected.saturating_add(u64::from(ahead));
            s.received = s.received.saturating_add(1);
            s.last_seq = seq;
            s.pace(ts, now_ms);
        } else if behind <= MAX_DROPOUT {
            // Late: it was counted as lost.
            s.received = s.received.saturating_add(1).min(s.expected);
        } else {
            self.start(Stream::new(ssrc, seq, ts, now_ms));
        }
    }

    /// Packets went past unseen (relayed in the kernel): the next one
    /// starts anew, and what is between is not a loss.
    pub fn interrupt(&mut self) {
        self.past = self.counts();
        self.stream = None;
    }

    fn start(&mut self, s: Stream) {
        self.interrupt();
        self.stream = Some(s);
    }

    /// All streams so far.
    #[must_use]
    pub fn counts(&self) -> Counts {
        let Some(s) = &self.stream else {
            return self.past;
        };
        Counts {
            expected: self.past.expected.saturating_add(s.expected),
            lost: self
                .past
                .lost
                .saturating_add(s.expected.saturating_sub(s.received)),
            jitter_us: s.clock.map(|_| s.jitter_us).or(self.past.jitter_us),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 20 ms packets of a 8 kHz stream; `at` moves each one's arrival.
    fn play(r: &mut Reception, from: u16, n: u16, at: impl Fn(u16) -> Option<u64>) {
        for i in 0..n {
            if let Some(ms) = at(i) {
                let seq = from.wrapping_add(i);
                r.packet(1, seq, u32::from(i) * 160, 1000 + ms);
            }
        }
    }

    #[test]
    fn a_clean_stream_has_no_loss_or_jitter() {
        let mut r = Reception::default();
        // Across the wrap of the sequence numbers.
        play(&mut r, 65_500, 100, |i| Some(u64::from(i) * 20));
        let c = r.counts();
        assert_eq!((c.expected, c.lost, c.jitter_us), (100, 0, Some(0)));
    }

    #[test]
    fn missing_packets_are_lost_and_late_ones_are_not() {
        let mut r = Reception::default();
        play(&mut r, 10, 100, |i| {
            (i % 10 != 5).then(|| u64::from(i) * 20)
        });
        assert_eq!((r.counts().expected, r.counts().lost), (100, 10));
        r.packet(1, 15, 5 * 160, 3000); // late
        r.packet(1, 109, 99 * 160, 3000); // the last one twice
        assert_eq!((r.counts().expected, r.counts().lost), (100, 9));
    }

    #[test]
    fn uneven_arrival_is_jitter() {
        let mut r = Reception::default();
        play(&mut r, 0, 400, |i| {
            Some(u64::from(i) * 20 + if i % 2 == 0 { 0 } else { 10 })
        });
        let j = r.counts().jitter_us.unwrap();
        assert!((9_000..=10_000).contains(&j), "{j}");
        assert_eq!(r.counts().lost, 0);
    }

    #[test]
    fn the_clock_is_told_from_the_pace() {
        assert_eq!(nearest_clock(8_000, 1000), Some(8_000));
        assert_eq!(nearest_clock(24_300, 500), Some(48_000));
        assert_eq!(nearest_clock(16_400, 1000), Some(16_000));
        assert_eq!(nearest_clock(500, 1000), None);
        assert_eq!(nearest_clock(500, 0), None);
    }

    #[test]
    fn another_stream_or_a_gap_unseen_is_not_a_loss() {
        let mut r = Reception::default();
        r.packet(1, 100, 0, 0);
        r.packet(2, 40_000, 0, 20); // another SSRC
        r.packet(2, 10_000, 0, 40); // the sender restarted
        r.interrupt();
        r.packet(2, 12_000, 0, 60);
        assert_eq!((r.counts().expected, r.counts().lost), (4, 0));
    }
}
