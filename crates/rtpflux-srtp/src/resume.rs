//! Carrying a context on in another process: the state of its sources,
//! taken out of one context and put into another under the same key.

#[allow(clippy::wildcard_imports)]
use super::*;
use replay::{Replay, Source};

/// A replay window: the highest index accepted, and a bit for each of the
/// 64 up to it (bit 0: the highest itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub highest: u64,
    pub seen: u64,
}

/// What a context remembers of one source.
///
/// A sender must go on from exactly this: from older state it would
/// encrypt again at indices already used under the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceState {
    pub ssrc: Ssrc,
    /// The rollover counter and the highest sequence number (`None`: only
    /// RTCP so far).
    pub seq: Option<(u32, u16)>,
    pub rtp: Option<Window>,
    /// The next SRTCP index (a sender's).
    pub rtcp_index: u32,
    pub rtcp: Option<Window>,
}

impl Replay {
    fn window(self) -> Option<Window> {
        self.highest.map(|highest| Window {
            highest,
            seen: self.seen,
        })
    }

    fn of(w: Option<Window>) -> Self {
        w.map_or_else(Replay::default, |w| Replay {
            highest: Some(w.highest),
            seen: w.seen,
        })
    }
}

impl Sources {
    fn export(&self) -> impl Iterator<Item = SourceState> + '_ {
        self.ssrcs.iter().zip(&self.state).filter_map(|(ssrc, s)| {
            Some(SourceState {
                ssrc: (*ssrc)?,
                seq: s.seq.ssrc.map(|_| (s.seq.roc, s.seq.highest_seq)),
                rtp: s.replay.window(),
                rtcp_index: s.rtcp_index,
                rtcp: s.rtcp_replay.window(),
            })
        })
    }

    /// `None` for a source given twice, or more than [`MAX_SOURCES`]: none
    /// may be left out, see [`SourceState`].
    fn import(states: impl IntoIterator<Item = SourceState>) -> Option<Self> {
        let mut sources = Sources::default();
        for s in states {
            if sources.ssrcs.contains(&Some(s.ssrc)) || sources.ssrcs.iter().all(Option::is_some) {
                return None;
            }
            let source = Source {
                seq: s
                    .seq
                    .map_or_else(SeqState::default, |(roc, highest_seq)| SeqState {
                        ssrc: Some(s.ssrc),
                        roc,
                        highest_seq,
                    }),
                replay: Replay::of(s.rtp),
                rtcp_index: s.rtcp_index,
                rtcp_replay: Replay::of(s.rtcp),
                used: 0,
            };
            sources.commit(None, s.ssrc, source);
        }
        Some(sources)
    }
}

impl Protect {
    /// What it remembers of each source, for [`Protect::resume`]. The
    /// context must not protect anything after this.
    pub fn sources(&self) -> impl Iterator<Item = SourceState> + '_ {
        self.sources.export()
    }

    /// A context for `key` going on where the one `sources` came from
    /// stopped; `None` for a source given twice or more than
    /// [`MAX_SOURCES`].
    #[must_use]
    pub fn resume(key: &MasterKey, sources: impl IntoIterator<Item = SourceState>) -> Option<Self> {
        let sources = Sources::import(sources)?;
        Some(Protect {
            sources,
            ..Self::from_key(key)
        })
    }
}

impl Unprotect {
    /// What it remembers of each source, for [`Unprotect::resume`].
    pub fn sources(&self) -> impl Iterator<Item = SourceState> + '_ {
        self.sources.export()
    }

    /// As [`Protect::resume`], for the receiving side.
    #[must_use]
    pub fn resume(key: &MasterKey, sources: impl IntoIterator<Item = SourceState>) -> Option<Self> {
        let sources = Sources::import(sources)?;
        Some(Unprotect {
            sources,
            ..Self::from_key(key)
        })
    }
}
