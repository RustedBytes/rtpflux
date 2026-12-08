//! Automatic gain control of a recording, when it is converted: each party
//! (each channel of a conference mixer's recording) is brought to the same
//! loudness, so a quiet phone line and a loud headset sound alike when the
//! recording is played back.
//!
//! The conversion runs after the call, so the control can look ahead. It
//! takes two passes over the audio:
//!
//! 1. [`analyse`] measures each channel with the EBU R128 meter
//!    ([`ebur128`]): its short-term loudness (a 3 s window) every 100 ms,
//!    placed at the window's middle, and the sample peak of each 100 ms
//!    block. A block quieter than [`GATE_LUFS`] (a pause, line noise, lost
//!    packets) keeps the gain of the speech around it, so silence is never
//!    pumped up. Elsewhere the gain is `target − loudness`, at most
//!    `max_gain_db` up and [`MAX_CUT_DB`] down, and never more than the
//!    peaks nearby allow below [`CEILING_DBFS`]. It then rises at most
//!    [`RISE_DB_PER_BLOCK`] a block and starts falling ahead of a loud
//!    stretch at most [`FALL_DB_PER_BLOCK`] a block, so it changes smoothly
//!    and never clips.
//! 2. The encoder pulls the audio again, each sample times its channel's
//!    gain, interpolated between the blocks ([`Plan::apply`]); a call's two
//!    parties are levelled before they are mixed into one channel.
//!
//! Off by default (`[recording.agc] enabled`): a recording is then the
//! audio as it was received.

use super::encode::Pcm;
use serde::{Deserialize, Serialize};

/// Below this short-term loudness a block is not speech: it holds the gain.
pub const GATE_LUFS: f64 = -50.0;
/// The most the gain may lower a channel.
pub const MAX_CUT_DB: f64 = 12.0;
/// Peaks are kept below this level.
pub const CEILING_DBFS: f64 = -1.0;
/// How fast the gain may rise (dB per 100 ms block): 5 dB a second.
pub const RISE_DB_PER_BLOCK: f64 = 0.5;
/// How fast it may fall ahead of a louder stretch: 20 dB a second.
pub const FALL_DB_PER_BLOCK: f64 = 2.0;
/// Blocks per second of the gain plan.
const BLOCKS_PER_SECOND: u32 = 10;
/// The short-term window's middle, in blocks behind its end (1.5 s).
const WINDOW_MIDDLE: usize = 15;
/// Blocks on each side whose peaks bound a block's gain.
const PEAK_REACH: usize = 2;
/// Target loudness accepted, LUFS.
pub const TARGET_LUFS: core::ops::RangeInclusive<i8> = -40..=-6;
/// Most gain accepted, dB.
pub const MAX_GAIN_DB: core::ops::RangeInclusive<u8> = 0..=40;

/// `[recording.agc]`, and `agc` in `start recording`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Agc {
    /// Level the parties when converting (default: no).
    pub enabled: bool,
    /// The loudness each channel is brought to, LUFS (−40 to −6).
    pub target_lufs: i8,
    /// The most a quiet channel is raised, dB (0 to 40).
    pub max_gain_db: u8,
}

impl Default for Agc {
    fn default() -> Self {
        Agc {
            enabled: false,
            target_lufs: -18,
            max_gain_db: 24,
        }
    }
}

/// What the control did, in the recording's JSON file.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub target_lufs: i8,
    /// Each channel's integrated loudness before (LUFS; none: silent).
    pub loudness_lufs: Vec<Option<f64>>,
    /// Each channel's median gain over its speech (dB).
    pub gain_db: Vec<f64>,
}

/// Each channel's gain (linear) at the middle of each block.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    /// Frames per block.
    block: u64,
    gains: Vec<Vec<f64>>,
    pub report: Report,
}

fn db_to_linear(db: f64) -> f64 {
    10f64.powf(db / 20.0)
}

/// A sample from a level: rounded and clamped to 16 bits.
#[allow(clippy::cast_possible_truncation)] // clamped to the i16 range first
fn sample(v: f64) -> i16 {
    v.round().clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16
}

/// One channel's measurements, block by block.
struct Meter {
    ebu: Option<ebur128::EbuR128>,
    /// Short-term loudness at each block's end.
    loudness: Vec<Option<f64>>,
    /// Sample peak of each block (0..1).
    peaks: Vec<f64>,
    peak: i32,
}

impl Meter {
    fn new(rate: u32) -> Self {
        use ebur128::Mode;
        Meter {
            ebu: ebur128::EbuR128::new(1, rate, Mode::S | Mode::I | Mode::HISTOGRAM).ok(),
            loudness: Vec::new(),
            peaks: Vec::new(),
            peak: 0,
        }
    }

    fn add(&mut self, samples: &[i16]) {
        if let Some(m) = &mut self.ebu {
            let _ = m.add_frames_i16(samples);
        }
        for &s in samples {
            self.peak = self.peak.max(i32::from(s).abs());
        }
    }

    fn end_block(&mut self) {
        let st = self
            .ebu
            .as_ref()
            .and_then(|m| m.loudness_shortterm().ok())
            .filter(|l| l.is_finite() && *l > GATE_LUFS);
        self.loudness.push(st);
        self.peaks.push(f64::from(self.peak) / 32768.0);
        self.peak = 0;
    }

    fn integrated(&self) -> Option<f64> {
        self.ebu
            .as_ref()
            .and_then(|m| m.loudness_global().ok())
            .filter(|l| l.is_finite())
    }

    /// The gain (dB) of each block.
    fn gains(&self, agc: Agc) -> (Vec<f64>, f64) {
        let n = self.loudness.len();
        // The window ending at block i is centred WINDOW_MIDDLE blocks
        // earlier; the last blocks take the last window.
        let centred: Vec<Option<f64>> = (0..n)
            .map(|i| self.loudness[(i + WINDOW_MIDDLE).min(n - 1)])
            .collect();
        let target = f64::from(agc.target_lufs);
        let wanted: Vec<Option<f64>> = centred
            .iter()
            .map(|l| l.map(|l| (target - l).clamp(-MAX_CUT_DB, f64::from(agc.max_gain_db))))
            .collect();
        let mut speech: Vec<f64> = wanted.iter().flatten().copied().collect();
        speech.sort_by(f64::total_cmp);
        let median = speech.get(speech.len() / 2).copied().unwrap_or(0.0);
        // Pauses hold the gain before them (at the start: the first speech's).
        let first = wanted.iter().flatten().next().copied().unwrap_or(0.0);
        let mut held = first;
        let mut g: Vec<f64> = wanted
            .iter()
            .map(|w| {
                if let Some(w) = w {
                    held = *w;
                }
                held
            })
            .collect();
        // Never above what the peaks nearby leave below the ceiling.
        for (i, gi) in g.iter_mut().enumerate() {
            let near = &self.peaks[i.saturating_sub(PEAK_REACH)..(i + PEAK_REACH + 1).min(n)];
            let peak = near.iter().copied().fold(0.0, f64::max);
            if peak > 0.0 {
                *gi = gi.min(CEILING_DBFS - 20.0 * peak.log10());
            }
        }
        // Slow to rise, and falling ahead of a louder stretch: both only
        // lower the gain, so the ceiling holds.
        for i in 1..n {
            g[i] = g[i].min(g[i - 1] + RISE_DB_PER_BLOCK);
        }
        for i in (0..n.saturating_sub(1)).rev() {
            g[i] = g[i].min(g[i + 1] + FALL_DB_PER_BLOCK);
        }
        (g, median)
    }
}

/// Measure `src` (`channels` interleaved at `rate`) and make its gain plan.
pub(super) fn analyse(src: &mut impl Pcm, channels: usize, rate: u32, agc: Agc) -> Plan {
    let channels = channels.max(1);
    let block = (rate / BLOCKS_PER_SECOND).max(1) as usize;
    let mut meters: Vec<Meter> = (0..channels).map(|_| Meter::new(rate)).collect();
    let mut buf: Vec<i16> = Vec::with_capacity(block * channels);
    let mut plane: Vec<i16> = Vec::with_capacity(block);
    loop {
        buf.clear();
        let mut got = 0;
        while got < block {
            let n = src.fill(block - got, &mut buf);
            if n == 0 {
                break;
            }
            got += n;
        }
        if got == 0 {
            break;
        }
        for (c, m) in meters.iter_mut().enumerate() {
            plane.clear();
            plane.extend(buf.iter().skip(c).step_by(channels).copied());
            m.add(&plane);
            m.end_block();
        }
        if got < block {
            break;
        }
    }
    let mut gains = Vec::with_capacity(channels);
    let mut medians = Vec::with_capacity(channels);
    for m in &meters {
        if m.loudness.is_empty() {
            gains.push(Vec::new());
            medians.push(0.0);
            continue;
        }
        let (g, median) = m.gains(agc);
        gains.push(g.into_iter().map(db_to_linear).collect());
        medians.push((median * 10.0).round() / 10.0);
    }
    Plan {
        block: block as u64,
        gains,
        report: Report {
            target_lufs: agc.target_lufs,
            loudness_lufs: meters
                .iter()
                .map(|m| m.integrated().map(|l| (l * 10.0).round() / 10.0))
                .collect(),
            gain_db: medians,
        },
    }
}

impl Plan {
    /// Channel `channel`'s gain at frame `pos`: linear between the blocks'
    /// middles.
    #[must_use]
    pub fn gain(&self, channel: usize, pos: u64) -> f64 {
        let Some(g) = self.gains.get(channel % self.gains.len().max(1)) else {
            return 1.0;
        };
        let (Some(&first), Some(&last)) = (g.first(), g.last()) else {
            return 1.0;
        };
        let Some(off) = pos.checked_sub(self.block / 2) else {
            return first;
        };
        let i = usize::try_from(off / self.block).unwrap_or(usize::MAX);
        let (Some(&a), Some(&b)) = (g.get(i), g.get(i.saturating_add(1))) else {
            return last;
        };
        // The block is at most 4800 frames: both fit u32 exactly.
        let within = u32::try_from(off % self.block).unwrap_or(0);
        let block = u32::try_from(self.block).unwrap_or(u32::MAX);
        a + (b - a) * f64::from(within) / f64::from(block)
    }

    /// `sample` of channel `channel` at frame `pos`, levelled.
    #[must_use]
    pub fn apply(&self, channel: usize, pos: u64, s: i16) -> i16 {
        sample(f64::from(s) * self.gain(channel, pos))
    }
}

/// A source played through a gain plan (a conference mixer's spool).
pub(super) struct Levelled<P> {
    pub inner: P,
    plan: Option<Plan>,
    channels: usize,
    pos: u64,
}

impl<P: Pcm> Levelled<P> {
    pub fn new(inner: P, plan: Plan, channels: usize) -> Self {
        Levelled {
            inner,
            plan: Some(plan),
            channels: channels.max(1),
            pos: 0,
        }
    }

    /// `inner` as it is (AGC off).
    pub fn plain(inner: P, channels: usize) -> Self {
        Levelled {
            inner,
            plan: None,
            channels: channels.max(1),
            pos: 0,
        }
    }
}

impl<P: Pcm> Pcm for Levelled<P> {
    fn fill(&mut self, frames: usize, out: &mut Vec<i16>) -> usize {
        let from = out.len();
        let n = self.inner.fill(frames, out);
        if let Some(plan) = &self.plan {
            for (k, s) in out[from..].iter_mut().enumerate() {
                let frame = self.pos + (k / self.channels) as u64;
                *s = plan.apply(k % self.channels, frame, *s);
            }
        }
        self.pos += n as u64;
        n
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
mod tests {
    use super::*;

    /// Interleaved `channels` of sine bursts: each channel its amplitude.
    struct Tones {
        rate: u32,
        amps: Vec<f64>,
        frames: usize,
        pos: usize,
    }

    impl Pcm for Tones {
        fn fill(&mut self, frames: usize, out: &mut Vec<i16>) -> usize {
            let n = frames.min(self.frames - self.pos);
            for i in self.pos..self.pos + n {
                let t = i as f64 / f64::from(self.rate);
                // Speech-like: 1 s on, 0.5 s off.
                let on = (t % 1.5) < 1.0;
                for a in &self.amps {
                    let v = if on {
                        a * (2.0 * core::f64::consts::PI * 440.0 * t).sin()
                    } else {
                        0.0
                    };
                    out.push((v * 32767.0) as i16);
                }
            }
            self.pos += n;
            n
        }
    }

    fn tones(amps: &[f64], seconds: usize) -> Tones {
        Tones {
            rate: 8000,
            amps: amps.to_vec(),
            frames: 8000 * seconds,
            pos: 0,
        }
    }

    fn rms(samples: &[i16]) -> f64 {
        let sum: f64 = samples.iter().map(|&s| f64::from(s).powi(2)).sum();
        (sum / samples.len().max(1) as f64).sqrt()
    }

    #[test]
    fn a_quiet_and_a_loud_party_end_up_alike() {
        let agc = Agc {
            enabled: true,
            ..Agc::default()
        };
        // −34 dBFS and −6 dBFS peaks: 28 dB apart (within the 24 dB raise
        // and the 12 dB cut).
        let amps = [0.02, 0.5];
        let plan = analyse(&mut tones(&amps, 20), 2, 8000, agc);
        assert_eq!(plan.report.loudness_lufs.len(), 2);
        let before = plan.report.loudness_lufs.clone();
        assert!(before[0].unwrap() < before[1].unwrap() - 25.0, "{before:?}");
        let mut out = Levelled::new(tones(&amps, 20), plan, 2);
        let mut buf = Vec::new();
        while out.fill(4096, &mut buf) > 0 {}
        // The middle of the call (the control settled), each channel.
        let mid = &buf[2 * 8000 * 5..2 * 8000 * 15];
        let left: Vec<i16> = mid.iter().step_by(2).copied().collect();
        let right: Vec<i16> = mid.iter().skip(1).step_by(2).copied().collect();
        let gap = 20.0 * (rms(&right) / rms(&left)).log10();
        assert!(gap.abs() < 1.0, "levels still {gap:.1} dB apart");
        // Nothing clipped.
        let peak = buf.iter().map(|&s| i32::from(s).abs()).max().unwrap();
        assert!(peak < 32767, "peak {peak}");
    }

    #[test]
    fn silence_and_the_gain_limit() {
        let agc = Agc {
            enabled: true,
            max_gain_db: 6,
            ..Agc::default()
        };
        // A silent channel stays silent; a quiet one (−40 dBFS, above the
        // gate) gets at most 6 dB; one below the gate is not raised.
        let plan = analyse(&mut tones(&[0.0, 0.01], 10), 2, 8000, agc);
        assert_eq!(plan.report.loudness_lufs[0], None);
        assert_eq!(plan.gain(0, 40_000), 1.0);
        let g = 20.0 * plan.gain(1, 40_000).log10();
        assert!((g - 6.0).abs() < 0.01, "gain {g:.2} dB");
        assert!(plan.report.gain_db[1] <= 6.0);
        let hiss = analyse(
            &mut tones(&[0.001], 10),
            1,
            8000,
            Agc {
                enabled: true,
                ..Agc::default()
            },
        );
        assert_eq!(hiss.gain(0, 40_000), 1.0, "{:?}", hiss.report);
    }

    #[test]
    fn peaks_bound_the_gain() {
        let agc = Agc {
            enabled: true,
            target_lufs: -6,
            max_gain_db: 40,
        };
        // A full-scale party may not be raised into clipping.
        let plan = analyse(&mut tones(&[0.9], 6), 1, 8000, agc);
        let mut out = Levelled::new(tones(&[0.9], 6), plan, 1);
        let mut buf = Vec::new();
        while out.fill(1000, &mut buf) > 0 {}
        let peak = buf.iter().map(|&s| f64::from(s).abs()).fold(0.0, f64::max) / 32768.0;
        assert!(20.0 * peak.log10() <= CEILING_DBFS + 0.1, "peak {peak}");
    }

    #[test]
    fn an_empty_recording_has_no_plan() {
        let plan = analyse(&mut tones(&[0.1], 0), 1, 8000, Agc::default());
        assert_eq!(plan.gain(0, 0), 1.0);
        assert_eq!(plan.apply(0, 0, 1234), 1234);
    }
}
