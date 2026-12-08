//! Sample-rate conversion of one stream, by `fast-audio-resampler`
//! (polyphase FIR, SIMD on x86-64 and `AArch64`; half-band filters between 8
//! and 16 kHz), for every conversion the relay makes at run time:
//! transcoding, PCM streams and the conference mixer, recordings, tones,
//! and the denoisers.
//!
//! `fast-audio-resampler` holds back its filter's look-ahead at the start
//! of a stream and, for ratios that are not whole (16 ⇄ 24 kHz, 8 → 48
//! kHz), gives out a sample more or less from one call to the next. The
//! relay needs whole frames — 20 ms at 8 kHz must become exactly 960
//! samples at 48 kHz for an Opus encoder — so the output goes through a
//! small queue that starts with that look-ahead in silence: each call then
//! gives out exactly the input's duration at the output rate (counted over
//! the whole stream, so odd-sized pieces add up), later by the filter's
//! delay (1 to 3 ms).
//!
//! The queue and the work buffer are sized when the stream starts; a call
//! allocates only for a piece longer than any before.

use fast_audio_resampler::{Quality, ResamplerConfig};
use rtpflux_core::dsp::{Rate, RateError};
use std::collections::VecDeque;

/// Samples a call is expected to take, at most (120 ms at 48 kHz, the
/// longest Opus packet): the buffers are sized for it.
const TYPICAL_CHUNK: usize = 5760;

/// A rate converter for one stream; the same rate in and out is a copy.
#[derive(Debug, Clone)]
pub struct Resampler {
    from: u32,
    to: u32,
    inner: Option<fast_audio_resampler::Resampler<i16>>,
    /// What the inner resampler gave out in this call.
    work: Vec<i16>,
    /// Converted samples not given out yet.
    queue: VecDeque<i16>,
    /// Silence at the start of `queue`, for a new stream.
    lead: usize,
    /// Samples taken and given out since the start.
    taken: u64,
    given: u64,
}

impl Resampler {
    /// From `from` Hz to `to` Hz, both one of 8000, 16000, 24000 or 48000.
    ///
    /// # Errors
    ///
    /// [`RateError`] for any other rate.
    pub fn new(from: u32, to: u32) -> Result<Resampler, RateError> {
        Ok(Self::between(Rate::from_hz(from)?, Rate::from_hz(to)?))
    }

    /// From `from` to `to`.
    #[must_use]
    pub fn between(from: Rate, to: Rate) -> Resampler {
        Self::any(from.hz(), to.hz(), Quality::Balanced).unwrap_or_else(|| Self::copy(from.hz()))
    }

    /// From `from` Hz to `to` Hz, any rates (an audio file's): `None` for
    /// a zero rate.
    #[must_use]
    pub fn any(from: u32, to: u32, quality: Quality) -> Option<Resampler> {
        if from == 0 || to == 0 {
            return None;
        }
        if from == to {
            return Some(Self::copy(from));
        }
        let config = ResamplerConfig {
            quality,
            max_input_frames_per_chunk: Some(TYPICAL_CHUNK),
            ..ResamplerConfig::new(from, to, 1)
        };
        let inner = fast_audio_resampler::Resampler::<i16>::new(config).ok()?;
        // How much the filter holds back at the start, and a sample either
        // way for whole-ratio rounding: measured on a copy, over 100 ms.
        let mut probe = inner.clone();
        let n = from as usize / 10;
        let mut out = Vec::with_capacity(probe.required_output_capacity(n));
        probe.process(&vec![0; n], &mut out).ok()?;
        let due = n * to as usize / from as usize;
        let lead = due.saturating_sub(out.len()) + 2;
        let mut r = Resampler {
            from,
            to,
            work: Vec::with_capacity(inner.required_output_capacity(TYPICAL_CHUNK)),
            inner: Some(inner),
            queue: VecDeque::with_capacity(lead + 2 * TYPICAL_CHUNK),
            lead,
            taken: 0,
            given: 0,
        };
        r.queue.extend(core::iter::repeat_n(0, lead));
        Some(r)
    }

    fn copy(rate: u32) -> Resampler {
        Resampler {
            from: rate,
            to: rate,
            inner: None,
            work: Vec::new(),
            queue: VecDeque::new(),
            lead: 0,
            taken: 0,
            given: 0,
        }
    }

    /// The input and output rates.
    #[must_use]
    pub fn rates(&self) -> (u32, u32) {
        (self.from, self.to)
    }

    /// Back to the start of a new stream (silent history).
    pub fn reset(&mut self) {
        if let Some(r) = &mut self.inner {
            r.reset();
        }
        self.queue.clear();
        self.queue.extend(core::iter::repeat_n(0, self.lead));
        self.taken = 0;
        self.given = 0;
    }

    /// Exactly how many samples the next [`Self::process`] of `in_len`
    /// samples gives out: the stream's duration so far at the output rate,
    /// less what was given out. A 10 or 20 ms frame gives the same
    /// duration at the output rate (160 at 8 kHz → 960 at 48 kHz).
    #[must_use]
    pub fn out_len(&self, in_len: usize) -> usize {
        if self.inner.is_none() {
            return in_len;
        }
        let total = (self.taken + in_len as u64) * u64::from(self.to) / u64::from(self.from);
        usize::try_from(total - self.given).unwrap_or(usize::MAX)
    }

    /// Convert `input` (the next samples of the stream) into `output`;
    /// returns the samples written, [`Self::out_len`]`(input.len())` when
    /// `output` is long enough. If it is shorter, the samples that do not
    /// fit are lost (the stream still advances by all of `input`).
    pub fn process(&mut self, input: &[i16], output: &mut [i16]) -> usize {
        let n = self.out_len(input.len());
        let Some(inner) = &mut self.inner else {
            let n = n.min(output.len());
            output[..n].copy_from_slice(&input[..n]);
            return n;
        };
        self.work.clear();
        if inner.process(input, &mut self.work).is_err() {
            // Never for mono i16; keep the timing with silence.
            self.work.resize(n, 0);
        }
        self.queue.extend(&self.work);
        self.taken += input.len() as u64;
        self.given += n as u64;
        let written = n.min(output.len());
        for o in &mut output[..written] {
            *o = self.queue.pop_front().unwrap_or(0);
        }
        // Past the output's end: dropped, the stream goes on.
        for _ in written..n {
            self.queue.pop_front();
        }
        written
    }

    /// [`Self::process`], appending to `out`.
    pub fn process_into(&mut self, input: &[i16], out: &mut Vec<i16>) {
        let at = out.len();
        out.resize(at + self.out_len(input.len()), 0);
        let n = self.process(input, &mut out[at..]);
        out.truncate(at + n);
    }
}

/// `input` (at `from` Hz, one whole sound) at `to` Hz, at the best quality,
/// with nothing held back: as many samples as its duration at `to`.
#[must_use]
pub fn whole(input: &[f32], from: u32, to: u32) -> Vec<f32> {
    if from == to || from == 0 || to == 0 {
        return input.to_vec();
    }
    let config = ResamplerConfig {
        quality: Quality::Best,
        ..ResamplerConfig::new(from, to, 1)
    };
    let Ok(mut r) = fast_audio_resampler::Resampler::<f32>::new(config) else {
        return input.to_vec();
    };
    let mut out = Vec::with_capacity(r.required_output_capacity(input.len()) + 64);
    if r.process(input, &mut out).is_err() || r.finish(&mut out).is_err() {
        return input.to_vec();
    }
    out.truncate(input.len() * to as usize / from as usize);
    out
}

#[cfg(test)]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
mod tests {
    use super::*;

    fn tone(hz: f64, rate: u32, n: usize, from: usize) -> Vec<i16> {
        (from..from + n)
            .map(|i| {
                (8000.0 * (2.0 * core::f64::consts::PI * hz * i as f64 / f64::from(rate)).sin())
                    as i16
            })
            .collect()
    }

    fn rms(s: &[i16]) -> f64 {
        (s.iter().map(|&x| f64::from(x).powi(2)).sum::<f64>() / s.len().max(1) as f64).sqrt()
    }

    #[test]
    fn rates() {
        assert!(Resampler::new(44_100, 8000).is_err());
        assert!(Resampler::new(8000, 0).is_err());
        assert!(Resampler::new(8000, 48_000).is_ok());
    }

    /// Every pair: each 20 ms frame gives exactly 20 ms out, and a tone in
    /// the pass band keeps its level once the filter has filled.
    #[test]
    fn whole_frames_and_level_for_every_pair() {
        let rates = [8000, 16_000, 24_000, 48_000];
        for from in rates {
            for to in rates {
                let mut r = Resampler::new(from, to).unwrap();
                let (n, m) = (from as usize / 50, to as usize / 50);
                let mut out = vec![0; m];
                let mut last = Vec::new();
                for k in 0..25 {
                    let x = tone(1000.0, from, n, k * n);
                    assert_eq!(r.out_len(n), m, "{from}->{to}");
                    assert_eq!(r.process(&x, &mut out), m, "{from}->{to}");
                    last.clone_from(&out);
                }
                let want = rms(&tone(1000.0, to, m, 0));
                let got = rms(&last);
                assert!(
                    (got / want - 1.0).abs() < 0.05,
                    "{from}->{to}: {want} -> {got}"
                );
            }
        }
    }

    /// Odd-sized pieces add up to the duration of the whole, and give the
    /// same samples as whole frames.
    #[test]
    fn pieces_add_up() {
        let x = tone(700.0, 16_000, 16_000, 0);
        let run = |piece: usize| {
            let mut r = Resampler::new(16_000, 24_000).unwrap();
            let mut out = Vec::new();
            for c in x.chunks(piece) {
                r.process_into(c, &mut out);
            }
            out
        };
        let whole = run(320);
        assert_eq!(whole.len(), 24_000);
        assert_eq!(run(37), whole);
    }

    /// A short output buffer loses the overflow but keeps the stream's
    /// timing.
    #[test]
    fn short_output_keeps_timing() {
        let mut r = Resampler::new(8000, 16_000).unwrap();
        let mut out = [0; 100];
        assert_eq!(r.process(&[0; 160], &mut out), 100);
        assert_eq!(r.out_len(160), 320);
    }

    /// A whole sound comes out as long as its duration, not shifted.
    #[test]
    fn whole_sounds() {
        let x: Vec<f32> = (0..44_100)
            .map(|i| (2.0 * core::f32::consts::PI * 440.0 * i as f32 / 44_100.0).sin())
            .collect();
        let y = whole(&x, 44_100, 8000);
        assert!(y.len().abs_diff(8000) <= 1, "{}", y.len());
        let peak = y[100..7900].iter().fold(0f32, |m, v| m.max(v.abs()));
        assert!((peak - 1.0).abs() < 0.05, "{peak}");
    }
}
