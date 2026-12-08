//! Noise suppression of one side's audio (`denoise`, and recordings'
//! `[recording] denoise`): `RNNoise` (`nnnoiseless`, a pure-Rust port) on
//! 10 ms frames at 48 kHz. Audio at 8, 16 or 24 kHz is raised to 48 kHz by
//! a polyphase low-pass filter, denoised, and brought back down by a
//! low-pass filter and decimation; 48 kHz audio goes straight through.
//! Every filter keeps its history between packets, so the stream stays
//! continuous; the output lags the input by about 10 ms (`RNNoise`'s
//! overlap) plus a millisecond of filtering.
//!
//! The state is made when the leg is set up. Processing a packet does not
//! allocate: the FFT scratch is a per-thread buffer that `nnnoiseless`'s
//! FFT allocates on its first use in a worker and keeps.

use nnnoiseless::DenoiseState;

/// Taps per phase of the upsampler.
const TAPS_PER_PHASE: usize = 16;
/// Most filter taps: 48 kHz from 8 kHz (factor 6).
const MAX_TAPS: usize = 6 * TAPS_PER_PHASE;
/// Samples of one `RNNoise` frame (10 ms at 48 kHz).
const FRAME: usize = DenoiseState::FRAME_SIZE;

/// The denoiser of one leg.
pub(crate) struct Denoiser {
    /// 48 kHz over the audio's rate: 6 (8 kHz), 3 (16 kHz), 2 (24 kHz) or
    /// 1 (48 kHz, no filtering).
    factor: usize,
    /// Low-pass taps of length `factor * TAPS_PER_PHASE`, for both
    /// directions (the upsampler scales by `factor`).
    taps: [f32; MAX_TAPS],
    /// The upsampler's latest input samples, newest first.
    up_history: [f32; TAPS_PER_PHASE],
    /// The downsampler's latest 48 kHz samples, twice over (`at` and
    /// `at + taps`), so a window is always one contiguous slice.
    down_history: [f32; 2 * MAX_TAPS],
    at: usize,
    state: Box<DenoiseState<'static>>,
    frame_in: [f32; FRAME],
    frame_out: [f32; FRAME],
}

impl core::fmt::Debug for Denoiser {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Denoiser")
            .field("factor", &self.factor)
            .finish_non_exhaustive()
    }
}

impl Denoiser {
    /// A denoiser for audio at `rate` Hz: `None` unless it is 8000,
    /// 16000, 24000 or 48000.
    pub(crate) fn new(rate: u32) -> Option<Self> {
        let factor = match rate {
            8000 => 6,
            16_000 => 3,
            24_000 => 2,
            48_000 => 1,
            _ => return None,
        };
        let n = factor * TAPS_PER_PHASE;
        // Cut off at 45% of the low rate (3.6 kHz for 8 kHz audio), as a
        // fraction of 48 kHz; Hann-windowed, unity gain at DC.
        #[allow(clippy::cast_precision_loss)]
        let cutoff = 0.45 / factor as f64;
        #[allow(clippy::cast_precision_loss)]
        let center = (n - 1) as f64 / 2.0;
        let mut raw = [0f64; MAX_TAPS];
        let mut sum = 0.0;
        for (i, t) in raw.iter_mut().take(n).enumerate() {
            #[allow(clippy::cast_precision_loss)]
            let x = i as f64 - center;
            let sinc = if x == 0.0 {
                2.0 * cutoff
            } else {
                (2.0 * core::f64::consts::PI * cutoff * x).sin() / (core::f64::consts::PI * x)
            };
            #[allow(clippy::cast_precision_loss)]
            let window =
                0.5 - 0.5 * (2.0 * core::f64::consts::PI * i as f64 / (n - 1) as f64).cos();
            *t = sinc * window;
            sum += *t;
        }
        let mut taps = [0f32; MAX_TAPS];
        for (t, r) in taps.iter_mut().zip(raw).take(n) {
            #[allow(clippy::cast_possible_truncation)]
            {
                *t = (r / sum) as f32;
            }
        }
        Some(Denoiser {
            factor,
            taps,
            up_history: [0.0; TAPS_PER_PHASE],
            down_history: [0.0; 2 * MAX_TAPS],
            at: 0,
            state: DenoiseState::new(),
            frame_in: [0.0; FRAME],
            frame_out: [0.0; FRAME],
        })
    }

    /// Samples of 10 ms at the audio's rate.
    pub(crate) fn chunk(&self) -> usize {
        FRAME / self.factor
    }

    /// Denoise `pcm` in place. Only whole 10 ms frames are processed: a
    /// packet of another length (2.5 or 5 ms Opus) passes unchanged.
    pub(crate) fn process(&mut self, pcm: &mut [i16]) {
        let chunk = self.chunk();
        if pcm.is_empty() || !pcm.len().is_multiple_of(chunk) {
            return;
        }
        for part in pcm.chunks_exact_mut(chunk) {
            self.up(part);
            let Denoiser {
                state,
                frame_in,
                frame_out,
                ..
            } = self;
            state.process_frame(&mut frame_out[..], &frame_in[..]);
            self.down(part);
        }
    }

    /// Raise `part` into `frame_in`: each input sample gives `factor`
    /// output samples, one per phase of the filter.
    fn up(&mut self, part: &[i16]) {
        let factor = self.factor;
        if factor == 1 {
            for (o, &x) in self.frame_in.iter_mut().zip(part) {
                *o = f32::from(x);
            }
            return;
        }
        #[allow(clippy::cast_precision_loss)]
        let gain = factor as f32;
        for (k, &x) in part.iter().enumerate() {
            self.up_history.copy_within(..TAPS_PER_PHASE - 1, 1);
            self.up_history[0] = f32::from(x);
            for p in 0..factor {
                let y: f32 = self
                    .up_history
                    .iter()
                    .enumerate()
                    .map(|(j, s)| self.taps[p + j * factor] * s)
                    .sum();
                self.frame_in[k * factor + p] = y * gain;
            }
        }
    }

    /// Filter `frame_out` and keep every `factor`-th sample, into `part`.
    fn down(&mut self, part: &mut [i16]) {
        let factor = self.factor;
        if factor == 1 {
            for (o, &y) in part.iter_mut().zip(&self.frame_out) {
                #[allow(clippy::cast_possible_truncation)]
                {
                    *o = y.round().clamp(-32_768.0, 32_767.0) as i16;
                }
            }
            return;
        }
        let n = factor * TAPS_PER_PHASE;
        for (k, o) in part.iter_mut().enumerate() {
            for &s in &self.frame_out[k * factor..(k + 1) * factor] {
                self.at = if self.at == 0 { n - 1 } else { self.at - 1 };
                self.down_history[self.at] = s;
                self.down_history[self.at + n] = s;
            }
            // Newest first, as the taps are symmetric.
            let y: f32 = self.down_history[self.at..self.at + n]
                .iter()
                .zip(&self.taps[..n])
                .map(|(s, t)| s * t)
                .sum();
            #[allow(clippy::cast_possible_truncation)]
            {
                *o = y.round().clamp(-32_768.0, 32_767.0) as i16;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    fn rms(s: &[i16]) -> f64 {
        (s.iter().map(|&x| f64::from(x).powi(2)).sum::<f64>() / s.len() as f64).sqrt()
    }

    /// Low-pass noise (a fan, a road): white noise from a linear
    /// congruential generator through a one-pole filter. (`RNNoise` keeps
    /// loud white noise, which it takes for fricatives.)
    fn noise(n: usize, amplitude: f64, seed: &mut u32, prev: &mut f64) -> Vec<i16> {
        (0..n)
            .map(|_| {
                *seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let u = f64::from(*seed >> 8) / f64::from(1u32 << 24) - 0.5;
                *prev = 0.9 * *prev + 0.1 * u * 2.0 * amplitude * 4.0;
                *prev as i16
            })
            .collect()
    }

    #[test]
    fn rates() {
        for rate in [8000, 16_000, 24_000, 48_000] {
            assert!(Denoiser::new(rate).is_some(), "{rate}");
        }
        assert!(Denoiser::new(44_100).is_none());
    }

    /// Steady noise alone is taken down by a large factor, at both rates.
    #[test]
    fn steady_noise_is_suppressed() {
        for rate in [8000, 16_000, 24_000, 48_000] {
            let mut d = Denoiser::new(rate).unwrap();
            let per_packet = rate as usize / 50;
            let (mut seed, mut prev) = (7, 0.0);
            let mut last = Vec::new();
            for _ in 0..150 {
                let mut p = noise(per_packet, 2000.0, &mut seed, &mut prev);
                let before = rms(&p);
                d.process(&mut p);
                last.push((before, rms(&p)));
            }
            // After three seconds of it.
            let (before, after): (f64, f64) = last[100..]
                .iter()
                .fold((0.0, 0.0), |(a, b), (x, y)| (a + x, b + y));
            assert!(after < before / 30.0, "{rate}: {before} -> {after}");
        }
    }

    /// A packet of no whole 10 ms passes unchanged.
    #[test]
    fn partial_frames_pass() {
        let mut d = Denoiser::new(8000).unwrap();
        let mut p = vec![1000i16; 40];
        d.process(&mut p);
        assert!(p.iter().all(|&s| s == 1000));
    }
}
