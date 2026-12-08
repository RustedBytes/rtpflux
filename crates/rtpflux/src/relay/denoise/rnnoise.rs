//! The `rnnoise` engine: `RNNoise` (`nnnoiseless`, a pure-Rust port) on
//! 10 ms frames at 48 kHz. Audio at 8, 16 or 24 kHz is brought to 48 kHz
//! and back ([`crate::resample`]); 48 kHz audio goes straight through.
//! The resamplers keep their history between packets, so the stream stays
//! continuous; the output lags the input by about 10 ms (`RNNoise`'s
//! overlap) plus a few ms of filtering.
//!
//! The state is made when the leg is set up. Processing a packet does not
//! allocate: the FFT scratch is a per-thread buffer that `nnnoiseless`'s
//! FFT allocates on its first use in a worker and keeps.

use crate::resample::Resampler;
use nnnoiseless::DenoiseState;

/// Samples of one `RNNoise` frame (10 ms at 48 kHz).
const FRAME: usize = DenoiseState::FRAME_SIZE;

/// `RNNoise` on one stream.
pub(crate) struct Rnnoise {
    /// Samples of 10 ms at the stream's rate.
    chunk: usize,
    /// To 48 kHz and back ([`crate::resample`]; copies for 48 kHz audio).
    up: Resampler,
    down: Resampler,
    wide: [i16; FRAME],
    state: Box<DenoiseState<'static>>,
    frame_in: [f32; FRAME],
    frame_out: [f32; FRAME],
}

impl core::fmt::Debug for Rnnoise {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rnnoise")
            .field("chunk", &self.chunk)
            .finish_non_exhaustive()
    }
}

impl Rnnoise {
    /// A denoiser for audio at `rate` Hz: `None` unless it is 8000,
    /// 16000, 24000 or 48000.
    pub(super) fn new(rate: u32) -> Option<Self> {
        Some(Rnnoise {
            chunk: rate as usize / 100,
            up: Resampler::new(rate, 48_000).ok()?,
            down: Resampler::new(48_000, rate).ok()?,
            wide: [0; FRAME],
            state: DenoiseState::new(),
            frame_in: [0.0; FRAME],
            frame_out: [0.0; FRAME],
        })
    }

    /// Samples of 10 ms at the audio's rate.
    pub(super) fn chunk(&self) -> usize {
        self.chunk
    }

    /// Denoise `pcm` in place. Only whole 10 ms frames are processed: a
    /// packet of another length (2.5 or 5 ms Opus) passes unchanged.
    pub(super) fn process(&mut self, pcm: &mut [i16]) {
        let chunk = self.chunk;
        if pcm.is_empty() || !pcm.len().is_multiple_of(chunk) {
            return;
        }
        for part in pcm.chunks_exact_mut(chunk) {
            // 10 ms in, exactly 10 ms (480 samples) at 48 kHz.
            self.up.process(part, &mut self.wide);
            for (f, &x) in self.frame_in.iter_mut().zip(&self.wide) {
                *f = f32::from(x);
            }
            self.state
                .process_frame(&mut self.frame_out[..], &self.frame_in[..]);
            for (w, &y) in self.wide.iter_mut().zip(&self.frame_out) {
                #[allow(clippy::cast_possible_truncation)]
                {
                    *w = y.round().clamp(-32_768.0, 32_767.0) as i16;
                }
            }
            self.down.process(&self.wide, part);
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
            assert!(Rnnoise::new(rate).is_some(), "{rate}");
        }
        assert!(Rnnoise::new(44_100).is_none());
    }

    /// Steady noise alone is taken down by a large factor, at both rates.
    #[test]
    fn steady_noise_is_suppressed() {
        for rate in [8000, 16_000, 24_000, 48_000] {
            let mut d = Rnnoise::new(rate).unwrap();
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
        let mut d = Rnnoise::new(8000).unwrap();
        let mut p = vec![1000i16; 40];
        d.process(&mut p);
        assert!(p.iter().all(|&s| s == 1000));
    }
}
