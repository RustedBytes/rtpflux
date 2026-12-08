//! Noise suppression of recordings (`[recording] denoise`): each party's
//! audio (a call's caller and callee, a mixer's mix or a participant's
//! track) goes through `RNNoise` ([`crate::relay::denoise::Denoiser`])
//! when it is converted, before AGC and before the parties are mixed into
//! mono.
//!
//! `RNNoise` takes whole 10 ms frames, so each party's audio is delayed by
//! one frame (10 ms, silence at the start) besides `RNNoise`'s own lag;
//! every party is delayed alike, so they stay in step. The last partial
//! frame is flushed with silence.

use super::encode::Pcm;
use crate::relay::denoise::Denoiser;
use std::collections::VecDeque;

/// One party's audio, denoised as a stream.
pub(super) struct Stream {
    denoiser: Denoiser,
    /// Samples waiting for a whole frame.
    pending: Vec<i16>,
    /// Denoised samples not given out yet.
    ready: VecDeque<i16>,
}

impl Stream {
    /// A stream of audio at `rate` Hz: `None` for a rate `RNNoise` cannot
    /// be brought to (8, 16, 24 and 48 kHz can).
    pub(super) fn new(rate: u32) -> Option<Self> {
        let denoiser = Denoiser::new(rate)?;
        let chunk = denoiser.chunk();
        Some(Stream {
            pending: Vec::with_capacity(chunk),
            // One frame of delay: whatever comes in, as much goes out.
            ready: core::iter::repeat_n(0, chunk).collect(),
            denoiser,
        })
    }

    /// The samples it holds back: one frame.
    pub(super) fn delay(&self) -> usize {
        self.denoiser.chunk()
    }

    /// Replace `samples` by as many denoised ones (one frame later).
    pub(super) fn process(&mut self, samples: &mut [i16]) {
        let chunk = self.denoiser.chunk();
        for &s in &*samples {
            self.pending.push(s);
            if self.pending.len() == chunk {
                self.denoiser.process(&mut self.pending);
                self.ready.extend(self.pending.drain(..));
            }
        }
        for s in samples {
            *s = self.ready.pop_front().unwrap_or(0);
        }
    }

    /// The audio still held back, once the input has ended: the partial
    /// frame filled with silence.
    pub(super) fn flush(&mut self, out: &mut Vec<i16>) {
        if !self.pending.is_empty() {
            let chunk = self.denoiser.chunk();
            let held = self.pending.len();
            self.pending.resize(chunk, 0);
            self.denoiser.process(&mut self.pending);
            self.ready.extend(self.pending.drain(..held));
        }
        out.extend(self.ready.drain(..));
    }
}

/// A source of interleaved PCM with each channel denoised (a mixer
/// recording: its mix, or a track).
pub(super) struct Denoised<P> {
    pub(super) inner: P,
    channels: usize,
    streams: Vec<Stream>,
    block: Vec<i16>,
    side: Vec<i16>,
    /// The flushed tail (interleaved), given out after the end.
    tail: VecDeque<i16>,
    ended: bool,
}

impl<P: Pcm> Denoised<P> {
    /// `inner` with each of its `channels` denoised; with `on` false (or a
    /// rate `RNNoise` cannot take), `inner` as it is.
    pub(super) fn new(inner: P, channels: usize, rate: u32, on: bool) -> Self {
        let streams = if on {
            (0..channels).map_while(|_| Stream::new(rate)).collect()
        } else {
            Vec::new()
        };
        Denoised {
            inner,
            channels: channels.max(1),
            streams,
            block: Vec::new(),
            side: Vec::new(),
            tail: VecDeque::new(),
            ended: false,
        }
    }
}

impl<P: Pcm> Pcm for Denoised<P> {
    fn fill(&mut self, frames: usize, out: &mut Vec<i16>) -> usize {
        if self.streams.len() != self.channels {
            return self.inner.fill(frames, out);
        }
        if !self.ended {
            self.block.clear();
            let n = self.inner.fill(frames, &mut self.block);
            if n > 0 {
                let c = self.channels;
                for (k, stream) in self.streams.iter_mut().enumerate() {
                    self.side.clear();
                    self.side
                        .extend(self.block.iter().skip(k).step_by(c).take(n));
                    stream.process(&mut self.side);
                    for (i, &s) in self.side.iter().enumerate() {
                        self.block[i * c + k] = s;
                    }
                }
                out.extend_from_slice(&self.block[..n * c]);
                return n;
            }
            self.ended = true;
            let mut sides: Vec<Vec<i16>> = Vec::with_capacity(self.channels);
            for stream in &mut self.streams {
                let mut v = Vec::new();
                stream.flush(&mut v);
                sides.push(v);
            }
            let len = sides.iter().map(Vec::len).min().unwrap_or(0);
            for i in 0..len {
                for side in &sides {
                    self.tail.push_back(side[i]);
                }
            }
        }
        let n = frames.min(self.tail.len() / self.channels);
        out.extend(self.tail.drain(..n * self.channels));
        n
    }
}

#[cfg(test)]
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    /// Low-pass noise on the left, silence on the right, in blocks.
    struct Noise {
        left: usize,
        seed: u32,
        prev: f64,
    }

    impl Pcm for Noise {
        fn fill(&mut self, frames: usize, out: &mut Vec<i16>) -> usize {
            let n = frames.min(self.left);
            for _ in 0..n {
                self.seed = self
                    .seed
                    .wrapping_mul(1_664_525)
                    .wrapping_add(1_013_904_223);
                let u = f64::from(self.seed >> 8) / f64::from(1u32 << 24) - 0.5;
                self.prev = 0.9 * self.prev + 0.8 * u * 2000.0;
                out.extend_from_slice(&[self.prev as i16, 0]);
            }
            self.left -= n;
            n
        }
    }

    fn energy(s: impl Iterator<Item = i16>) -> f64 {
        s.map(|x| f64::from(x).powi(2)).sum()
    }

    /// Every frame comes out (one block of 10 ms later, the tail
    /// flushed), and the noise is taken down.
    #[test]
    fn every_frame_comes_out_and_noise_goes() {
        let frames = 16_000 * 3 + 37;
        let mut raw = Vec::new();
        let mut src = Noise {
            left: frames,
            seed: 3,
            prev: 0.0,
        };
        while src.fill(333, &mut raw) > 0 {}
        let mut d = Denoised::new(
            Noise {
                left: frames,
                seed: 3,
                prev: 0.0,
            },
            2,
            16_000,
            true,
        );
        let mut out = Vec::new();
        while d.fill(333, &mut out) > 0 {}
        assert_eq!(
            out.len(),
            2 * (frames + 160),
            "a frame of delay, nothing lost"
        );
        let late = |v: &[i16]| energy(v[2 * 16_000..2 * frames].iter().step_by(2).copied());
        assert!(
            late(&out) < late(&raw) / 10.0,
            "{} -> {}",
            late(&raw),
            late(&out)
        );
        assert!(
            out.iter().skip(1).step_by(2).all(|&s| s == 0),
            "silence stays silent"
        );
    }

    #[test]
    fn off_passes_through() {
        let mut raw = Vec::new();
        let mut src = Noise {
            left: 1000,
            seed: 3,
            prev: 0.0,
        };
        while src.fill(100, &mut raw) > 0 {}
        let mut d = Denoised::new(
            Noise {
                left: 1000,
                seed: 3,
                prev: 0.0,
            },
            2,
            8000,
            false,
        );
        let mut out = Vec::new();
        while d.fill(100, &mut out) > 0 {}
        assert_eq!(out, raw);
    }
}
