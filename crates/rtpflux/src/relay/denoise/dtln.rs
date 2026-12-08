//! The `dtln` engine: DTLN (Dual-signal Transformation LSTM Network,
//! Westhausen & Meyer, 2020) with the pretrained models of `breizhn/DTLN`
//! (MIT; `models/dtln/`), as `DataDog/dtln-rs` runs them, but with `tract`
//! instead of TensorFlow Lite, so the relay stays pure Rust.
//!
//! At 16 kHz, every 128 new samples (8 ms): the last 512 (32 ms) go
//! through a real FFT; the first network gives a mask for the magnitudes;
//! the masked spectrum goes back to time; the second network refines that
//! frame; frames are overlapped and added. Both networks carry their LSTM
//! states from frame to frame.
//!
//! 8 kHz audio is raised to 16 kHz and brought back down, 48 kHz audio is
//! lowered and raised again ([`super::filter`]). The stream is any length
//! per call: what comes out is as long as what went in, about 32 ms later
//! (a block of buffering and the 24 ms the frames overlap).
//!
//! The networks are loaded (parsed and optimised) once per process, on
//! first use or by [`preload`]; each stream has its own states. Running
//! them allocates a few small tensors per 8 ms block.

use super::filter::{Down, Up};
use realfft::num_complex::Complex;
use realfft::{ComplexToReal, RealFftPlanner, RealToComplex};
use std::collections::VecDeque;
use std::sync::{Arc, OnceLock};
use tract_onnx::prelude::{
    DatumExt, Framework, InferenceModelExt, IntoRunnable, IntoTensor, Tensor, TypedSimplePlan, tvec,
};

/// Samples of a frame (32 ms at 16 kHz).
const BLOCK: usize = 512;
/// New samples per frame (8 ms).
const SHIFT: usize = 128;
/// Magnitudes of a frame.
const BINS: usize = BLOCK / 2 + 1;
/// The shape of each network's LSTM states.
const STATES: [usize; 4] = [1, 2, 128, 2];

const MODEL_1: &[u8] = include_bytes!("../../../models/dtln/model_1.onnx");
const MODEL_2: &[u8] = include_bytes!("../../../models/dtln/model_2.onnx");

/// The networks and FFTs, shared by every stream.
struct Shared {
    mask: Arc<TypedSimplePlan>,
    refine: Arc<TypedSimplePlan>,
    forward: Arc<dyn RealToComplex<f32>>,
    inverse: Arc<dyn ComplexToReal<f32>>,
}

static SHARED: OnceLock<Option<Shared>> = OnceLock::new();

/// One network, for an input of `len` values.
fn load(bytes: &[u8], len: usize) -> tract_onnx::prelude::TractResult<Arc<TypedSimplePlan>> {
    tract_onnx::onnx()
        .model_for_read(&mut std::io::Cursor::new(bytes))?
        .with_input_fact(0, f32::fact([1, 1, len]).into())?
        .with_input_fact(1, f32::fact(STATES).into())?
        .into_optimized()?
        .into_runnable()
}

fn shared() -> Option<&'static Shared> {
    SHARED
        .get_or_init(|| {
            let loaded = load(MODEL_1, BINS).and_then(|m| Ok((m, load(MODEL_2, BLOCK)?)));
            match loaded {
                Ok((mask, refine)) => {
                    let mut planner = RealFftPlanner::<f32>::new();
                    Some(Shared {
                        mask,
                        refine,
                        forward: planner.plan_fft_forward(BLOCK),
                        inverse: planner.plan_fft_inverse(BLOCK),
                    })
                }
                Err(e) => {
                    log::error!("denoise: the DTLN models do not load: {e}");
                    None
                }
            }
        })
        .as_ref()
}

/// Load the networks now (at start-up), so the first call that denoises
/// does not wait for them. Returns whether they loaded.
pub(super) fn preload() -> bool {
    shared().is_some()
}

/// A rate change to or from 16 kHz.
#[derive(Debug)]
enum Conv {
    Same,
    Up(Up),
    Down(Down),
}

impl Conv {
    fn process(&mut self, input: &[f32], out: &mut Vec<f32>) {
        match self {
            Conv::Same => out.extend_from_slice(input),
            Conv::Up(u) => u.process(input, out),
            Conv::Down(d) => d.process(input, out),
        }
    }
}

/// DTLN on one stream.
pub(crate) struct Dtln {
    shared: &'static Shared,
    to_16k: Conv,
    from_16k: Conv,
    /// 16 kHz samples short of a block's shift.
    pending: Vec<f32>,
    frame_in: [f32; BLOCK],
    frame_out: [f32; BLOCK],
    states: [Tensor; 2],
    spectrum: Vec<Complex<f32>>,
    magnitudes: Vec<f32>,
    time: Vec<f32>,
    scratch: Vec<f32>,
    /// Work buffers: the input as floats, at 16 kHz, the output at 16 kHz
    /// and at the stream's rate.
    input: Vec<f32>,
    at_16k: Vec<f32>,
    out_16k: Vec<f32>,
    output: Vec<f32>,
    /// Denoised samples at the stream's rate, not given out yet.
    ready: VecDeque<i16>,
    latency: usize,
}

impl core::fmt::Debug for Dtln {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Dtln")
            .field("latency", &self.latency)
            .finish_non_exhaustive()
    }
}

impl Dtln {
    /// DTLN for audio at `rate` (8000, 16000 or 48000) Hz; `None` for
    /// another rate, or when the networks do not load.
    pub(super) fn new(rate: u32) -> Option<Self> {
        let (to_16k, from_16k) = match rate {
            8000 => (Conv::Up(Up::new(2)), Conv::Down(Down::new(2))),
            16_000 => (Conv::Same, Conv::Same),
            48_000 => (Conv::Down(Down::new(3)), Conv::Up(Up::new(3))),
            _ => return None,
        };
        let shared = shared()?;
        let rate = rate as usize;
        // Silence given out first, so that whatever the rate changes round
        // off, a call always has as many samples out as in: a shift and a
        // little more, at the stream's rate.
        let prefill = (SHIFT + 2) * rate / 16_000;
        let states = [
            Tensor::zero::<f32>(&STATES).ok()?,
            Tensor::zero::<f32>(&STATES).ok()?,
        ];
        Some(Dtln {
            shared,
            to_16k,
            from_16k,
            pending: Vec::with_capacity(2 * SHIFT),
            frame_in: [0.0; BLOCK],
            frame_out: [0.0; BLOCK],
            states,
            spectrum: shared.forward.make_output_vec(),
            magnitudes: vec![0.0; BINS],
            time: vec![0.0; BLOCK],
            scratch: vec![0.0; BLOCK],
            input: Vec::new(),
            at_16k: Vec::new(),
            out_16k: Vec::new(),
            output: Vec::new(),
            ready: core::iter::repeat_n(0, prefill).collect(),
            // The prefill, the frames' overlap, and the filters' delay.
            latency: prefill + (BLOCK - SHIFT + 32) * rate / 16_000,
        })
    }

    /// Samples held back (silence after the end brings them out).
    pub(super) fn latency(&self) -> usize {
        self.latency
    }

    /// Replace `pcm` by as many denoised samples (delayed).
    pub(super) fn process(&mut self, pcm: &mut [i16]) {
        self.input.clear();
        self.input
            .extend(pcm.iter().map(|&s| f32::from(s) / 32_768.0));
        self.at_16k.clear();
        self.to_16k.process(&self.input, &mut self.at_16k);
        self.out_16k.clear();
        let mut taken = 0;
        while self.pending.len() + (self.at_16k.len() - taken) >= SHIFT {
            let need = SHIFT - self.pending.len();
            self.pending
                .extend_from_slice(&self.at_16k[taken..taken + need]);
            taken += need;
            self.frame_in.copy_within(SHIFT.., 0);
            self.frame_in[BLOCK - SHIFT..].copy_from_slice(&self.pending);
            self.pending.clear();
            self.frame();
            self.out_16k.extend_from_slice(&self.frame_out[..SHIFT]);
        }
        self.pending.extend_from_slice(&self.at_16k[taken..]);
        self.output.clear();
        self.from_16k.process(&self.out_16k, &mut self.output);
        #[allow(clippy::cast_possible_truncation)]
        self.ready.extend(
            self.output
                .iter()
                .map(|y| (y * 32_768.0).round().clamp(-32_768.0, 32_767.0) as i16),
        );
        for s in pcm {
            *s = self.ready.pop_front().unwrap_or(0);
        }
    }

    /// One frame: `frame_in` (the latest 512 samples) through both
    /// networks, overlapped and added into `frame_out`, whose first 128
    /// samples are then complete. If a network fails, the frame passes
    /// unchanged.
    fn frame(&mut self) {
        self.frame_out.copy_within(SHIFT.., 0);
        self.frame_out[BLOCK - SHIFT..].fill(0.0);
        match self.networks() {
            Some(()) => {
                for (o, t) in self.frame_out.iter_mut().zip(&self.time) {
                    *o += t;
                }
            }
            None => {
                // What is due out now, unprocessed: the frame's oldest
                // shift.
                self.frame_out[..SHIFT].copy_from_slice(&self.frame_in[..SHIFT]);
            }
        }
    }

    /// Run the networks on `frame_in`; the refined frame into `time`.
    fn networks(&mut self) -> Option<()> {
        let sh = self.shared;
        self.scratch.copy_from_slice(&self.frame_in);
        sh.forward
            .process(&mut self.scratch, &mut self.spectrum)
            .ok()?;
        for (m, c) in self.magnitudes.iter_mut().zip(&self.spectrum) {
            *m = c.norm();
        }
        let magnitudes = Tensor::from_shape(&[1, 1, BINS], &self.magnitudes).ok()?;
        let out = sh
            .mask
            .run(tvec!(magnitudes.into(), self.states[0].clone().into()))
            .ok()?;
        let mask = out
            .first()?
            .try_as_plain_ram()
            .ok()?
            .as_slice::<f32>()
            .ok()?;
        for (c, m) in self.spectrum.iter_mut().zip(mask) {
            *c *= *m;
        }
        let state = out.get(1)?.clone().into_tensor();
        // The ends of a real signal's spectrum are real.
        self.spectrum[0].im = 0.0;
        self.spectrum[BINS - 1].im = 0.0;
        sh.inverse
            .process(&mut self.spectrum, &mut self.time)
            .ok()?;
        #[allow(clippy::cast_precision_loss)]
        let scale = 1.0 / BLOCK as f32;
        for t in &mut self.time {
            *t *= scale;
        }
        let frame = Tensor::from_shape(&[1, 1, BLOCK], &self.time).ok()?;
        let out2 = sh
            .refine
            .run(tvec!(frame.into(), self.states[1].clone().into()))
            .ok()?;
        let refined = out2
            .first()?
            .try_as_plain_ram()
            .ok()?
            .as_slice::<f32>()
            .ok()?;
        self.time.copy_from_slice(refined.get(..BLOCK)?);
        self.states[1] = out2.get(1)?.clone().into_tensor();
        self.states[0] = state;
        Some(())
    }
}

#[cfg(test)]
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    fn rms(s: &[i16]) -> f64 {
        (s.iter().map(|&x| f64::from(x).powi(2)).sum::<f64>() / s.len().max(1) as f64).sqrt()
    }

    /// Low-pass noise.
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

    /// Steady noise is taken down at every rate, in packets of any length,
    /// and each call gives out as many samples as it took.
    #[test]
    fn steady_noise_is_suppressed() {
        for rate in [8000, 16_000, 48_000] {
            let mut d = Dtln::new(rate).unwrap();
            let (mut seed, mut prev) = (7, 0.0);
            let (mut before, mut after) = (0.0, 0.0);
            for k in 0..200 {
                // 10, 20 and 30 ms packets in turn, and an odd one.
                let n = [
                    rate as usize / 100,
                    rate as usize / 50,
                    rate as usize * 3 / 100,
                    7,
                ][k % 4];
                let mut p = noise(n, 2000.0, &mut seed, &mut prev);
                let raw = rms(&p);
                d.process(&mut p);
                assert_eq!(p.len(), n);
                if k >= 100 {
                    before += raw;
                    after += rms(&p);
                }
            }
            assert!(after < before / 10.0, "{rate}: {before} -> {after}");
        }
    }

    /// Silence gives silence; 24 kHz is not taken.
    #[test]
    fn silence_stays_silent_and_rates_are_checked() {
        assert!(Dtln::new(24_000).is_none());
        let mut d = Dtln::new(16_000).unwrap();
        let mut p = vec![0i16; 1600];
        d.process(&mut p);
        assert!(p.iter().all(|&s| s.abs() <= 1));
        assert!(d.latency() > 0);
    }
}
