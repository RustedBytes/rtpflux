//! Integer-ratio rate changes of a stream, sample by sample (any number of
//! samples per call): a windowed-sinc low-pass filter in polyphase form for
//! raising, the same filter and decimation for lowering. Each keeps its
//! history, so one stream's packets join without clicks.

/// Taps per phase.
const TAPS_PER_PHASE: usize = 16;

/// A low-pass filter cutting at 45% of the lower rate, `factor` phases of
/// `TAPS_PER_PHASE` taps, unity gain at DC.
fn taps(factor: usize) -> Vec<f32> {
    let n = factor * TAPS_PER_PHASE;
    #[allow(clippy::cast_precision_loss)]
    let cutoff = 0.45 / factor as f64;
    #[allow(clippy::cast_precision_loss)]
    let center = (n - 1) as f64 / 2.0;
    let raw: Vec<f64> = (0..n)
        .map(|i| {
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
            sinc * window
        })
        .collect();
    let sum: f64 = raw.iter().sum();
    #[allow(clippy::cast_possible_truncation)]
    raw.iter().map(|t| (t / sum) as f32).collect()
}

/// Raises a stream's rate by `factor`.
#[derive(Debug)]
pub(super) struct Up {
    factor: usize,
    taps: Vec<f32>,
    /// The latest input samples, newest first.
    history: [f32; TAPS_PER_PHASE],
}

impl Up {
    pub(super) fn new(factor: usize) -> Self {
        Up {
            factor,
            taps: taps(factor),
            history: [0.0; TAPS_PER_PHASE],
        }
    }

    /// Append `factor` samples to `out` for each of `input`.
    pub(super) fn process(&mut self, input: &[f32], out: &mut Vec<f32>) {
        let factor = self.factor;
        #[allow(clippy::cast_precision_loss)]
        let gain = factor as f32;
        for &x in input {
            self.history.copy_within(..TAPS_PER_PHASE - 1, 1);
            self.history[0] = x;
            for p in 0..factor {
                let y: f32 = self
                    .history
                    .iter()
                    .enumerate()
                    .map(|(j, s)| self.taps[p + j * factor] * s)
                    .sum();
                out.push(y * gain);
            }
        }
    }
}

/// Lowers a stream's rate by `factor`.
#[derive(Debug)]
pub(super) struct Down {
    factor: usize,
    taps: Vec<f32>,
    /// The latest input samples, twice over (`at` and `at + taps`), so a
    /// window is always one contiguous slice.
    history: Vec<f32>,
    at: usize,
    /// Input samples since the last output.
    phase: usize,
}

impl Down {
    pub(super) fn new(factor: usize) -> Self {
        let taps = taps(factor);
        Down {
            factor,
            history: vec![0.0; 2 * taps.len()],
            taps,
            at: 0,
            phase: 0,
        }
    }

    /// Append one sample to `out` for every `factor` of `input` (counting
    /// on from the previous call).
    pub(super) fn process(&mut self, input: &[f32], out: &mut Vec<f32>) {
        let n = self.taps.len();
        for &x in input {
            self.at = if self.at == 0 { n - 1 } else { self.at - 1 };
            self.history[self.at] = x;
            self.history[self.at + n] = x;
            self.phase += 1;
            if self.phase == self.factor {
                self.phase = 0;
                // Newest first, as the taps are symmetric.
                out.push(
                    self.history[self.at..self.at + n]
                        .iter()
                        .zip(&self.taps)
                        .map(|(s, t)| s * t)
                        .sum(),
                );
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::cast_precision_loss)]
mod tests {
    use super::*;

    /// A tone in the pass band goes up and back down whole, in pieces of
    /// any length.
    #[test]
    fn up_and_down_keep_a_tone() {
        let tone: Vec<f32> = (0..4000)
            .map(|i| (2.0 * core::f32::consts::PI * 1000.0 * i as f32 / 8000.0).sin())
            .collect();
        let (mut up, mut down) = (Up::new(3), Down::new(3));
        let (mut high, mut back) = (Vec::new(), Vec::new());
        for part in tone.chunks(37) {
            high.clear();
            up.process(part, &mut high);
            down.process(&high, &mut back);
        }
        assert_eq!(back.len(), tone.len());
        let rms = |v: &[f32]| (v.iter().map(|x| x * x).sum::<f32>() / v.len() as f32).sqrt();
        let (a, b) = (rms(&tone[1000..]), rms(&back[1000..]));
        assert!((a - b).abs() < 0.02 * a, "{a} -> {b}");
    }
}
