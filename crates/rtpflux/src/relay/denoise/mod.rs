//! Noise suppression of one side's audio (`denoise`, and recordings'
//! `[recording] denoise`), by one of two engines:
//!
//! - `rnnoise` ([`rnnoise`]): `RNNoise` on 10 ms frames at 48 kHz; light
//!   (a few percent of a core for many calls), about 10 ms of delay.
//! - `dtln` ([`dtln`], cargo feature `dtln`): DTLN, two small LSTM
//!   networks on 32 ms frames every 8 ms at 16 kHz (the models of
//!   `breizhn/DTLN`, run by `tract`); cleaner on babble and non-steady
//!   noise, about 32 ms of delay and several times the CPU of `RNNoise`.

#[cfg(feature = "dtln")]
mod dtln;
#[cfg(feature = "dtln")]
mod filter;
mod rnnoise;

use serde::{Deserialize, Serialize};

/// A noise suppression engine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    /// `RNNoise` (always built).
    #[default]
    Rnnoise,
    /// DTLN (builds with the `dtln` feature).
    Dtln,
}

impl Engine {
    /// Every engine.
    pub const ALL: [Engine; 2] = [Engine::Rnnoise, Engine::Dtln];

    /// The engine's name in configuration and requests.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Engine::Rnnoise => "rnnoise",
            Engine::Dtln => "dtln",
        }
    }

    /// The engine named `name` (any case).
    #[must_use]
    pub fn from_name(name: &[u8]) -> Option<Self> {
        Engine::ALL
            .into_iter()
            .find(|e| e.name().as_bytes().eq_ignore_ascii_case(name))
    }

    /// Whether this build has the engine.
    #[must_use]
    pub fn available(self) -> bool {
        match self {
            Engine::Rnnoise => true,
            Engine::Dtln => cfg!(feature = "dtln"),
        }
    }

    /// Whether the engine takes audio at `rate` Hz (and this build has it).
    #[must_use]
    pub fn takes(self, rate: u32) -> bool {
        self.available()
            && match self {
                Engine::Rnnoise => matches!(rate, 8000 | 16_000 | 24_000 | 48_000),
                Engine::Dtln => matches!(rate, 8000 | 16_000 | 48_000),
            }
    }
}

impl core::fmt::Display for Engine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

/// Make `engine` ready now (DTLN loads its networks, a few tens of ms),
/// so that the first call or recording that denoises does not wait.
/// Returns whether it is usable.
pub(crate) fn preload(engine: Engine) -> bool {
    match engine {
        Engine::Rnnoise => true,
        #[cfg(feature = "dtln")]
        Engine::Dtln => dtln::preload(),
        #[cfg(not(feature = "dtln"))]
        Engine::Dtln => false,
    }
}

/// The denoiser of one stream (a leg's audio, a party of a recording).
#[derive(Debug)]
pub(crate) enum Denoiser {
    Rnnoise(Box<rnnoise::Rnnoise>),
    #[cfg(feature = "dtln")]
    Dtln(Box<dtln::Dtln>),
}

impl Denoiser {
    /// A denoiser by `engine` for audio at `rate` Hz: `None` when the
    /// engine does not take that rate, or this build lacks it.
    pub(crate) fn new(engine: Engine, rate: u32) -> Option<Self> {
        if !engine.takes(rate) {
            return None;
        }
        match engine {
            Engine::Rnnoise => rnnoise::Rnnoise::new(rate).map(|d| Denoiser::Rnnoise(Box::new(d))),
            #[cfg(feature = "dtln")]
            Engine::Dtln => dtln::Dtln::new(rate).map(|d| Denoiser::Dtln(Box::new(d))),
            #[cfg(not(feature = "dtln"))]
            Engine::Dtln => None,
        }
    }

    /// The lengths [`Self::process`] takes: a multiple of this (`RNNoise`:
    /// 10 ms; DTLN: any length, 1).
    pub(crate) fn chunk(&self) -> usize {
        match self {
            Denoiser::Rnnoise(d) => d.chunk(),
            #[cfg(feature = "dtln")]
            Denoiser::Dtln(_) => 1,
        }
    }

    /// Samples the denoiser holds back besides whole chunks (DTLN's
    /// buffering): silence fed after the end brings them out.
    pub(crate) fn latency(&self) -> usize {
        match self {
            Denoiser::Rnnoise(_) => 0,
            #[cfg(feature = "dtln")]
            Denoiser::Dtln(d) => d.latency(),
        }
    }

    /// Denoise `pcm` in place. `RNNoise` takes whole 10 ms frames only
    /// (another length, a 2.5 or 5 ms Opus packet, passes unchanged); DTLN
    /// takes any length, giving out as many samples, delayed.
    pub(crate) fn process(&mut self, pcm: &mut [i16]) {
        match self {
            Denoiser::Rnnoise(d) => d.process(pcm),
            #[cfg(feature = "dtln")]
            Denoiser::Dtln(d) => d.process(pcm),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engines_and_rates() {
        assert_eq!(Engine::from_name(b"DTLN"), Some(Engine::Dtln));
        assert_eq!(Engine::from_name(b"rnnoise"), Some(Engine::Rnnoise));
        assert_eq!(Engine::from_name(b"speex"), None);
        assert!(Denoiser::new(Engine::Rnnoise, 24_000).is_some());
        assert!(Denoiser::new(Engine::Rnnoise, 44_100).is_none());
        assert!(Denoiser::new(Engine::Dtln, 24_000).is_none());
        assert_eq!(
            Denoiser::new(Engine::Dtln, 16_000).is_some(),
            cfg!(feature = "dtln")
        );
    }
}
