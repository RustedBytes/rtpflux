//! `[recording.s3.resolver]`: before a finished recording is uploaded, an
//! HTTP `POST` asks where it goes. The answer names a bucket and gives each
//! file its object key and a presigned `PUT` URL, so recordings of
//! different customers can go to different S3 services and regions, chosen
//! while the relay runs, and the relay never holds those services'
//! credentials.
//!
//! An answer without `files` (or `204`) means the bucket of
//! `[recording.s3]`. Timeouts, connection errors, 5xx, 408 and 429 are
//! retried with a doubling delay. When there is no usable answer, or the
//! named storage does not take the files, `on_failure` decides: the bucket
//! of `[recording.s3]` (the default), or the local directory.
//!
//! Requests are signed like the webhook's (`RTPFLUX_WEBHOOK_SECRET`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The request's `event` (and its `X-Rtpflux-Event` header).
pub const EVENT_STORAGE: &str = "recording.storage";

/// What becomes of a recording whose storage cannot be found out or does
/// not take it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnFailure {
    /// It goes to the bucket of `[recording.s3]`.
    #[default]
    Default,
    /// It stays in the local directory.
    Keep,
}

/// `[recording.s3.resolver]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ResolverConfig {
    /// Where to ask: an `http://` or `https://` URL.
    pub url: String,
    /// Each attempt's deadline, from resolving the host to the end of the
    /// response, in milliseconds (100 to 60 000).
    pub timeout_ms: u64,
    /// Attempts per recording (1 to 20).
    pub attempts: u32,
    /// The delay before the first retry, doubled for each further one (up
    /// to 30 s), in milliseconds (10 to 60 000).
    pub backoff_ms: u64,
    pub on_failure: OnFailure,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        ResolverConfig {
            url: String::new(),
            timeout_ms: 5_000,
            attempts: 5,
            backoff_ms: 1_000,
            on_failure: OnFailure::Default,
        }
    }
}

impl ResolverConfig {
    /// Every problem with the settings, as `resolver.<key>: …` (shown
    /// under `recording.s3.`).
    #[must_use]
    pub fn problems(&self) -> Vec<String> {
        let mut p = Vec::new();
        let key = |k: &str, why: &str| format!("resolver.{k}: {why}");
        if !is_http(&self.url) {
            p.push(key("url", "an http:// or https:// URL is needed"));
        }
        if !(100..=60_000).contains(&self.timeout_ms) {
            p.push(key("timeout_ms", "100 to 60000"));
        }
        if !(1..=20).contains(&self.attempts) {
            p.push(key("attempts", "1 to 20"));
        }
        if !(10..=60_000).contains(&self.backoff_ms) {
            p.push(key("backoff_ms", "10 to 60000"));
        }
        p
    }
}

fn is_http(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://")
}

/// One file to be stored, as the request describes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct File {
    /// Its path under the recording directory: the key of its entry in the
    /// answer's `files`.
    pub name: String,
    pub content_type: &'static str,
    /// Its size in octets.
    pub size: u64,
}

/// The question.
#[cfg(feature = "s3")]
#[derive(Debug, Serialize)]
struct Request<'a> {
    event: &'static str,
    call_id: &'a str,
    from_tag: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    to_tag: Option<&'a str>,
    section: usize,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    metadata: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mixer_id: Option<u32>,
    files: &'a [File],
}

/// Where one file goes.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct Target {
    /// The object key, for the webhook and the logs.
    pub key: String,
    /// A presigned `PUT` URL.
    pub url: String,
}

/// Without the URL: it is a permission to write.
impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// The answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Answer {
    /// The receiver's own name for the storage, passed on in the webhook.
    pub storage: Option<String>,
    pub bucket: String,
    /// By [`File::name`]; none: the bucket of `[recording.s3]`.
    pub files: BTreeMap<String, Target>,
}

impl Answer {
    /// The answer in `body`, checked against the `files` asked about: none
    /// when it means the configured bucket.
    ///
    /// # Errors
    ///
    /// When it is not the JSON expected, has no bucket, or a file has no
    /// usable target. The message never quotes the body (it holds URLs
    /// that permit writing).
    pub fn parse(body: &[u8], files: &[File]) -> Result<Option<Self>, String> {
        let answer: Answer = serde_json::from_slice(body)
            .map_err(|e| format!("not the JSON expected (line {})", e.line()))?;
        if answer.files.is_empty() {
            return Ok(None);
        }
        if answer.bucket.is_empty() {
            return Err("no bucket".to_owned());
        }
        for f in files {
            match answer.files.get(&f.name) {
                None => return Err(format!("no target for {}", f.name)),
                Some(t) if t.key.is_empty() || !is_http(&t.url) => {
                    return Err(format!("{}: a key and an http(s) URL are needed", f.name));
                }
                Some(_) => {}
            }
        }
        Ok(Some(answer))
    }
}

#[cfg(feature = "s3")]
pub use client::Resolver;

#[cfg(feature = "s3")]
mod client {
    use super::super::activity::clean_error;
    use super::super::webhook::{SECRET_ENV, signature};
    use super::{Answer, EVENT_STORAGE, File, OnFailure, Request, ResolverConfig};
    use crate::recording::convert::Meta;
    use std::time::Duration;

    /// A longer answer is refused.
    const MAX_ANSWER: u64 = 1024 * 1024;
    /// The longest delay between attempts.
    const MAX_BACKOFF: Duration = Duration::from_secs(30);

    /// Asks where recordings go.
    pub struct Resolver {
        config: ResolverConfig,
        agent: ureq::Agent,
        secret: Option<Vec<u8>>,
    }

    impl std::fmt::Debug for Resolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "Resolver({})", clean_error(&self.config.url))
        }
    }

    /// Why an attempt gave no answer.
    enum Failure {
        /// Worth another attempt: why, and the `Retry-After` delay asked.
        Retry(String, Option<Duration>),
        Final(String),
    }

    impl Resolver {
        /// A client for `config`; the signing secret, if any, is read from
        /// the environment.
        #[must_use]
        pub fn new(config: &ResolverConfig) -> Self {
            let secret = std::env::var(SECRET_ENV)
                .ok()
                .filter(|s| !s.is_empty())
                .map(String::into_bytes);
            Self::with_secret(config, secret)
        }

        /// [`Resolver::new`] with the secret given.
        pub(crate) fn with_secret(config: &ResolverConfig, secret: Option<Vec<u8>>) -> Self {
            Resolver {
                config: config.clone(),
                agent: ureq::Agent::config_builder()
                    .timeout_global(Some(Duration::from_millis(config.timeout_ms)))
                    .max_redirects(0)
                    .max_redirects_will_error(false)
                    .http_status_as_error(false)
                    .build()
                    .into(),
                secret,
            }
        }

        #[must_use]
        pub fn on_failure(&self) -> OnFailure {
            self.config.on_failure
        }

        /// Where `files` of the recording `meta` describes go; none: to the
        /// configured bucket.
        ///
        /// # Errors
        ///
        /// Why there is no usable answer after every attempt.
        pub fn ask(&self, meta: &Meta, files: &[File]) -> Result<Option<Answer>, String> {
            let body = serde_json::to_vec(&Request {
                event: EVENT_STORAGE,
                call_id: &meta.call_id,
                from_tag: &meta.from_tag,
                to_tag: meta.to_tag.as_deref(),
                section: meta.section,
                metadata: &meta.metadata,
                mixer_id: meta.mixer_id,
                files,
            })
            .map_err(|e| e.to_string())?;
            let mut delay = Duration::from_millis(self.config.backoff_ms);
            let mut attempt = 1;
            loop {
                match self.post(&body, files) {
                    Ok(answer) => return Ok(answer),
                    Err(Failure::Final(why)) => return Err(why),
                    Err(Failure::Retry(why, _)) if attempt >= self.config.attempts => {
                        return Err(format!("{why} (after {attempt} attempts)"));
                    }
                    Err(Failure::Retry(why, after)) => {
                        log::debug!(
                            "recording: storage of {} (attempt {attempt}): {why}; retrying",
                            meta.call_id
                        );
                        std::thread::sleep(delay.max(after.unwrap_or_default()).min(MAX_BACKOFF));
                        delay = (delay * 2).min(MAX_BACKOFF);
                        attempt += 1;
                    }
                }
            }
        }

        /// One attempt.
        fn post(&self, body: &[u8], files: &[File]) -> Result<Option<Answer>, Failure> {
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let mut request = self
                .agent
                .post(&self.config.url)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .header("User-Agent", concat!("rtpflux/", env!("CARGO_PKG_VERSION")))
                .header("X-Rtpflux-Event", EVENT_STORAGE)
                .header("X-Rtpflux-Timestamp", timestamp.to_string());
            if let Some(secret) = &self.secret {
                request = request.header("X-Rtpflux-Signature", signature(secret, timestamp, body));
            }
            let mut response = request
                .send(body)
                .map_err(|e| Failure::Retry(clean_error(&e.to_string()), None))?;
            let status = response.status().as_u16();
            match status {
                204 => Ok(None),
                200..=299 => {
                    let answer = response
                        .body_mut()
                        .with_config()
                        .limit(MAX_ANSWER)
                        .read_to_vec()
                        .map_err(|e| Failure::Retry(clean_error(&e.to_string()), None))?;
                    Answer::parse(&answer, files)
                        .map_err(|why| Failure::Final(format!("the answer: {why}")))
                }
                408 | 429 | 500..=599 => {
                    let after = response
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.trim().parse::<u64>().ok())
                        .map(Duration::from_secs);
                    Err(Failure::Retry(format!("status {status}"), after))
                }
                _ => Err(Failure::Final(format!("status {status}"))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> File {
        File {
            name: name.to_owned(),
            content_type: "audio/mpeg",
            size: 4,
        }
    }

    #[test]
    fn settings() {
        let ok = ResolverConfig {
            url: "https://hooks.example.com/storage".to_owned(),
            ..ResolverConfig::default()
        };
        assert_eq!(ok.problems(), Vec::<String>::new());
        let bad = ResolverConfig {
            url: "ftp://x".to_owned(),
            timeout_ms: 1,
            attempts: 0,
            backoff_ms: 1,
            on_failure: OnFailure::Keep,
        };
        let p = bad.problems();
        for k in ["url", "timeout_ms", "attempts", "backoff_ms"] {
            assert!(
                p.iter().any(|x| x.starts_with(&format!("resolver.{k}:"))),
                "{k}: {p:?}"
            );
        }
    }

    #[test]
    fn answers_are_checked() {
        let files = [file("a.mp3"), file("acme/b.json")];
        assert_eq!(Answer::parse(b"{}", &files), Ok(None));
        assert_eq!(
            Answer::parse(br#"{"storage":"x","files":{}}"#, &files),
            Ok(None)
        );
        let full = br#"{"storage":"eu","bucket":"b","files":{
            "a.mp3":{"key":"k/a.mp3","url":"https://s3.example/b/k/a.mp3?sig=1"},
            "acme/b.json":{"key":"k/b.json","url":"http://s3.example/b/k/b.json?sig=2"}}}"#;
        let a = Answer::parse(full, &files).unwrap().unwrap();
        assert_eq!(a.storage.as_deref(), Some("eu"));
        assert_eq!(a.files["a.mp3"].key, "k/a.mp3");
        assert!(!format!("{a:?}").contains("sig="), "no URL in logs: {a:?}");
        for (bad, why) in [
            (&b"<html>"[..], "JSON"),
            (br#"{"files":{"a.mp3":{"key":"k","url":"https://x"}}}"#, "bucket"),
            (
                br#"{"bucket":"b","files":{"a.mp3":{"key":"k","url":"https://x"}}}"#,
                "acme/b.json",
            ),
            (
                br#"{"bucket":"b","files":{"a.mp3":{"key":"k","url":"file:///etc/x"},"acme/b.json":{"key":"k","url":"https://x"}}}"#,
                "a.mp3",
            ),
            (
                br#"{"bucket":"b","files":{"a.mp3":{"key":"","url":"https://x"},"acme/b.json":{"key":"k","url":"https://x"}}}"#,
                "a.mp3",
            ),
        ] {
            let e = Answer::parse(bad, &files).unwrap_err();
            assert!(e.contains(why), "{why}: {e}");
        }
    }
}
