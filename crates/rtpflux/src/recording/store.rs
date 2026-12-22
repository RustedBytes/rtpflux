//! Where finished recordings are kept: the local directory (the default),
//! or an S3 bucket (builds with the `s3` feature).
//!
//! With S3, the files of a finished recording are uploaded from the
//! conversion thread with presigned `PUT` requests (AWS Signature
//! Version 4), each up to three times, and the local copies removed once
//! uploaded (unless they are to be kept). A file that cannot be uploaded
//! stays in the local directory, and the failure is logged. Credentials come
//! from the environment (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
//! optionally `AWS_SESSION_TOKEN`), never from the configuration file.
//!
//! With `[recording.s3.resolver]`, each recording's storage is asked for
//! first, and its files go where the answer says (see [`super::resolver`]).

use serde::Deserialize;
use std::path::{Path, PathBuf};

/// `[recording] storage`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Storage {
    /// The local `[recording] dir`.
    #[default]
    Local,
    /// An S3 bucket (`[recording.s3]`).
    S3,
}

/// `[recording.s3]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct S3Config {
    pub bucket: String,
    /// E.g. `eu-west-1`.
    pub region: String,
    /// The service URL; by default AWS's for `region`. Set it for
    /// S3-compatible servers (`MinIO`, Ceph, R2, …).
    pub endpoint: Option<String>,
    /// Prepended to each file name to make the object key, e.g. `calls/`.
    pub prefix: String,
    /// Path-style URLs (`endpoint/bucket/key`) instead of virtual-hosted
    /// ones (`bucket.endpoint/key`); most S3-compatible servers need them.
    pub path_style: bool,
    /// Keep the local files after uploading them.
    pub keep_local: bool,
    /// Recordings uploaded at once (1 to 64), so that one slow or
    /// unreachable storage does not hold up the others.
    pub workers: usize,
    /// `[recording.s3.webhook]`: notify after each recording's upload.
    pub webhook: Option<super::webhook::WebhookConfig>,
    /// `[recording.s3.resolver]`: ask where each recording goes.
    pub resolver: Option<super::resolver::ResolverConfig>,
}

impl Default for S3Config {
    fn default() -> Self {
        S3Config {
            bucket: String::new(),
            region: String::new(),
            endpoint: None,
            prefix: String::new(),
            path_style: false,
            keep_local: false,
            workers: 4,
            webhook: None,
            resolver: None,
        }
    }
}

impl S3Config {
    /// The endpoint URL.
    #[must_use]
    pub fn endpoint(&self) -> String {
        self.endpoint
            .clone()
            .unwrap_or_else(|| format!("https://s3.{}.amazonaws.com", self.region))
    }

    /// Every problem with the settings.
    #[must_use]
    pub fn problems(&self) -> Vec<S3Problem> {
        let mut p = Vec::new();
        if !cfg!(feature = "s3") {
            p.push(S3Problem::NoS3Support);
        }
        if self.bucket.is_empty() {
            p.push(S3Problem::NoBucket);
        }
        if self.region.is_empty() {
            p.push(S3Problem::NoRegion);
        }
        if let Some(e) = &self.endpoint
            && !(e.starts_with("https://") || e.starts_with("http://"))
        {
            p.push(S3Problem::Endpoint(e.clone()));
        }
        if let Some(w) = &self.webhook {
            p.extend(w.problems().into_iter().map(S3Problem::Webhook));
        }
        if let Some(r) = &self.resolver {
            p.extend(r.problems().into_iter().map(S3Problem::Resolver));
        }
        if !(1..=64).contains(&self.workers) {
            p.push(S3Problem::Workers);
        }
        p
    }
}

/// A problem with the `[recording.s3]` settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum S3Problem {
    /// This build has no S3 support.
    NoS3Support,
    /// No bucket.
    NoBucket,
    /// No region.
    NoRegion,
    /// An endpoint that is not an http(s) URL.
    Endpoint(String),
    /// A `[recording.s3.webhook]` setting (the message names it).
    Webhook(String),
    /// A `[recording.s3.resolver]` setting (the message names it).
    Resolver(String),
    /// `workers` out of range.
    Workers,
}

impl std::fmt::Display for S3Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            S3Problem::NoS3Support => {
                f.write_str("storage s3: this build has no S3 support (cargo feature `s3`)")
            }
            S3Problem::NoBucket => f.write_str("s3.bucket: required with storage = \"s3\""),
            S3Problem::NoRegion => f.write_str("s3.region: required with storage = \"s3\""),
            S3Problem::Endpoint(e) => {
                write!(f, "s3.endpoint {e}: an http:// or https:// URL is needed")
            }
            S3Problem::Webhook(why) | S3Problem::Resolver(why) => write!(f, "s3.{why}"),
            S3Problem::Workers => f.write_str("s3.workers: 1 to 64"),
        }
    }
}

/// The object key of a recording file: `prefix` + its path under the
/// recording directory `root` (a `recording-path` subdirectory kept, with
/// `/`), or its file name when it is directly in `root` or outside it.
#[must_use]
pub fn object_key(prefix: &str, root: Option<&Path>, path: &Path) -> Option<String> {
    let under_root = root
        .and_then(|r| path.strip_prefix(r).ok())
        .filter(|p| p.components().count() > 1);
    let name = match under_root {
        Some(rel) => rel
            .iter()
            .map(|c| c.to_string_lossy())
            .collect::<Vec<_>>()
            .join("/"),
        None => path.file_name()?.to_string_lossy().into_owned(),
    };
    Some(format!("{prefix}{name}"))
}

/// The content type of a recording file.
#[must_use]
pub fn content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("wav") => "audio/wav",
        Some("flac") => "audio/flac",
        Some("opus") => "audio/ogg",
        Some("mp3") => "audio/mpeg",
        Some("json") => "application/json",
        Some("pcap") => "application/vnd.tcpdump.pcap",
        _ => "application/octet-stream",
    }
}

/// Where finished recordings go.
pub enum Store {
    /// They stay in the local directory.
    Local,
    /// They are uploaded.
    #[cfg(feature = "s3")]
    S3(Box<s3::S3Store>),
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Store::Local => f.write_str("Store::Local"),
            #[cfg(feature = "s3")]
            Store::S3(s) => write!(f, "Store::S3({})", s.describe()),
        }
    }
}

/// Why recordings cannot be stored where the configuration says, or one
/// could not be uploaded.
#[derive(Debug)]
pub enum StoreError {
    /// S3 is asked for, but this build has no S3 support.
    NoS3Support,
    /// S3 credentials are not in the environment.
    NoCredentials,
    /// `s3.endpoint` is not a URL.
    #[cfg(feature = "s3")]
    Endpoint(url::ParseError),
    /// The bucket's URLs cannot be built from the endpoint and name.
    #[cfg(feature = "s3")]
    Bucket(rusty_s3::BucketError),
    /// A path without a file name to upload as.
    NoFileName,
    /// The file to upload cannot be opened.
    Open(std::io::Error),
    /// Every upload attempt failed; the last one's error.
    #[cfg(feature = "s3")]
    Upload(Box<ureq::Error>),
    /// The webhook cannot be used.
    #[cfg(feature = "s3")]
    Webhook(super::webhook::WebhookError),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::NoS3Support => {
                f.write_str("this build has no S3 support (cargo feature `s3`)")
            }
            StoreError::NoCredentials => f.write_str(
                "S3 recording storage needs AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in the environment",
            ),
            #[cfg(feature = "s3")]
            StoreError::Endpoint(e) => write!(f, "s3.endpoint: {e}"),
            #[cfg(feature = "s3")]
            StoreError::Bucket(e) => write!(f, "s3: {e}"),
            StoreError::NoFileName => f.write_str("no file name"),
            StoreError::Open(e) => e.fmt(f),
            #[cfg(feature = "s3")]
            StoreError::Upload(e) => e.fmt(f),
            #[cfg(feature = "s3")]
            StoreError::Webhook(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            #[cfg(feature = "s3")]
            StoreError::Endpoint(e) => Some(e),
            #[cfg(feature = "s3")]
            StoreError::Bucket(e) => Some(e),
            StoreError::Open(e) => Some(e),
            #[cfg(feature = "s3")]
            StoreError::Upload(e) => Some(&**e),
            #[cfg(feature = "s3")]
            StoreError::Webhook(e) => Some(e),
            _ => None,
        }
    }
}

impl Store {
    /// The store `[recording]` asks for; for S3 the credentials are read
    /// from the environment.
    ///
    /// # Errors
    ///
    /// When S3 is asked for but cannot be used: no S3 support in this
    /// build, a bad endpoint, or credentials missing.
    pub fn from_config(
        storage: Storage,
        config: &S3Config,
        dir: Option<&Path>,
        activity: &std::sync::Arc<super::activity::Activity>,
    ) -> Result<Self, StoreError> {
        match storage {
            Storage::Local => Ok(Store::Local),
            #[cfg(feature = "s3")]
            Storage::S3 => {
                let get = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
                let (Some(key), Some(secret)) =
                    (get("AWS_ACCESS_KEY_ID"), get("AWS_SECRET_ACCESS_KEY"))
                else {
                    return Err(StoreError::NoCredentials);
                };
                let credentials = match get("AWS_SESSION_TOKEN") {
                    Some(token) => rusty_s3::Credentials::new_with_token(key, secret, token),
                    None => rusty_s3::Credentials::new(key, secret),
                };
                let mut store = s3::S3Store::new(config, credentials)?
                    .with_activity(std::sync::Arc::clone(activity));
                if let Some(w) = &config.webhook {
                    let n = super::webhook::Notifier::start(w, std::sync::Arc::clone(activity))
                        .map_err(StoreError::Webhook)?;
                    store = store.with_notifier(n);
                }
                if let Some(r) = &config.resolver {
                    store = store.with_resolver(super::resolver::Resolver::new(r));
                }
                Ok(Store::S3(Box::new(match dir {
                    Some(d) => store.with_root(d),
                    None => store,
                })))
            }
            #[cfg(not(feature = "s3"))]
            Storage::S3 => {
                let _ = (config, dir, activity);
                Err(StoreError::NoS3Support)
            }
        }
    }

    /// Whether finished recordings are uploaded (not only kept locally).
    #[must_use]
    pub fn uploads(&self) -> bool {
        !matches!(self, Store::Local)
    }

    /// Recordings [`Store::keep`] may be called for at once.
    #[must_use]
    pub fn workers(&self) -> usize {
        match self {
            Store::Local => 1,
            #[cfg(feature = "s3")]
            Store::S3(s) => s.workers(),
        }
    }

    /// Keep the finished recording's `files` (of the recording `meta`
    /// describes): nothing to do locally; with S3, upload each (and remove
    /// the uploaded local copies unless they are kept), then queue the
    /// webhook's notification if one is set. Returns the files that were
    /// not uploaded (locally: all of them).
    #[must_use]
    pub fn keep(&self, files: &[PathBuf], meta: &super::convert::Meta) -> Vec<PathBuf> {
        match self {
            Store::Local => {
                let _ = meta;
                files.to_vec()
            }
            #[cfg(feature = "s3")]
            Store::S3(s) => s.keep(files, meta),
        }
    }
}

#[cfg(feature = "s3")]
pub mod s3 {
    //! Uploading to S3.

    use super::super::activity::{self, Activity};
    use super::super::resolver::{Answer, File, OnFailure, Resolver};
    use super::super::webhook::{Event, Notifier, UploadedFile};
    use super::{PathBuf, S3Config, StoreError, content_type};
    use rusty_s3::{Bucket, Credentials, S3Action as _, UrlStyle};
    use std::sync::Arc;
    use std::time::Duration;

    /// Attempts per file.
    const ATTEMPTS: u32 = 3;

    /// An S3 bucket and the credentials to write to it.
    pub struct S3Store {
        bucket: Bucket,
        credentials: Credentials,
        prefix: String,
        keep_local: bool,
        agent: ureq::Agent,
        /// The first retry's delay (doubling after it).
        backoff: Duration,
        /// The local recording directory: keys keep paths under it.
        root: Option<std::path::PathBuf>,
        /// `[recording.s3.webhook]`'s delivery.
        notifier: Option<Notifier>,
        /// `[recording.s3.resolver]`.
        resolver: Option<Resolver>,
        workers: usize,
        /// Where uploads are counted and listed.
        activity: Arc<Activity>,
    }

    impl S3Store {
        /// A store for `config`, signing with `credentials`.
        ///
        /// # Errors
        ///
        /// When the endpoint is not a usable URL. (`config.webhook` is
        /// started by [`super::Store::from_config`]; see
        /// [`S3Store::with_notifier`].)
        pub fn new(config: &S3Config, credentials: Credentials) -> Result<Self, StoreError> {
            let endpoint: url::Url = config.endpoint().parse().map_err(StoreError::Endpoint)?;
            let style = if config.path_style {
                UrlStyle::Path
            } else {
                UrlStyle::VirtualHost
            };
            let bucket = Bucket::new(
                endpoint,
                style,
                config.bucket.clone(),
                config.region.clone(),
            )
            .map_err(StoreError::Bucket)?;
            let agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(300)))
                .timeout_connect(Some(Duration::from_secs(10)))
                .build()
                .into();
            Ok(S3Store {
                bucket,
                credentials,
                prefix: config.prefix.clone(),
                keep_local: config.keep_local,
                agent,
                backoff: Duration::from_secs(1),
                root: None,
                notifier: None,
                resolver: None,
                workers: config.workers.max(1),
                activity: Arc::default(),
            })
        }

        /// Keys keep a file's path under `dir` (a `recording-path`
        /// subdirectory), not only its name.
        #[must_use]
        pub fn with_root(mut self, dir: &std::path::Path) -> Self {
            self.root = Some(dir.to_path_buf());
            self
        }

        /// Retry sooner (tests).
        #[cfg(test)]
        pub(crate) fn with_backoff(mut self, backoff: Duration) -> Self {
            self.backoff = backoff;
            self
        }

        /// `bucket/prefix`, for logs.
        #[must_use]
        pub fn describe(&self) -> String {
            format!("{}/{}", self.bucket.name(), self.prefix)
        }

        #[must_use]
        pub(super) fn workers(&self) -> usize {
            self.workers
        }

        /// Upload `path` as `prefix` + its path under the recording
        /// directory (its file name when outside it); returns the key.
        ///
        /// # Errors
        ///
        /// When the file cannot be read or every attempt fails.
        pub fn upload(&self, path: &std::path::Path) -> Result<String, StoreError> {
            let key = super::object_key(&self.prefix, self.root.as_deref(), path)
                .ok_or(StoreError::NoFileName)?;
            // Signed per attempt: a presigned URL is valid for a while.
            self.put(path, || {
                self.bucket
                    .put_object(Some(&self.credentials), &key)
                    .sign(Duration::from_mins(15))
                    .to_string()
            })?;
            Ok(key)
        }

        /// `PUT` the file at `path` to `url()` (asked for on each attempt).
        /// The file is streamed (with its length), not read into memory: an
        /// hour of 48 kHz WAV is some 690 MB.
        fn put(&self, path: &std::path::Path, url: impl Fn() -> String) -> Result<(), StoreError> {
            let mut delay = self.backoff;
            let mut attempt = 1;
            loop {
                let file = std::fs::File::open(path).map_err(StoreError::Open)?;
                match self
                    .agent
                    .put(url())
                    .header("Content-Type", content_type(path))
                    .send(file)
                {
                    Ok(_) => return Ok(()),
                    Err(e) if attempt == ATTEMPTS => return Err(StoreError::Upload(Box::new(e))),
                    Err(e) => log::debug!(
                        "recording: uploading {} (attempt {attempt}): {}; retrying",
                        path.display(),
                        activity::clean_error(&e.to_string())
                    ),
                }
                std::thread::sleep(delay);
                delay *= 2;
                attempt += 1;
            }
        }

        /// Notify uploads through `notifier`.
        #[must_use]
        pub fn with_notifier(mut self, notifier: Notifier) -> Self {
            self.notifier = Some(notifier);
            self
        }

        /// Count and list uploads in `activity`.
        #[must_use]
        pub fn with_activity(mut self, activity: Arc<Activity>) -> Self {
            self.activity = activity;
            self
        }

        /// Ask `resolver` where each recording goes.
        #[must_use]
        pub fn with_resolver(mut self, resolver: Resolver) -> Self {
            self.resolver = Some(resolver);
            self
        }

        /// The `files` as the resolver is asked about them.
        fn described(&self, files: &[PathBuf]) -> Vec<File> {
            files
                .iter()
                .map(|f| File {
                    name: super::object_key("", self.root.as_deref(), f).unwrap_or_default(),
                    content_type: content_type(f),
                    size: size(f),
                })
                .collect()
        }

        /// Upload all of `files` where `answer` says. Unlike uploading to
        /// the configured bucket it is all or nothing, so that a recording
        /// is never spread over two storages.
        fn send_to(
            &self,
            answer: &Answer,
            files: &[PathBuf],
            described: &[File],
        ) -> Result<Vec<UploadedFile>, String> {
            let mut sent = Vec::new();
            for (path, file) in files.iter().zip(described) {
                let target = answer
                    .files
                    .get(&file.name)
                    .ok_or_else(|| format!("no target for {}", file.name))?;
                self.put(path, || target.url.clone())
                    .map_err(|e| format!("{}: {e}", file.name))?;
                sent.push(UploadedFile {
                    // Without the query: it holds the signature.
                    url: activity::clean_error(&target.url),
                    key: target.key.clone(),
                    content_type: file.content_type,
                    size: file.size,
                });
            }
            Ok(sent)
        }

        /// Remove the uploaded `file` unless it is kept.
        fn clean_up(&self, file: &std::path::Path) {
            if !self.keep_local
                && let Err(e) = std::fs::remove_file(file)
            {
                log::warn!("recording: removing {}: {e}", file.display());
            }
        }

        /// Store `files` where the resolver says: the files not uploaded,
        /// or `None` when they are to go to the configured bucket
        /// (the resolver said so, or it or its storage failed and
        /// `on_failure` is `default`).
        fn keep_resolved(
            &self,
            resolver: &Resolver,
            files: &[PathBuf],
            meta: &crate::recording::convert::Meta,
        ) -> Option<Vec<PathBuf>> {
            if files.is_empty() {
                return None;
            }
            let described = self.described(files);
            let (bucket, why) = match resolver.ask(meta, &described) {
                Ok(None) => return None,
                Ok(Some(answer)) => match self.send_to(&answer, files, &described) {
                    Ok(sent) => {
                        log::info!(
                            "recording: {} file(s) of {} uploaded to {} ({})",
                            sent.len(),
                            meta.call_id,
                            answer.bucket,
                            answer.storage.as_deref().unwrap_or("resolved")
                        );
                        let listed: Vec<_> = files
                            .iter()
                            .zip(&sent)
                            .map(|(f, s)| listed(f, Some(s.key.clone()), s.size, None))
                            .collect();
                        self.activity.upload(
                            &meta.call_id,
                            &meta.from_tag,
                            &answer.bucket,
                            &listed,
                        );
                        if let Some(n) = &self.notifier {
                            let mut event = Event::uploaded(meta, &answer.bucket, sent, Vec::new());
                            event.storage = answer.storage;
                            n.notify(event);
                        }
                        for f in files {
                            self.clean_up(f);
                        }
                        return Some(Vec::new());
                    }
                    Err(why) => (answer.bucket, why),
                },
                Err(why) => (String::new(), format!("asking for its storage: {why}")),
            };
            let why = activity::clean_error(&why);
            if resolver.on_failure() == OnFailure::Default {
                log::warn!(
                    "recording: {} not stored in {bucket:?}: {why}; to the default bucket",
                    meta.call_id
                );
                return None;
            }
            log::warn!(
                "recording: {} not stored in {bucket:?}: {why}; kept locally",
                meta.call_id
            );
            let failed: Vec<_> = files
                .iter()
                .map(|f| listed(f, None, size(f), Some(why.clone())))
                .collect();
            self.activity
                .upload(&meta.call_id, &meta.from_tag, &bucket, &failed);
            Some(files.to_vec())
        }

        /// Upload each of `files` (where the resolver says, if one is set);
        /// remove the uploaded ones unless they are kept; then queue the
        /// webhook's notification of what was uploaded (if anything was,
        /// and a webhook is set). Returns the files not uploaded, whether or
        /// not the uploaded ones are kept on the local disk.
        #[must_use]
        pub fn keep(
            &self,
            files: &[PathBuf],
            meta: &crate::recording::convert::Meta,
        ) -> Vec<PathBuf> {
            if let Some(r) = &self.resolver
                && let Some(missing) = self.keep_resolved(r, files, meta)
            {
                return missing;
            }
            let mut missing = Vec::new();
            let (mut uploaded, mut not_uploaded) = (Vec::new(), Vec::new());
            let mut list = Vec::new();
            for f in files {
                // Before the upload: the local copy may be removed after.
                let size = size(f);
                match self.upload(f) {
                    Ok(key) => {
                        list.push(listed(f, Some(key.clone()), size, None));
                        uploaded.push(UploadedFile {
                            url: self.bucket.object_url(&key).to_string(),
                            key: key.clone(),
                            content_type: content_type(f),
                            size,
                        });
                        log::info!(
                            "recording: {} uploaded to s3://{}/{key}",
                            f.display(),
                            self.bucket.name()
                        );
                        self.clean_up(f);
                    }
                    Err(e) => {
                        // Cleaned: an error may name the presigned URL.
                        let why = activity::clean_error(&e.to_string());
                        log::warn!("recording: uploading {}: {why}; kept locally", f.display());
                        let entry = listed(f, None, size, Some(why));
                        not_uploaded.push(entry.name.clone());
                        list.push(entry);
                        missing.push(f.clone());
                    }
                }
            }
            if !list.is_empty() {
                self.activity
                    .upload(&meta.call_id, &meta.from_tag, self.bucket.name(), &list);
            }
            if let Some(n) = &self.notifier
                && !uploaded.is_empty()
            {
                n.notify(Event::uploaded(
                    meta,
                    self.bucket.name(),
                    uploaded,
                    not_uploaded,
                ));
            }
            missing
        }
    }

    fn size(path: &std::path::Path) -> u64 {
        std::fs::metadata(path).map_or(0, |m| m.len())
    }

    /// `path`'s entry in the list of recent uploads.
    fn listed(
        path: &std::path::Path,
        key: Option<String>,
        size: u64,
        error: Option<String>,
    ) -> activity::UploadedFile {
        activity::UploadedFile {
            name: path
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
            key,
            size,
            error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A recording's description, for `keep`.
    fn meta() -> crate::recording::convert::Meta {
        crate::recording::convert::Meta {
            call_id: "call-1@example".to_owned(),
            from_tag: "alice".to_owned(),
            to_tag: Some("bob".to_owned()),
            section: 1,
            left_port: 30_000,
            opus_pts: Vec::new(),
            amr_pts: Vec::new(),
            amr_wb_pts: Vec::new(),
            metadata: [("agent".to_owned(), "42".to_owned())].into(),
            mixer_id: None,
        }
    }

    #[test]
    fn settings_and_content_types() {
        let mut c = S3Config::default();
        let p = c.problems();
        assert!(p.contains(&S3Problem::NoBucket), "{p:?}");
        assert!(p.contains(&S3Problem::NoRegion), "{p:?}");
        assert_eq!(p.contains(&S3Problem::NoS3Support), !cfg!(feature = "s3"));
        c.bucket = "b".to_owned();
        c.region = "eu-west-1".to_owned();
        assert_eq!(c.endpoint(), "https://s3.eu-west-1.amazonaws.com");
        c.endpoint = Some("ftp://x".to_owned());
        assert!(
            c.problems()
                .contains(&S3Problem::Endpoint("ftp://x".to_owned()))
        );
        for (name, ct) in [
            ("a.wav", "audio/wav"),
            ("a.flac", "audio/flac"),
            ("a.opus", "audio/ogg"),
            ("a.mp3", "audio/mpeg"),
            ("a.json", "application/json"),
            ("a.pcap", "application/vnd.tcpdump.pcap"),
            ("a", "application/octet-stream"),
        ] {
            assert_eq!(content_type(Path::new(name)), ct);
        }
        let files = vec![PathBuf::from("/x/a.wav")];
        assert_eq!(Store::Local.keep(&files, &meta()), files);
        assert!(Store::from_config(Storage::Local, &c, None, &std::sync::Arc::default()).is_ok());
        assert_eq!(format!("{:?}", Store::Local), "Store::Local");
    }

    #[test]
    fn object_keys_keep_the_subdirectory() {
        let root = Path::new("/var/lib/rtpflux/rec");
        let key = |p: &str| object_key("calls/", Some(root), Path::new(p));
        assert_eq!(
            key("/var/lib/rtpflux/rec/c-1.wav").as_deref(),
            Some("calls/c-1.wav")
        );
        assert_eq!(
            key("/var/lib/rtpflux/rec/acme/agents/call-42.wav").as_deref(),
            Some("calls/acme/agents/call-42.wav")
        );
        assert_eq!(
            key("/elsewhere/x.wav").as_deref(),
            Some("calls/x.wav"),
            "outside: the name"
        );
        assert_eq!(
            object_key("", None, Path::new("/var/lib/rtpflux/rec/acme/x.wav")).as_deref(),
            Some("x.wav"),
            "no root: the name, as before"
        );
        assert_eq!(object_key("p/", Some(root), Path::new("/")), None);
    }

    /// A fake S3: answers each request with the next of `statuses`, and
    /// reports (request line, headers, body) of each.
    /// A request the fake S3 received: request line, headers, body.
    #[cfg(feature = "s3")]
    type Received = (String, String, Vec<u8>);

    #[cfg(feature = "s3")]
    fn fake_s3(
        statuses: Vec<u16>,
    ) -> (
        String,
        std::sync::mpsc::Receiver<Received>,
        std::thread::JoinHandle<()>,
    ) {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || {
            for status in statuses {
                let (conn, _) = listener.accept().unwrap();
                let mut r = BufReader::new(conn.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                let (mut headers, mut len) = (String::new(), 0usize);
                loop {
                    let mut h = String::new();
                    r.read_line(&mut h).unwrap();
                    if h == "\r\n" {
                        break;
                    }
                    if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                    headers.push_str(&h);
                }
                let mut body = vec![0; len];
                r.read_exact(&mut body).unwrap();
                let mut w = conn;
                write!(
                    w,
                    "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
                tx.send((line, headers, body)).unwrap();
            }
        });
        (format!("http://{addr}"), rx, t)
    }

    #[cfg(feature = "s3")]
    #[test]
    fn uploads_with_signed_requests_retries_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!("rtpflux-s3-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (wav, json) = (dir.join("c-1.wav"), dir.join("c-1.json"));
        std::fs::write(&wav, b"RIFF....").unwrap();
        std::fs::write(&json, b"{}").unwrap();
        // The first PUT fails once, then both succeed.
        let (endpoint, seen, server) = fake_s3(vec![500, 200, 200]);
        let config = S3Config {
            bucket: "rec".to_owned(),
            region: "eu-west-1".to_owned(),
            endpoint: Some(endpoint),
            prefix: "calls/".to_owned(),
            path_style: true,
            webhook: None,
            ..S3Config::default()
        };
        let store = s3::S3Store::new(&config, rusty_s3::Credentials::new("AKIDEXAMPLE", "secret"))
            .unwrap()
            .with_backoff(std::time::Duration::from_millis(10));
        assert_eq!(store.describe(), "rec/calls/");
        let left = Store::S3(Box::new(store)).keep(&[wav.clone(), json.clone()], &meta());
        server.join().unwrap();
        assert!(left.is_empty(), "{left:?}");
        assert!(
            !wav.exists() && !json.exists(),
            "uploaded files are removed"
        );
        let requests: Vec<_> = seen.try_iter().collect();
        assert_eq!(requests.len(), 3);
        let (line, headers, body) = &requests[1];
        assert!(line.starts_with("PUT /rec/calls/c-1.wav?"), "{line}");
        for part in [
            "X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "X-Amz-Credential=AKIDEXAMPLE",
            "X-Amz-Signature=",
        ] {
            assert!(line.contains(part), "{part}: {line}");
        }
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("content-type: audio/wav"),
            "{headers}"
        );
        assert_eq!(body, b"RIFF....");
        assert!(requests[2].0.starts_with("PUT /rec/calls/c-1.json?"));

        // Nobody listening: the file stays.
        std::fs::write(&wav, b"RIFF").unwrap();
        let config = S3Config {
            endpoint: Some("http://127.0.0.1:9".to_owned()),
            ..config
        };
        let store = s3::S3Store::new(&config, rusty_s3::Credentials::new("k", "s"))
            .unwrap()
            .with_backoff(std::time::Duration::from_millis(1));
        assert_eq!(
            store.keep(std::slice::from_ref(&wav), &meta()),
            std::slice::from_ref(&wav)
        );
        assert!(wav.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Files kept after their upload (`keep_local`) are uploaded all the
    /// same: none is returned as not uploaded, in the default bucket or a
    /// resolved one.
    #[cfg(feature = "s3")]
    #[test]
    fn kept_local_copies_count_as_uploaded() {
        let (dir, files) = recorded("keep-local");
        let (endpoint, _puts, server) = fake_s3(vec![200, 200, 200, 200]);
        let (url, _asked, resolver_server) = answering(vec![(200, two_targets(&endpoint))]);
        let config = S3Config {
            bucket: "rec".to_owned(),
            region: "eu-west-1".to_owned(),
            endpoint: Some(endpoint),
            path_style: true,
            keep_local: true,
            ..S3Config::default()
        };
        let store = || {
            s3::S3Store::new(&config, rusty_s3::Credentials::new("k", "s"))
                .unwrap()
                .with_root(&dir)
        };
        assert_eq!(store().keep(&files, &meta()), Vec::<PathBuf>::new());
        let resolver = crate::recording::resolver::ResolverConfig {
            url,
            ..Default::default()
        };
        let resolved = store().with_resolver(crate::recording::resolver::Resolver::with_secret(
            &resolver, None,
        ));
        assert_eq!(resolved.keep(&files, &meta()), Vec::<PathBuf>::new());
        server.join().unwrap();
        resolver_server.join().unwrap();
        assert!(files.iter().all(|f| f.exists()), "kept");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// After an upload the webhook is told: one POST with the call, its
    /// metadata, and each uploaded object's key, URL, type and size; a file
    /// that could not be uploaded is named as such.
    #[cfg(feature = "s3")]
    #[test]
    #[allow(clippy::too_many_lines)] // One upload, then all it should have told.
    fn uploads_are_notified_to_the_webhook() {
        use std::sync::atomic::Ordering::Relaxed;
        let dir = std::env::temp_dir().join(format!("rtpflux-s3-hook-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (wav, json) = (dir.join("c-1.wav"), dir.join("c-1.json"));
        std::fs::write(&wav, b"RIFF....").unwrap();
        std::fs::write(&json, b"{}").unwrap();
        // The WAV is stored; the JSON fails all three attempts.
        let (endpoint, _seen, server) = fake_s3(vec![200, 500, 500, 500]);
        let (hook, posts, hook_server) = fake_s3(vec![200]);
        let webhook = crate::recording::webhook::WebhookConfig {
            url: format!("{hook}/rec?token=t"),
            ..Default::default()
        };
        let config = S3Config {
            bucket: "rec".to_owned(),
            region: "eu-west-1".to_owned(),
            endpoint: Some(endpoint.clone()),
            prefix: "calls/".to_owned(),
            path_style: true,
            webhook: Some(webhook.clone()),
            ..S3Config::default()
        };
        assert_eq!(config.problems().len(), 0, "{:?}", config.problems());
        let activity = std::sync::Arc::new(crate::recording::activity::Activity::default());
        let notifier = crate::recording::webhook::Notifier::start_with_secret(
            &webhook,
            None,
            std::sync::Arc::clone(&activity),
        )
        .unwrap();
        let store = s3::S3Store::new(
            &S3Config {
                webhook: None,
                ..config
            },
            rusty_s3::Credentials::new("k", "s"),
        )
        .unwrap()
        .with_backoff(std::time::Duration::from_millis(1))
        .with_activity(std::sync::Arc::clone(&activity))
        .with_notifier(notifier);
        let left = store.keep(&[wav.clone(), json.clone()], &meta());
        assert_eq!(left, std::slice::from_ref(&json));
        drop(store); // waits for the notification
        server.join().unwrap();
        hook_server.join().unwrap();
        let (line, headers, body) = posts.recv().unwrap();
        assert!(line.starts_with("POST /rec?token=t "), "{line}");
        let h = headers.to_ascii_lowercase();
        for needle in [
            "content-type: application/json",
            "x-rtpflux-event: recording.uploaded",
            "x-rtpflux-delivery: ",
            "x-rtpflux-timestamp: ",
        ] {
            assert!(h.contains(needle), "{needle}: {headers}");
        }
        assert!(
            !h.contains("x-rtpflux-signature"),
            "no secret, no signature"
        );
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["event"], "recording.uploaded");
        assert_eq!(v["call_id"], "call-1@example");
        assert_eq!(v["from_tag"], "alice");
        assert_eq!(v["to_tag"], "bob");
        assert_eq!(v["metadata"]["agent"], "42");
        assert_eq!(v["bucket"], "rec");
        assert_eq!(v["complete"], false);
        assert_eq!(v["not_uploaded"], serde_json::json!(["c-1.json"]));
        let files = v["files"].as_array().unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0]["key"], "calls/c-1.wav");
        assert_eq!(files[0]["url"], format!("{endpoint}/rec/calls/c-1.wav"));
        assert_eq!(files[0]["content_type"], "audio/wav");
        assert_eq!(files[0]["size"], 8);
        // Counted and listed for the web UI and /metrics.
        let up = &activity.uploads()[0];
        assert_eq!(
            (
                &up["call_id"],
                &up["complete"],
                &up["files"][0]["key"],
                &up["files"][1]["key"]
            ),
            (
                &serde_json::json!("call-1@example"),
                &serde_json::json!(false),
                &serde_json::json!("calls/c-1.wav"),
                &serde_json::Value::Null
            )
        );
        assert!(
            !up["files"][1]["error"].as_str().unwrap().contains("X-Amz"),
            "no signature in the error: {up}"
        );
        assert_eq!(activity.deliveries()[0]["outcome"], "delivered");
        assert_eq!(
            (
                activity.uploaded.load(Relaxed),
                activity.uploads_failed.load(Relaxed),
                activity.webhooks_delivered.load(Relaxed)
            ),
            (1, 1, 1)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Answers each request on a listener of its own with `answers` in turn
    /// (status, body); returns its URL and the requests seen.
    #[cfg(feature = "s3")]
    fn answering(
        answers: Vec<(u16, String)>,
    ) -> (
        String,
        std::sync::mpsc::Receiver<(String, serde_json::Value)>,
        std::thread::JoinHandle<()>,
    ) {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || {
            for (status, answer) in answers {
                let (mut conn, _) = listener.accept().unwrap();
                let mut r = BufReader::new(conn.try_clone().unwrap());
                let (mut headers, mut len) = (String::new(), 0usize);
                loop {
                    let mut h = String::new();
                    r.read_line(&mut h).unwrap();
                    if h == "\r\n" {
                        break;
                    }
                    let h = h.to_ascii_lowercase();
                    if let Some(v) = h.strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                    headers.push_str(&h);
                }
                let mut body = vec![0; len];
                r.read_exact(&mut body).unwrap();
                write!(
                    conn,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                )
                .unwrap();
                tx.send((headers, serde_json::from_slice(&body).unwrap()))
                    .unwrap();
            }
        });
        (format!("http://{addr}/storage"), rx, t)
    }

    /// A recording in a directory of its own, `acme/c-1.wav` and `.json`.
    #[cfg(feature = "s3")]
    fn recorded(test: &str) -> (PathBuf, Vec<PathBuf>) {
        let dir = std::env::temp_dir().join(format!("rtpflux-{test}-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("acme")).unwrap();
        let files = vec![dir.join("acme/c-1.wav"), dir.join("acme/c-1.json")];
        std::fs::write(&files[0], b"RIFF....").unwrap();
        std::fs::write(&files[1], b"{}").unwrap();
        (dir, files)
    }

    /// A store with `default` as its bucket's endpoint that asks `resolver`.
    #[cfg(feature = "s3")]
    fn resolving(
        default: &str,
        dir: &Path,
        resolver: &crate::recording::resolver::ResolverConfig,
    ) -> s3::S3Store {
        let config = S3Config {
            bucket: "rec".to_owned(),
            region: "eu-west-1".to_owned(),
            endpoint: Some(default.to_owned()),
            path_style: true,
            ..S3Config::default()
        };
        s3::S3Store::new(&config, rusty_s3::Credentials::new("k", "s"))
            .unwrap()
            .with_backoff(std::time::Duration::from_millis(1))
            .with_root(dir)
            .with_resolver(crate::recording::resolver::Resolver::with_secret(
                resolver,
                Some(b"key".to_vec()),
            ))
    }

    #[cfg(feature = "s3")]
    fn two_targets(endpoint: &str) -> String {
        serde_json::json!({
            "storage": "eu-1", "bucket": "acme-eu", "files": {
                "acme/c-1.wav": { "key": "7/c-1.wav", "url": format!("{endpoint}/acme-eu/7/c-1.wav?X-Amz-Signature=w") },
                "acme/c-1.json": { "key": "7/c-1.json", "url": format!("{endpoint}/acme-eu/7/c-1.json?X-Amz-Signature=j") },
            }
        })
        .to_string()
    }

    /// The resolver is asked (signed, retried after a 503), the files are
    /// `PUT` to the URLs it gives, and the webhook names that bucket.
    #[cfg(feature = "s3")]
    #[test]
    fn a_recording_goes_where_the_resolver_says() {
        let (dir, files) = recorded("resolved");
        let (other, puts, other_server) = fake_s3(vec![200, 200]);
        let (hook, posts, hook_server) = fake_s3(vec![200]);
        let (url, asked, resolver_server) =
            answering(vec![(503, String::new()), (200, two_targets(&other))]);
        let activity = std::sync::Arc::new(crate::recording::activity::Activity::default());
        let notifier = crate::recording::webhook::Notifier::start_with_secret(
            &crate::recording::webhook::WebhookConfig {
                url: hook,
                ..Default::default()
            },
            None,
            std::sync::Arc::clone(&activity),
        )
        .unwrap();
        let resolver = crate::recording::resolver::ResolverConfig {
            url,
            backoff_ms: 10,
            ..Default::default()
        };
        // The default bucket is unreachable: nothing may go there.
        let store = resolving("http://127.0.0.1:9", &dir, &resolver)
            .with_activity(std::sync::Arc::clone(&activity))
            .with_notifier(notifier);
        assert_eq!(store.keep(&files, &meta()), Vec::<PathBuf>::new());
        drop(store);
        for t in [other_server, hook_server, resolver_server] {
            t.join().unwrap();
        }
        assert!(files.iter().all(|f| !f.exists()), "uploaded, so removed");
        let (headers, question) = asked.iter().last().unwrap();
        assert!(headers.contains("x-rtpflux-event: recording.storage"));
        assert!(
            headers.contains("x-rtpflux-signature: sha256="),
            "{headers}"
        );
        assert_eq!(question["call_id"], "call-1@example");
        assert_eq!(question["metadata"]["agent"], "42");
        assert_eq!(
            question["files"][0],
            serde_json::json!({"name": "acme/c-1.wav", "content_type": "audio/wav", "size": 8})
        );
        let puts: Vec<_> = puts.iter().collect();
        assert!(
            puts[0]
                .0
                .starts_with("PUT /acme-eu/7/c-1.wav?X-Amz-Signature=w ")
        );
        assert_eq!(puts[0].2, b"RIFF....");
        assert!(puts[1].0.starts_with("PUT /acme-eu/7/c-1.json?"));
        let v: serde_json::Value = serde_json::from_slice(&posts.recv().unwrap().2).unwrap();
        assert_eq!(
            (&v["storage"], &v["bucket"]),
            (&"eu-1".into(), &"acme-eu".into())
        );
        assert_eq!(v["files"][0]["key"], "7/c-1.wav");
        assert_eq!(
            v["files"][0]["url"],
            format!("{other}/acme-eu/7/c-1.wav"),
            "no signature"
        );
        assert_eq!(v["complete"], true);
        assert_eq!(activity.uploads()[0]["bucket"], "acme-eu");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// No storage of its own, no usable answer, or a storage that fails
    /// halfway: the whole recording goes to the configured bucket. With
    /// `on_failure = "keep"` it stays on the disk instead.
    #[cfg(feature = "s3")]
    #[test]
    fn without_a_usable_storage_the_default_or_the_disk() {
        use crate::recording::resolver::{OnFailure, ResolverConfig};
        // The other storage takes the first file, then fails three times.
        let (other, _puts, other_server) = fake_s3(vec![200, 500, 500, 500]);
        for (name, answer) in [
            ("none", (204, String::new())),
            ("own", (200, "{}".to_owned())),
            ("refused", (403, String::new())),
            ("nonsense", (200, "<html>".to_owned())),
            ("halfway", (200, two_targets(&other))),
        ] {
            let (dir, files) = recorded(&format!("fallback-{name}"));
            let (default, puts, default_server) = fake_s3(vec![200, 200]);
            let (url, _asked, resolver_server) = answering(vec![answer]);
            let resolver = ResolverConfig {
                url,
                attempts: 1,
                ..Default::default()
            };
            let store = resolving(&default, &dir, &resolver);
            assert_eq!(store.keep(&files, &meta()), Vec::<PathBuf>::new(), "{name}");
            default_server.join().unwrap();
            resolver_server.join().unwrap();
            let lines: Vec<_> = puts.iter().map(|p| p.0).collect();
            assert!(
                lines[0].starts_with("PUT /rec/acme/c-1.wav?"),
                "{name}: {lines:?}"
            );
            assert!(
                lines[1].starts_with("PUT /rec/acme/c-1.json?"),
                "{name}: {lines:?}"
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }
        other_server.join().unwrap();

        let (dir, files) = recorded("fallback-keep");
        let resolver = ResolverConfig {
            url: "http://127.0.0.1:9/storage".to_owned(),
            attempts: 2,
            backoff_ms: 10,
            on_failure: OnFailure::Keep,
            ..Default::default()
        };
        let activity = std::sync::Arc::new(crate::recording::activity::Activity::default());
        let store = resolving("http://127.0.0.1:9", &dir, &resolver)
            .with_activity(std::sync::Arc::clone(&activity));
        assert_eq!(store.keep(&files, &meta()), files);
        assert!(files.iter().all(|f| f.exists()));
        assert_eq!(activity.uploads()[0]["complete"], false);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Against a real S3-compatible server, when one is named: set
    /// `RTPFLUX_S3_TEST_ENDPOINT` (e.g. `http://127.0.0.1:9000` for `MinIO`),
    /// `RTPFLUX_S3_TEST_BUCKET`, `AWS_ACCESS_KEY_ID` and
    /// `AWS_SECRET_ACCESS_KEY`, then run with `--ignored`. The bucket is
    /// created if needed; an upload is read back and compared.
    #[cfg(feature = "s3")]
    #[test]
    #[ignore = "needs an S3-compatible server"]
    fn a_real_server_accepts_the_signatures() {
        use rusty_s3::S3Action as _;
        let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
        let config = S3Config {
            bucket: env("RTPFLUX_S3_TEST_BUCKET"),
            region: std::env::var("AWS_REGION").unwrap_or_else(|_| "us-east-1".to_owned()),
            endpoint: Some(env("RTPFLUX_S3_TEST_ENDPOINT")),
            prefix: "rtpflux-test/".to_owned(),
            path_style: true,
            keep_local: true,
            ..S3Config::default()
        };
        let creds =
            rusty_s3::Credentials::new(env("AWS_ACCESS_KEY_ID"), env("AWS_SECRET_ACCESS_KEY"));
        let bucket = rusty_s3::Bucket::new(
            config.endpoint().parse().unwrap(),
            rusty_s3::UrlStyle::Path,
            config.bucket.clone(),
            config.region.clone(),
        )
        .unwrap();
        let create = bucket
            .create_bucket(&creds)
            .sign(std::time::Duration::from_secs(60));
        let _ = ureq::put(create.as_str()).send_empty();
        let path =
            std::env::temp_dir().join(format!("rtpflux-real-s3-{}.json", std::process::id()));
        std::fs::write(&path, b"{\"hello\": 1}").unwrap();
        let store = s3::S3Store::new(&config, creds.clone()).unwrap();
        let key = store.upload(&path).unwrap();
        let get = bucket
            .get_object(Some(&creds), &key)
            .sign(std::time::Duration::from_secs(60));
        let body = ureq::get(get.as_str())
            .call()
            .unwrap()
            .body_mut()
            .read_to_vec()
            .unwrap();
        assert_eq!(body, b"{\"hello\": 1}");
        std::fs::remove_file(&path).unwrap();
    }
}
