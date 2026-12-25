//! The `google-drive` service, as Xray-core v26.11.9's `drive.go` reaches
//! Google Drive's v3 API: an access token from the refresh token, objects
//! as files in the folder `remoteFolder` names by id, their names flat with
//! `~`, small ones in the description and larger ones uploaded as media,
//! and file ids remembered by name for every session of the outbound. The
//! same files serve as slots, written and read again by id.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use http::Method;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use xray_proxy::go_url::{self, Encoding};
use zeroize::Zeroizing;

use super::client::{ServiceResponse, ServiceResponseHead};
use super::gojson;
use super::http_storage::{token_expiry, HttpShared, SessionHttp};
use super::redirect::{new_request_url, Followed};
use super::s3::{jitter, INITIAL_BACKOFF, MAX_ATTEMPTS, MAX_BACKOFF};
use super::slots::{SlotProtocolStore, SlotStore};
use super::storage::{Entry, Storage, StorageError};
use super::template::flatten;

pub(crate) const DRIVE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub(crate) const DRIVE_FILES_URL: &str = "https://www.googleapis.com/drive/v3/files";
pub(crate) const DRIVE_UPLOAD_URL: &str = "https://www.googleapis.com/upload/drive/v3/files";
const FLAT_SEPARATOR: &str = "~";
const BOUNDARY: &str = "xdrive-boundary";
const PAGE_SIZE: usize = 1000;
/// `driveMaxInflight`: requests in flight a session, and HTTP/1.1
/// connections a host.
pub(crate) const MAX_INFLIGHT: usize = 64;
/// The largest object that goes in a description instead of a body.
const INLINE_LIMIT: usize = 12000;
/// `driveMaxResponse`: the largest answer read; a larger one fails the
/// request.
const MAX_ANSWER: usize = 32 << 20;
/// `driveReservedInflight`: requests in flight a session keeps for the slot
/// reads and writes that must not wait behind bodies -- watermarks, the head
/// and its acks.
const METADATA_INFLIGHT: usize = 48;
const RESERVED_INFLIGHT: usize = 8;
const MEDIA_INFLIGHT: usize = 16;
const HEAD_MEDIA_INFLIGHT: usize = 4;
/// `driveCooldown`: how long every request of the storage waits, jittered,
/// once Drive throttled one.
const COOLDOWN: Duration = Duration::from_secs(2);
/// `driveRequestSpacing`: GET requests share one pacing clock.
const REQUEST_SPACING: Duration = Duration::from_nanos(12_500_000);
/// `driveSlotRead`: one try of a slot description read.
const SLOT_READ_TIMEOUT: Duration = Duration::from_secs(3);
/// `driveSlotWrite`: one try of a slot write without a body.
#[allow(dead_code)]
const SLOT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// `tokenRefreshBackoff` and `maxTokenBackoff`: how long a failed token fetch
/// keeps the next one off, doubling.
const TOKEN_REFRESH_BACKOFF: Duration = Duration::from_secs(30);
const MAX_TOKEN_BACKOFF: Duration = Duration::from_secs(5 * 60);
/// A token fetch shared by every waiter ends after this long.
const TOKEN_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Files a deletion removes at once.
const DELETE_WORKERS: usize = 8;
const MAX_TOKEN_ANSWER: usize = 1 << 20;
const JSON: &str = "application/json; charset=UTF-8";

/// Where a storage's requests go, Google's own unless a test says otherwise.
#[derive(Clone, Debug)]
pub(crate) struct DriveUrls {
    pub token: String,
    pub files: String,
    pub upload: String,
}

impl Default for DriveUrls {
    fn default() -> Self {
        Self {
            token: DRIVE_TOKEN_URL.to_owned(),
            files: DRIVE_FILES_URL.to_owned(),
            upload: DRIVE_UPLOAD_URL.to_owned(),
        }
    }
}

/// What the sessions of one storage share: the folder, the secrets, the
/// connections, the token and the ids found so far.
pub(crate) struct DriveShared {
    folder: String,
    client_id: Zeroizing<String>,
    client_secret: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
    pub http: Arc<HttpShared>,
    pub urls: DriveUrls,
    pub backoff: Duration,
    /// [`COOLDOWN`], or less in tests.
    pub cooldown: Duration,
    token: Mutex<TokenState>,
    /// One foreground fetch at a time; waiters read what it stored.
    token_lock: tokio::sync::Mutex<()>,
    ids: Mutex<HashMap<String, String>>,
    /// Until when every request waits after Drive throttled one.
    cool_until: Mutex<Option<Instant>>,
    /// The growing cooldown base (`coolDelay`).
    cool_delay: Mutex<Duration>,
    /// `nextRequest`: GET requests leave at least REQUEST_SPACING apart.
    next_request: Mutex<Option<Instant>>,
}

/// The access token and what the last fetches left: `token`, `tokenExpiry`,
/// `tokenLifetime`, `refreshing`, `authErr`, `tokenRetryAt`, `tokenBackoff`
/// and `lastTokenErr`.
#[derive(Default)]
struct TokenState {
    token: Option<(Zeroizing<String>, Instant)>,
    lifetime: Duration,
    refreshing: bool,
    /// Google refused the credentials themselves; nothing retries them.
    auth_err: Option<String>,
    retry_at: Option<Instant>,
    backoff: Duration,
    last_err: Option<String>,
}

/// Why no access token came.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TokenError {
    /// `authError`: Google refused the client or the refresh token.
    Auth(String),
    Failed(String),
}

impl std::fmt::Debug for DriveShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DriveShared")
            .field("folder", &self.folder)
            .finish_non_exhaustive()
    }
}

impl DriveShared {
    /// `newDriveStorage`: a folder and three secrets, none empty.
    pub(crate) fn new(
        folder: &str,
        secrets: &[Zeroizing<String>],
        http: Arc<HttpShared>,
    ) -> Result<Self, String> {
        if folder.is_empty() {
            return Err(r#"empty "remoteFolder", it must be a Google Drive folder id"#.to_owned());
        }
        if secrets.len() != 3 {
            return Err(
                "Google Drive needs 3 secrets in order of ClientID, ClientSecret, RefreshToken"
                    .to_owned(),
            );
        }
        if let Some(index) = secrets.iter().position(|secret| secret.is_empty()) {
            return Err(format!("Google Drive secret {index} is empty"));
        }
        Ok(Self {
            folder: folder.to_owned(),
            client_id: secrets[0].clone(),
            client_secret: secrets[1].clone(),
            refresh_token: secrets[2].clone(),
            http,
            urls: DriveUrls::default(),
            backoff: INITIAL_BACKOFF,
            cooldown: COOLDOWN,
            token: Mutex::new(TokenState::default()),
            token_lock: tokio::sync::Mutex::new(()),
            ids: Mutex::new(HashMap::new()),
            cool_until: Mutex::new(None),
            cool_delay: Mutex::new(Duration::ZERO),
            next_request: Mutex::new(None),
        })
    }

    fn remember(&self, name: &str, id: &str) {
        self.ids
            .lock()
            .unwrap()
            .insert(name.to_owned(), id.to_owned());
    }

    fn forget(&self, name: &str) {
        self.ids.lock().unwrap().remove(name);
    }

    fn cached(&self, name: &str) -> Option<String> {
        self.ids.lock().unwrap().get(name).cloned()
    }

    /// `invalidateToken`: drops the token a 401 answered, unless a newer one
    /// already took its place.
    pub(crate) fn invalidate_token(&self, used: &str) {
        let mut state = self.token.lock().unwrap();
        if state
            .token
            .as_ref()
            .is_some_and(|(token, _)| token.as_str() == used)
        {
            state.token = None;
        }
    }

    /// The cached token if it is still good, starting a background refresh
    /// once a fifth of its lifetime is left; the refused credentials' error
    /// if Google refused them.
    fn cached_token(self: &Arc<Self>) -> Option<Result<Zeroizing<String>, TokenError>> {
        let mut state = self.token.lock().unwrap();
        if let Some(error) = &state.auth_err {
            return Some(Err(TokenError::Auth(error.clone())));
        }
        let now = Instant::now();
        let (token, expiry) = state.token.clone().filter(|(_, expiry)| now < *expiry)?;
        let lifetime = state.lifetime;
        if !lifetime.is_zero()
            && expiry.saturating_duration_since(now) < lifetime / 5
            && !state.refreshing
            && state.retry_at.is_none_or(|at| now >= at)
        {
            state.refreshing = true;
            let shared = Arc::clone(self);
            tokio::spawn(async move { shared.refresh_in_background().await });
        }
        Some(Ok(token))
    }

    /// `accessToken`: the cached token, or one a single fetch gets for every
    /// waiter. A failed fetch holds the next one off for a while, and Google's
    /// refusal of the credentials holds every request off for good.
    pub(crate) async fn access_token(self: &Arc<Self>) -> Result<Zeroizing<String>, TokenError> {
        if let Some(cached) = self.cached_token() {
            return cached;
        }
        let _flight = self.token_lock.lock().await;
        if let Some(cached) = self.cached_token() {
            return cached;
        }
        {
            let state = self.token.lock().unwrap();
            if let (Some(at), Some(error)) = (state.retry_at, &state.last_err) {
                if Instant::now() < at {
                    return Err(TokenError::Failed(error.clone()));
                }
            }
        }
        // The fetch outlives a waiter that gives up, as Xray-core's shared
        // flight does, and stores what it found for the next one.
        let shared = Arc::clone(self);
        let fetched = tokio::spawn(async move {
            let result = tokio::time::timeout(TOKEN_FETCH_TIMEOUT, shared.fetch_token())
                .await
                .unwrap_or_else(|_| {
                    Err(TokenError::Failed(
                        "failed to refresh the access token > timed out".to_owned(),
                    ))
                });
            shared.settle_fetch(&result);
            result
        })
        .await
        .unwrap_or_else(|_| Err(TokenError::Failed("the token fetch stopped".to_owned())))?;
        Ok(fetched.0)
    }

    /// What a fetch leaves behind, for the foreground and the background
    /// alike.
    fn settle_fetch(&self, result: &Result<(Zeroizing<String>, Duration), TokenError>) {
        let mut state = self.token.lock().unwrap();
        match result {
            Ok((token, lifetime)) => {
                if state.auth_err.is_none() {
                    let expiry = if *lifetime > Duration::from_secs(60) {
                        *lifetime - Duration::from_secs(60)
                    } else {
                        *lifetime
                    };
                    let expiry = Instant::now()
                        .checked_add(expiry)
                        .unwrap_or_else(Instant::now);
                    state.token = Some((token.clone(), expiry));
                    state.lifetime = *lifetime;
                    state.backoff = Duration::ZERO;
                    state.retry_at = None;
                    state.last_err = None;
                }
            }
            Err(error) => {
                let message = match error {
                    TokenError::Auth(message) => {
                        state.auth_err.get_or_insert_with(|| message.clone());
                        message
                    }
                    TokenError::Failed(message) => message,
                };
                state.last_err = Some(message.clone());
                // `noteTokenFailure`.
                state.backoff = if state.backoff.is_zero() {
                    TOKEN_REFRESH_BACKOFF
                } else {
                    (2 * state.backoff).min(MAX_TOKEN_BACKOFF)
                };
                state.retry_at = Instant::now().checked_add(state.backoff);
            }
        }
    }

    /// `refreshTokenBackground`.
    async fn refresh_in_background(self: Arc<Self>) {
        let result = tokio::time::timeout(TOKEN_FETCH_TIMEOUT, self.fetch_token())
            .await
            .unwrap_or_else(|_| {
                Err(TokenError::Failed(
                    "failed to refresh the access token > timed out".to_owned(),
                ))
            });
        self.settle_fetch(&result);
        self.token.lock().unwrap().refreshing = false;
    }

    /// `fetchToken`: a token and its lifetime from the refresh token. Google
    /// refusing the client or the refresh token is an [`TokenError::Auth`].
    async fn fetch_token(&self) -> Result<(Zeroizing<String>, Duration), TokenError> {
        let form = Zeroizing::new(go_url::encode_values(&[
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.as_str()),
            ("refresh_token", self.refresh_token.as_str()),
            ("grant_type", "refresh_token"),
        ]));
        let url = new_request_url(&self.urls.token).map_err(|error| {
            TokenError::Failed(format!("failed to build the token request > {error}"))
        })?;
        let answer = self
            .http
            .send_token(Followed {
                method: Method::POST,
                url,
                headers: vec![(
                    "Content-Type".to_owned(),
                    "application/x-www-form-urlencoded".to_owned(),
                )],
                body: Bytes::copy_from_slice(form.as_bytes()),
                max_body: MAX_TOKEN_ANSWER,
            })
            .await
            .map_err(|error| {
                TokenError::Failed(format!("failed to refresh the access token > {error}"))
            })?;
        let body = &answer.body[..answer.body.len().min(MAX_TOKEN_ANSWER)];
        if answer.status != 200 {
            if retryable_status(answer.status) || answer.status == 408 {
                self.delay_requests(&answer);
            }
            if let Ok(code) = gojson::root(body).and_then(|root| gojson::string(&root, "error")) {
                if matches!(
                    code.as_str(),
                    "invalid_grant" | "invalid_client" | "unauthorized_client"
                ) {
                    return Err(TokenError::Auth(format!(
                        "Google rejected the OAuth credentials ({code}); create a new refresh token, see the XDRIVE setup guide"
                    )));
                }
            }
            return Err(TokenError::Failed(format!(
                "the token endpoint answered {}: {}",
                answer.status,
                String::from_utf8_lossy(body)
            )));
        }
        let parsed = gojson::root(body).and_then(|object| {
            Ok((
                gojson::string(&object, "access_token")?,
                gojson::int64(&object, "expires_in")?,
            ))
        });
        let Ok((token, lifetime)) = parsed else {
            return Err(TokenError::Failed(
                "failed to parse the token response".to_owned(),
            ));
        };
        if token.is_empty() {
            return Err(TokenError::Failed(
                "the token endpoint returned no access token".to_owned(),
            ));
        }
        let lifetime =
            token_expiry(Instant::now(), lifetime).saturating_duration_since(Instant::now());
        Ok((Zeroizing::new(token), lifetime))
    }

    /// `pace`: GET requests share one pacing clock, leaving its next slot
    /// free for the caller.
    async fn pace_request(&self) {
        let now = Instant::now();
        let wait = {
            let mut next = self.next_request.lock().unwrap();
            let start = next.map(|at| at.max(now)).unwrap_or(now);
            *next = Some(start.checked_add(REQUEST_SPACING).unwrap_or(start));
            start.saturating_duration_since(now)
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }

    /// `waitCool`: the wait every request makes while Drive throttles.
    async fn wait_cool(&self) {
        let until = *self.cool_until.lock().unwrap();
        if let Some(until) = until {
            tokio::time::sleep_until(until).await;
        }
    }

    /// `delayRequests`: honor `Retry-After` (seconds or an HTTP date, preferring
    /// Drive's `Date` clock), grow the cooldown 2 s .. 30 s, and make every
    /// queued request wait until then.
    fn delay_requests(&self, response: &ServiceResponse) {
        let now = Instant::now();
        let mut retry = Duration::ZERO;
        if let Some(raw) = response.retry_after.as_deref() {
            if !raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()) {
                let seconds = raw.parse::<u64>().unwrap_or(u64::MAX).min(31_536_000);
                retry = Duration::from_secs(seconds);
            } else if let Some(until) = http_date_system_time(raw) {
                let base = response
                    .date
                    .as_deref()
                    .and_then(http_date_system_time)
                    .unwrap_or_else(SystemTime::now);
                retry = until.duration_since(base).unwrap_or(Duration::ZERO);
            }
        }
        let mut cool_delay = self.cool_delay.lock().unwrap();
        let mut cool_until = self.cool_until.lock().unwrap();
        let current = cool_until
            .map(|until| until.saturating_duration_since(now))
            .unwrap_or(Duration::ZERO);
        let delay = if current.is_zero() {
            let expired = cool_until.is_some_and(|until| {
                now.saturating_duration_since(until) >= Duration::from_secs(60)
            });
            if expired {
                *cool_delay = Duration::ZERO;
            }
            let base = if *cool_delay == Duration::ZERO {
                self.cooldown
            } else {
                (*cool_delay * 2)
                    .max(Duration::from_secs(2))
                    .min(Duration::from_secs(30))
            };
            *cool_delay = base;
            jitter(base)
        } else {
            current
        };
        *cool_until = now.checked_add(delay.max(retry));
    }
}

fn next_lane(lane: Lane) -> Lane {
    match lane {
        Lane::Media => Lane::Bulk,
        Lane::Bulk => Lane::Reserved,
        Lane::Reserved => Lane::Media,
        Lane::HeadMedia => Lane::Bulk,
    }
}

fn http_date_system_time(raw: &str) -> Option<SystemTime> {
    let (seconds, nanos) = super::s3::parse_http_date(raw)?;
    let seconds = u64::try_from(seconds).ok()?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::new(seconds, nanos))
}

/// `rateLimited`: whether a 403's JSON names one of Drive's rate limits.
pub(crate) fn rate_limited(payload: &[u8]) -> bool {
    let parsed = gojson::root(payload).and_then(|root| {
        let Some(error) = gojson::object(&root, "error")? else {
            return Ok((String::new(), Vec::new()));
        };
        let status = gojson::string(error, "status")?;
        let reasons = match gojson::field(error, "errors") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(serde_json::Value::Array(items)) => items
                .iter()
                .map(|item| match item {
                    serde_json::Value::Object(item) => gojson::string(item, "reason"),
                    serde_json::Value::Null => Ok(String::new()),
                    _ => Err(()),
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(()),
        };
        Ok((status, reasons))
    });
    let Ok((status, reasons)) = parsed else {
        return false;
    };
    reasons.iter().any(|reason| {
        matches!(
            reason.as_str(),
            "rateLimitExceeded" | "userRateLimitExceeded" | "sharingRateLimitExceeded"
        )
    }) || status == "RESOURCE_EXHAUSTED"
}

/// `retryableStatus`.
fn retryable_status(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504)
}

/// `quoteDriveValue`: a value inside the single quotes of a Drive query.
pub(crate) fn quote_value(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

/// `multipartBody`: an upload's metadata and data.
pub(crate) fn multipart_body(metadata: &[u8], data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(metadata.len() + data.len() + 160);
    body.extend_from_slice(
        format!("--{BOUNDARY}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n").as_bytes(),
    );
    body.extend_from_slice(metadata);
    body.extend_from_slice(
        format!("\r\n--{BOUNDARY}\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes(),
    );
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    body
}

/// The metadata `json.Marshal` gives a map: keys sorted.
fn metadata(name: Option<&str>, description: Option<&str>, parent: Option<&str>) -> String {
    let mut fields = Vec::new();
    if let Some(description) = description {
        fields.push(format!("\"description\":{}", gojson::quote(description)));
    }
    if let Some(name) = name {
        fields.push(format!("\"name\":{}", gojson::quote(name)));
    }
    if let Some(parent) = parent {
        fields.push(format!("\"parents\":[{}]", gojson::quote(parent)));
    }
    format!("{{{}}}", fields.join(","))
}

/// One session's view of the folder: its connections and its requests in
/// flight, with the token and ids of the storage.
#[derive(Debug)]
pub(crate) struct DriveStorage {
    shared: Arc<DriveShared>,
    http: SessionHttp,
    inflight: Semaphore,
    /// `reserved`: the lane of watermarks, the head and acks.
    reserved: Semaphore,
    /// `media`: media transfers, separate from metadata.
    media: Semaphore,
    /// `headMedia`: reserved HTTP permits in the media pool for the head
    /// slot read, so body transfers cannot starve it.
    head_media: Semaphore,
}

/// Which requests a slot read or write goes with: [`Lane::Reserved`] keeps
/// watermarks, the head and acks off the queue bodies wait in, and
/// [`Lane::Media`] keeps media bodies out of the metadata lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lane {
    Bulk,
    Reserved,
    Media,
    HeadMedia,
}

/// A file a listing found.
struct DriveFile {
    id: String,
    description: String,
}

impl DriveStorage {
    #[cfg(test)]
    pub(super) async fn hold_all_media_for_test(&self) -> tokio::sync::SemaphorePermit<'_> {
        self.media
            .acquire_many(MEDIA_INFLIGHT as u32)
            .await
            .unwrap()
    }

    pub(crate) fn new(shared: Arc<DriveShared>, http: SessionHttp) -> Self {
        Self {
            shared,
            http,
            inflight: Semaphore::new(METADATA_INFLIGHT),
            reserved: Semaphore::new(RESERVED_INFLIGHT),
            media: Semaphore::new(MEDIA_INFLIGHT),
            head_media: Semaphore::new(HEAD_MEDIA_INFLIGHT),
        }
    }

    fn file_url(&self, id: &str, query: &str) -> String {
        format!(
            "{}/{}?{query}",
            self.shared.urls.files,
            go_url::escape(id.as_bytes(), Encoding::PathSegment)
        )
    }

    /// `do`: up to eight tries with a growing jittered pause, after a failed
    /// request, a rejected token, a 403 for a rate limit or a status worth
    /// another try. Every try first waits out a cooldown Drive's throttling
    /// started; `timeout` bounds one try, and a try it ends tells the session
    /// its connection stalled. Refused credentials end every try at once.
    async fn exchange(
        &self,
        method: Method,
        target: &str,
        content_type: &str,
        body: Option<Bytes>,
    ) -> Result<ServiceResponse, StorageError> {
        self.exchange_on(Lane::Bulk, None, method, target, content_type, body)
            .await
    }

    async fn exchange_on(
        &self,
        initial_lane: Lane,
        timeout: Option<Duration>,
        method: Method,
        target: &str,
        content_type: &str,
        body: Option<Bytes>,
    ) -> Result<ServiceResponse, StorageError> {
        self.exchange_on_attempts(
            initial_lane,
            timeout,
            method,
            target,
            content_type,
            body,
            Vec::new(),
            MAX_ATTEMPTS,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_on_with_headers(
        &self,
        initial_lane: Lane,
        timeout: Option<Duration>,
        method: Method,
        target: &str,
        content_type: &str,
        body: Option<Bytes>,
        extra_headers: Vec<(String, String)>,
    ) -> Result<ServiceResponse, StorageError> {
        self.exchange_on_attempts(
            initial_lane,
            timeout,
            method,
            target,
            content_type,
            body,
            extra_headers,
            MAX_ATTEMPTS,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_on_attempts(
        &self,
        initial_lane: Lane,
        timeout: Option<Duration>,
        method: Method,
        target: &str,
        content_type: &str,
        body: Option<Bytes>,
        extra_headers: Vec<(String, String)>,
        attempts: usize,
    ) -> Result<ServiceResponse, StorageError> {
        let url = new_request_url(target).map_err(|error| {
            StorageError::Failed(format!("failed to build a Drive request > {error}"))
        })?;
        let mut backoff = self.shared.backoff;
        let mut last = String::new();
        let mut lane = initial_lane;
        for attempt in 0..attempts {
            if attempt > 0 {
                tokio::time::sleep(jitter(backoff)).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
            self.shared.wait_cool().await;
            if method == Method::GET {
                self.shared.pace_request().await;
            }
            let token = match self.shared.access_token().await {
                Ok(token) => token,
                Err(TokenError::Auth(error)) => return Err(StorageError::Auth(error)),
                Err(TokenError::Failed(error)) => {
                    last = error;
                    continue;
                }
            };
            let mut headers = vec![(
                "Authorization".to_owned(),
                format!("Bearer {}", token.as_str()),
            )];
            if !content_type.is_empty() {
                headers.push(("Content-Type".to_owned(), content_type.to_owned()));
            }
            headers.extend(extra_headers.iter().cloned());
            let pool = match lane {
                Lane::Bulk => &self.inflight,
                Lane::Reserved => &self.reserved,
                Lane::Media => &self.media,
                Lane::HeadMedia => &self.head_media,
            };
            let permit = pool
                .acquire()
                .await
                .map_err(|_| StorageError::Failed("the session is closed".to_owned()))?;
            let began = Instant::now();
            let request = self.http.send_following(Followed {
                method: method.clone(),
                url: url.clone(),
                headers,
                body: body.clone().unwrap_or_default(),
                max_body: MAX_ANSWER,
            });
            let answer = match timeout {
                None => request.await,
                Some(limit) => match tokio::time::timeout(limit, request).await {
                    Ok(answer) => answer,
                    Err(_) => {
                        drop(permit);
                        self.http.stalled(began);
                        lane = next_lane(lane);
                        last = format!("Drive request timed out after {limit:?}");
                        continue;
                    }
                },
            };
            drop(permit);
            let answer = match answer {
                Ok(answer) => answer,
                Err(error) => {
                    lane = next_lane(lane);
                    last = format!("Drive request failed > {error}");
                    continue;
                }
            };
            if answer.body.len() > MAX_ANSWER {
                return Err(StorageError::Failed(format!(
                    "Drive response exceeds the {MAX_ANSWER} byte cap"
                )));
            }
            if answer.status == 401 {
                self.shared.invalidate_token(&token);
                last = "Drive rejected the access token".to_owned();
                continue;
            }
            if answer.status == 403 && rate_limited(&answer.body) {
                last = format!(
                    "Drive is rate limiting: {}",
                    String::from_utf8_lossy(&answer.body)
                );
                self.shared.delay_requests(&answer);
                continue;
            }
            if retryable_status(answer.status) {
                last = format!(
                    "Drive answered {}: {}",
                    answer.status,
                    String::from_utf8_lossy(&answer.body)
                );
                if answer.status == 429 || answer.retry_after.is_some() {
                    self.shared.delay_requests(&answer);
                }
                continue;
            }
            return Ok(answer);
        }
        Err(StorageError::Failed(last))
    }

    /// `query`: every file of the folder that meets `condition`, by name,
    /// page after page, their ids remembered.
    async fn query(&self, condition: &str) -> Result<HashMap<String, DriveFile>, StorageError> {
        let mut found = HashMap::new();
        let mut page_token = String::new();
        let q = format!(
            "'{}' in parents and trashed = false and {condition}",
            quote_value(&self.shared.folder)
        );
        let page_size = PAGE_SIZE.to_string();
        loop {
            let mut params = vec![
                ("q", q.as_str()),
                ("fields", "nextPageToken,files(id,name,description)"),
                ("pageSize", page_size.as_str()),
                ("supportsAllDrives", "true"),
                ("includeItemsFromAllDrives", "true"),
            ];
            if !page_token.is_empty() {
                params.push(("pageToken", page_token.as_str()));
            }
            let target = format!(
                "{}?{}",
                self.shared.urls.files,
                go_url::encode_values(&params)
            );
            let answer = self.exchange(Method::GET, &target, "", None).await?;
            if answer.status != 200 {
                return Err(StorageError::Failed(format!(
                    "Drive listing answered {}: {}",
                    answer.status,
                    String::from_utf8_lossy(&answer.body)
                )));
            }
            let parsed = gojson::root(&answer.body).and_then(|root| {
                let next = gojson::string(&root, "nextPageToken")?;
                let files = match gojson::field(&root, "files") {
                    None | Some(serde_json::Value::Null) => Vec::new(),
                    Some(serde_json::Value::Array(items)) => items
                        .iter()
                        .map(|item| match item {
                            serde_json::Value::Object(file) => Ok((
                                gojson::string(file, "id")?,
                                gojson::string(file, "name")?,
                                gojson::string(file, "description")?,
                            )),
                            serde_json::Value::Null => Ok(Default::default()),
                            _ => Err(()),
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                    Some(_) => return Err(()),
                };
                Ok((next, files))
            });
            let Ok((next, files)) = parsed else {
                return Err(StorageError::Failed(
                    "failed to parse the Drive listing".to_owned(),
                ));
            };
            for (id, name, description) in files {
                self.shared.remember(&name, &id);
                found.insert(name, DriveFile { id, description });
            }
            if next.is_empty() {
                return Ok(found);
            }
            page_token = next;
        }
    }

    /// `resolveID`: a name's file id, remembered or looked up.
    async fn resolve_id(&self, flat: &str) -> Result<String, StorageError> {
        if let Some(id) = self.shared.cached(flat) {
            return Ok(id);
        }
        let found = self
            .query(&format!("name = '{}'", quote_value(flat)))
            .await?;
        found
            .get(flat)
            .map(|file| file.id.clone())
            .ok_or(StorageError::NotFound)
    }

    /// Exact-name readback used after an ambiguous create reply.
    async fn readback_created_id(&self, flat: &str) -> Option<String> {
        let found = self
            .query(&format!("name = '{}'", quote_value(flat)))
            .await
            .ok()?;
        let id = found.get(flat)?.id.clone();
        self.shared.remember(flat, &id);
        Some(id)
    }

    async fn readback_created_slot(&self, flat: &str, id: &str) -> bool {
        self.query(&format!("name = '{}'", quote_value(flat)))
            .await
            .ok()
            .and_then(|found| found.get(flat).map(|file| file.id == id))
            .unwrap_or(false)
    }

    /// `create`: a file with a description and no body; its id. A create
    /// whose answer was ambiguous is confirmed by exact-name readback before
    /// any retry, so a generated object is not duplicated.
    async fn create(&self, name: &str, description: &str) -> Result<String, StorageError> {
        let flat = flatten(name);
        let body = metadata(Some(&flat), Some(description), Some(&self.shared.folder));
        let target = format!("{}?fields=id", self.shared.urls.files);
        let mut last = None;
        for attempt in 0..2 {
            if attempt > 0 {
                tokio::time::sleep(jitter(self.shared.backoff)).await;
            }
            let answer = self
                .exchange(Method::POST, &target, JSON, Some(Bytes::from(body.clone())))
                .await;
            match answer {
                Ok(answer) if answer.status == 200 => {
                    let id = parse_id(&answer.body)?;
                    if !id.is_empty() {
                        self.shared.remember(&flat, &id);
                    }
                    return Ok(id);
                }
                Err(StorageError::Failed(message)) => {
                    if let Some(id) = self.readback_created_id(&flat).await {
                        return Ok(id);
                    }
                    last = Some(StorageError::Failed(message));
                }
                Ok(answer) => {
                    return Err(StorageError::Failed(format!(
                        "Drive rejected the inline upload of {name} with {}: {}",
                        answer.status,
                        String::from_utf8_lossy(&answer.body)
                    )));
                }
                Err(error) => {
                    if let Some(id) = self.readback_created_id(&flat).await {
                        return Ok(id);
                    }
                    last = Some(error);
                }
            }
        }
        Err(last.unwrap_or_else(|| StorageError::Failed("Drive create failed".to_owned())))
    }

    /// `putMedia`: a file with a body, uploaded with its metadata.
    async fn put_media(&self, name: &str, data: &[u8]) -> Result<(), StorageError> {
        let flat = flatten(name);
        let body = multipart_body(
            metadata(Some(&flat), None, Some(&self.shared.folder)).as_bytes(),
            data,
        );
        let content_type = format!("multipart/related; boundary={BOUNDARY}");
        let answer = self
            .exchange(
                Method::POST,
                &self.shared.urls.upload.clone(),
                &content_type,
                Some(Bytes::from(body)),
            )
            .await?;
        if answer.status != 200 {
            return Err(StorageError::Failed(format!(
                "Drive upload of {name} answered {}: {}",
                answer.status,
                String::from_utf8_lossy(&answer.body)
            )));
        }
        let id = parse_id(&answer.body)?;
        if !id.is_empty() {
            self.shared.remember(&flat, &id);
        }
        Ok(())
    }

    /// `getInline`: the object a description holds in base64.
    async fn get_inline(&self, id: &str) -> Result<Bytes, StorageError> {
        let description = self.read_description(id).await?;
        if description.is_empty() {
            return Ok(Bytes::new());
        }
        base64::engine::general_purpose::STANDARD
            .decode(&description)
            .map(Bytes::from)
            .map_err(|error| {
                StorageError::Failed(format!("the inline data is not valid base64 > {error}"))
            })
    }

    /// `deleteID`: a file gone, a missing one too.
    async fn delete_id(&self, flat: &str, id: &str) -> Result<(), StorageError> {
        let target = self.file_url(id, "supportsAllDrives=true");
        let answer = self.exchange(Method::DELETE, &target, "", None).await?;
        self.shared.forget(flat);
        match answer.status {
            200 | 204 | 404 => Ok(()),
            status => Err(StorageError::Failed(format!(
                "Drive deletion of {flat} answered {status}: {}",
                String::from_utf8_lossy(&answer.body)
            ))),
        }
    }
}

/// The `id` of an answer, as `json.Unmarshal` into `struct{ID string}`.
fn parse_id(payload: &[u8]) -> Result<String, StorageError> {
    gojson::root(payload)
        .and_then(|root| gojson::string(&root, "id"))
        .map_err(|()| StorageError::Failed("failed to parse the Drive upload response".to_owned()))
}

#[async_trait]
impl Storage for DriveStorage {
    async fn put(&self, name: &str, data: Bytes) -> Result<(), StorageError> {
        if data.len() <= INLINE_LIMIT {
            let description = base64::engine::general_purpose::STANDARD.encode(&data);
            return self.create(name, &description).await.map(|_| ());
        }
        self.put_media(name, &data).await
    }

    async fn get(&self, name: &str) -> Result<Bytes, StorageError> {
        let flat = flatten(name);
        let id = self.resolve_id(&flat).await?;
        let payload = match self.read_body(&id).await {
            Err(StorageError::NotFound) => {
                self.shared.forget(&flat);
                return Err(StorageError::NotFound);
            }
            other => other?,
        };
        if !payload.is_empty() {
            return Ok(payload);
        }
        self.get_inline(&id).await
    }

    async fn delete(&self, name: &str) -> Result<(), StorageError> {
        let flat = flatten(name);
        match self.resolve_id(&flat).await {
            Ok(id) => self.delete_id(&flat, &id).await?,
            Err(StorageError::NotFound) => {}
            Err(error) => return Err(error),
        }
        let children = self
            .query(&format!(
                "name contains '{}'",
                quote_value(&format!("{flat}{FLAT_SEPARATOR}"))
            ))
            .await?;
        // Up to eight at once; every one is tried, and the first failure is
        // the answer, as Xray-core's workers do.
        let mut names: Vec<&String> = children.keys().collect();
        names.sort();
        let gate = Semaphore::new(DELETE_WORKERS);
        let deletions: Vec<_> = names
            .into_iter()
            .map(|name| {
                let gate = &gate;
                let id = &children[name].id;
                async move {
                    let _turn = gate.acquire().await;
                    self.delete_id(name, id).await
                }
            })
            .collect();
        futures_util::future::join_all(deletions)
            .await
            .into_iter()
            .find_map(Result::err)
            .map_or(Ok(()), Err)
    }

    async fn list(&self, prefix: &str) -> Result<Vec<Entry>, StorageError> {
        let flat = format!("{}{FLAT_SEPARATOR}", flatten(prefix));
        let found = self
            .query(&format!("name contains '{}'", quote_value(&flat)))
            .await?;
        let mut names: Vec<&String> = found.keys().collect();
        names.sort();
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        for name in names {
            // Xray-core trims the prefix only when a name has it.
            let rest = name.strip_prefix(flat.as_str()).unwrap_or(name);
            if rest.is_empty() {
                continue;
            }
            let (rest, direct) = match rest.split_once(FLAT_SEPARATOR) {
                Some((first, _)) => (first, false),
                None => (rest, true),
            };
            if !seen.insert(rest.to_owned()) {
                continue;
            }
            let mut entry = Entry::named(rest);
            let file = &found[name];
            if direct && !file.description.is_empty() {
                entry.inline = base64::engine::general_purpose::STANDARD
                    .decode(&file.description)
                    .ok()
                    .map(Bytes::from);
            }
            entries.push(entry);
        }
        Ok(entries)
    }
}

#[allow(dead_code)]
#[async_trait]
impl SlotStore for DriveStorage {
    async fn make_slot(&self, name: &str) -> Result<String, StorageError> {
        let id = self.create(name, "").await?;
        if id.is_empty() {
            return Err(StorageError::Failed(format!(
                "Drive returned no id for {name}"
            )));
        }
        Ok(id)
    }

    /// `setSlot`: a description and a body in one request.
    async fn set_slot(
        &self,
        id: &str,
        description: &str,
        body: Option<Bytes>,
    ) -> Result<(), StorageError> {
        self.write_slot(Lane::Bulk, id, description, body).await
    }

    async fn set_slot_lane(&self, id: &str, description: &str) -> Result<(), StorageError> {
        self.write_slot(Lane::Reserved, id, description, None).await
    }

    async fn read_description(&self, id: &str) -> Result<String, StorageError> {
        self.description(Lane::Bulk, id).await
    }

    async fn read_description_lane(&self, id: &str) -> Result<String, StorageError> {
        self.description(Lane::Reserved, id).await
    }

    async fn read_body(&self, id: &str) -> Result<Bytes, StorageError> {
        let target = self.file_url(id, "alt=media&supportsAllDrives=true");
        let answer = self.exchange(Method::GET, &target, "", None).await?;
        match answer.status {
            200 => Ok(answer.body),
            404 => Err(StorageError::NotFound),
            status => Err(StorageError::Failed(format!(
                "Drive answered {status} for the body of {id}: {}",
                String::from_utf8_lossy(&answer.body)
            ))),
        }
    }
}

impl DriveStorage {
    #[allow(dead_code)]
    async fn write_slot(
        &self,
        lane: Lane,
        id: &str,
        description: &str,
        body: Option<Bytes>,
    ) -> Result<(), StorageError> {
        let mut payload = metadata(None, Some(description), None).into_bytes();
        let mut target = self.file_url(id, "fields=id&supportsAllDrives=true");
        let mut content_type = JSON.to_owned();
        if let Some(body) = body {
            let upload = self
                .shared
                .urls
                .upload
                .split('?')
                .next()
                .unwrap_or_default();
            target = format!(
                "{upload}/{}?uploadType=multipart&fields=id&supportsAllDrives=true",
                go_url::escape(id.as_bytes(), Encoding::PathSegment)
            );
            content_type = format!("multipart/related; boundary={BOUNDARY}");
            payload = multipart_body(&payload, &body);
        }
        // A description alone gets five seconds a try.
        let timeout = (content_type == JSON).then_some(SLOT_WRITE_TIMEOUT);
        let answer = self
            .exchange_on(
                lane,
                timeout,
                Method::PATCH,
                &target,
                &content_type,
                Some(Bytes::from(payload)),
            )
            .await?;
        match answer.status {
            200 => Ok(()),
            404 => Err(StorageError::NotFound),
            status => Err(StorageError::Failed(format!(
                "Drive answered {status} for the update of {id}: {}",
                String::from_utf8_lossy(&answer.body)
            ))),
        }
    }

    /// `readDescription`: three seconds a try.
    async fn description(&self, lane: Lane, id: &str) -> Result<String, StorageError> {
        let target = self.file_url(id, "fields=description&supportsAllDrives=true");
        let answer = self
            .exchange_on(
                lane,
                Some(SLOT_READ_TIMEOUT),
                Method::GET,
                &target,
                "",
                None,
            )
            .await?;
        match answer.status {
            200 => gojson::root(&answer.body)
                .and_then(|root| gojson::string(&root, "description"))
                .map_err(|()| {
                    StorageError::Failed(format!("failed to parse the description of {id}"))
                }),
            404 => Err(StorageError::NotFound),
            status => Err(StorageError::Failed(format!(
                "Drive answered {status} for the description of {id}: {}",
                String::from_utf8_lossy(&answer.body)
            ))),
        }
    }
}

fn drive_base(url: &str) -> String {
    url.split('?')
        .next()
        .unwrap_or(url)
        .trim_end_matches('/')
        .to_owned()
}

#[async_trait]
impl SlotProtocolStore for DriveStorage {
    /// `takeIDs`: Google Drive generates the IDs used by lazy slots and the
    /// session announcement.
    async fn allocate_ids(&self, count: usize) -> Result<Vec<String>, StorageError> {
        let space = if self.shared.folder == "appDataFolder" {
            "appDataFolder"
        } else {
            "drive"
        };
        let target = format!(
            "{}/generateIds?count={count}&space={space}&fields=ids",
            drive_base(&self.shared.urls.files)
        );
        let answer = self
            .exchange_on(Lane::Reserved, None, Method::GET, &target, "", None)
            .await?;
        if answer.status != 200 {
            return Err(StorageError::Failed(format!(
                "Drive generateIds answered {}: {}",
                answer.status,
                String::from_utf8_lossy(&answer.body)
            )));
        }
        let parsed: Result<Vec<String>, _> =
            serde_json::from_slice::<serde_json::Value>(&answer.body)
                .ok()
                .and_then(|root| {
                    root.get("ids")?
                        .as_array()?
                        .iter()
                        .map(|item| item.as_str().map(str::to_owned))
                        .collect()
                })
                .ok_or(());
        let ids = parsed.map_err(|_| {
            StorageError::Failed("failed to parse Drive generateIds response".to_owned())
        })?;
        if ids.len() != count
            || ids.iter().any(|id| {
                id.is_empty()
                    || id.len() > 128
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            })
        {
            return Err(StorageError::Failed("invalid Drive ID batch".to_owned()));
        }
        Ok(ids)
    }

    async fn write_slot_file(
        &self,
        id: &str,
        create_name: Option<&str>,
        description: &str,
        body: Option<Bytes>,
        reserved: bool,
    ) -> Result<(), StorageError> {
        let create = create_name.is_some();
        let mut fields = serde_json::Map::new();
        if !description.is_empty() {
            fields.insert(
                "description".to_owned(),
                serde_json::Value::String(description.to_owned()),
            );
        }
        if let Some(name) = create_name {
            fields.insert("id".to_owned(), serde_json::Value::String(id.to_owned()));
            fields.insert(
                "mimeType".to_owned(),
                serde_json::Value::String("application/octet-stream".to_owned()),
            );
            fields.insert("name".to_owned(), serde_json::Value::String(flatten(name)));
            fields.insert(
                "parents".to_owned(),
                serde_json::Value::Array(vec![serde_json::Value::String(
                    self.shared.folder.clone(),
                )]),
            );
        }
        let metadata = serde_json::Value::Object(fields).to_string();
        let files = drive_base(&self.shared.urls.files);
        let upload = drive_base(&self.shared.urls.upload);
        let escaped = go_url::escape(id.as_bytes(), Encoding::PathSegment);
        let suffix = if create {
            String::new()
        } else {
            format!("/{escaped}")
        };
        let payload_is_media = body.is_some();
        let (method, target, content_type, payload) = if let Some(raw) = body {
            (
                if create { Method::POST } else { Method::PATCH },
                format!("{upload}{suffix}?fields=id&supportsAllDrives=true&uploadType=multipart"),
                format!("multipart/related; boundary={BOUNDARY}"),
                Bytes::from(crate::xdrive::drive::multipart_body(
                    metadata.as_bytes(),
                    &raw,
                )),
            )
        } else {
            (
                if create { Method::POST } else { Method::PATCH },
                format!("{files}{suffix}?fields=id&supportsAllDrives=true"),
                JSON.to_owned(),
                Bytes::from(metadata.into_bytes()),
            )
        };
        let lane = if payload_is_media {
            Lane::Media
        } else if reserved {
            Lane::Reserved
        } else {
            Lane::Bulk
        };
        if create {
            let flat = create_name.map(flatten).unwrap_or_default();
            let mut backoff = self.shared.backoff;
            let mut last = None;
            for attempt in 0..MAX_ATTEMPTS {
                if attempt > 0 {
                    tokio::time::sleep(jitter(backoff)).await;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
                match self
                    .exchange_on_attempts(
                        lane,
                        None,
                        method.clone(),
                        &target,
                        &content_type,
                        Some(payload.clone()),
                        Vec::new(),
                        1,
                    )
                    .await
                {
                    Ok(answer) if matches!(answer.status, 200 | 201) => return Ok(()),
                    Ok(answer) if retryable_status(answer.status) => {
                        if !flat.is_empty() && self.readback_created_slot(&flat, id).await {
                            return Ok(());
                        }
                        last = Some(StorageError::Failed(format!(
                            "Drive slot write answered {}: {}",
                            answer.status,
                            String::from_utf8_lossy(&answer.body)
                        )));
                    }
                    Ok(answer) => {
                        return Err(StorageError::Failed(format!(
                            "Drive slot write answered {}: {}",
                            answer.status,
                            String::from_utf8_lossy(&answer.body)
                        )))
                    }
                    Err(StorageError::Failed(message)) => {
                        if !flat.is_empty() && self.readback_created_slot(&flat, id).await {
                            return Ok(());
                        }
                        last = Some(StorageError::Failed(message));
                    }
                    Err(error) => return Err(error),
                }
            }
            return Err(
                last.unwrap_or_else(|| StorageError::Failed("Drive slot create failed".to_owned()))
            );
        }
        let answer = self
            .exchange_on(lane, None, method, &target, &content_type, Some(payload))
            .await?;
        match answer.status {
            200 | 201 => Ok(()),
            404 => Err(StorageError::NotFound),
            status => Err(StorageError::Failed(format!(
                "Drive slot write answered {status}: {}",
                String::from_utf8_lossy(&answer.body)
            ))),
        }
    }

    async fn read_slot_description(
        &self,
        id: &str,
        reserved: bool,
    ) -> Result<String, StorageError> {
        let target = format!(
            "{}/{}?fields=description&supportsAllDrives=true",
            drive_base(&self.shared.urls.files),
            go_url::escape(id.as_bytes(), Encoding::PathSegment)
        );
        let lane = if reserved { Lane::Reserved } else { Lane::Bulk };
        let answer = self
            .exchange_on(
                lane,
                Some(SLOT_READ_TIMEOUT),
                Method::GET,
                &target,
                "",
                None,
            )
            .await?;
        match answer.status {
            200 => Ok(serde_json::from_slice::<serde_json::Value>(&answer.body)
                .ok()
                .and_then(|root| {
                    root.get("description")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_default()),
            404 => Err(StorageError::NotFound),
            status => Err(StorageError::Failed(format!(
                "Drive description read answered {status}: {}",
                String::from_utf8_lossy(&answer.body)
            ))),
        }
    }

    async fn read_slot_body(&self, id: &str) -> Result<Bytes, StorageError> {
        self.read_slot_body_lane(id, true).await
    }

    async fn read_slot_body_lane(&self, id: &str, head: bool) -> Result<Bytes, StorageError> {
        let mut body = Vec::new();
        for _ in 0..8 {
            let (chunk, truncated) = self
                .read_slot_body_range_lane(id, head, body.len(), None)
                .await?;
            body.extend_from_slice(&chunk);
            if !truncated {
                return Ok(Bytes::from(body));
            }
        }
        Err(StorageError::Failed(
            "Drive media resume exhausted".to_owned(),
        ))
    }

    async fn stream_slot_body_lane(
        &self,
        id: &str,
        head: bool,
        byte_range: Option<(usize, usize)>,
        head_tx: tokio::sync::oneshot::Sender<ServiceResponseHead>,
        sink: tokio::sync::mpsc::Sender<Bytes>,
    ) -> Result<bool, StorageError> {
        let target = format!(
            "{}/{}?alt=media&supportsAllDrives=true",
            drive_base(&self.shared.urls.files),
            go_url::escape(id.as_bytes(), Encoding::PathSegment)
        );
        let mut lane = if head { Lane::HeadMedia } else { Lane::Media };
        let mut send_head = Some(head_tx);
        let mut backoff = self.shared.backoff;
        let mut last = String::new();
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(jitter(backoff)).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
            self.shared.wait_cool().await;
            self.shared.pace_request().await;
            let token = match self.shared.access_token().await {
                Ok(token) => token,
                Err(TokenError::Auth(error)) => return Err(StorageError::Auth(error)),
                Err(TokenError::Failed(error)) => {
                    last = error;
                    continue;
                }
            };
            let pool = match lane {
                Lane::Bulk => &self.inflight,
                Lane::Reserved => &self.reserved,
                Lane::Media => &self.media,
                Lane::HeadMedia => &self.head_media,
            };
            let permit = pool
                .acquire()
                .await
                .map_err(|_| StorageError::Failed("the session is closed".to_owned()))?;
            let mut headers = vec![(
                "Authorization".to_owned(),
                format!("Bearer {}", token.as_str()),
            )];
            if let Some((start, end)) = byte_range {
                headers.push(("Range".to_owned(), format!("bytes={start}-{end}")));
                headers.push(("Accept-Encoding".to_owned(), "identity".to_owned()));
            }
            let (attempt_head_tx, mut attempt_head_rx) = tokio::sync::oneshot::channel();
            let call = self.http.send_stream_following_with_head(
                Followed {
                    method: Method::GET,
                    url: new_request_url(&target).map_err(|error| {
                        StorageError::Failed(format!("failed to build a Drive request > {error}"))
                    })?,
                    headers,
                    body: Bytes::new(),
                    max_body: MAX_ANSWER,
                },
                sink.clone(),
                Some(attempt_head_tx),
            );
            tokio::pin!(call);
            let mut head_seen = false;
            let result = loop {
                tokio::select! {
                    biased;
                    h = &mut attempt_head_rx, if !head_seen => {
                        head_seen = true;
                        if let Ok(reply) = h {
                            if let Some(tx) = send_head.take() {
                                let _ = tx.send(reply);
                            }
                        }
                    }
                    result = &mut call => break result,
                }
            };
            drop(permit);
            let answer = match result {
                Ok(answer) => answer,
                Err(error) => {
                    lane = next_lane(lane);
                    last = format!("Drive request failed > {error}");
                    continue;
                }
            };
            if answer.body.len() > MAX_ANSWER {
                return Err(StorageError::Failed(format!(
                    "Drive response exceeds the {MAX_ANSWER} byte cap"
                )));
            }
            if matches!(answer.status, 200 | 206) {
                if let Some(tx) = send_head.take() {
                    let _ = tx.send(ServiceResponseHead {
                        status: answer.status,
                        retry_after: answer.retry_after,
                        location: answer.location,
                        date: answer.date,
                        content_range: answer.content_range,
                        content_length: answer.content_length,
                    });
                }
                return Ok(answer.truncated);
            }
            if answer.status == 401 {
                self.shared.invalidate_token(&token);
                last = "Drive rejected the access token".to_owned();
                lane = next_lane(lane);
                continue;
            }
            if answer.status == 403 && rate_limited(&answer.body) {
                last = format!(
                    "Drive is rate limiting: {}",
                    String::from_utf8_lossy(&answer.body)
                );
                self.shared.delay_requests(&answer);
                lane = next_lane(lane);
                continue;
            }
            if retryable_status(answer.status) {
                last = format!(
                    "Drive answered {}: {}",
                    answer.status,
                    String::from_utf8_lossy(&answer.body)
                );
                if answer.status == 429 || answer.retry_after.is_some() {
                    self.shared.delay_requests(&answer);
                }
                lane = next_lane(lane);
                continue;
            }
            if let Some(tx) = send_head.take() {
                let _ = tx.send(ServiceResponseHead {
                    status: answer.status,
                    retry_after: answer.retry_after,
                    location: answer.location,
                    date: answer.date,
                    content_range: answer.content_range,
                    content_length: answer.content_length,
                });
            }
            return Ok(answer.truncated);
        }
        Err(StorageError::Failed(last))
    }

    async fn read_slot_body_range_lane(
        &self,
        id: &str,
        head: bool,
        start: usize,
        end: Option<usize>,
    ) -> Result<(Bytes, bool), StorageError> {
        let target = format!(
            "{}/{}?alt=media&supportsAllDrives=true",
            drive_base(&self.shared.urls.files),
            go_url::escape(id.as_bytes(), Encoding::PathSegment)
        );
        let lane = if head { Lane::HeadMedia } else { Lane::Media };
        let mut headers = Vec::new();
        if start > 0 || end.is_some() {
            let range = match end {
                Some(end) => format!("bytes={start}-{end}"),
                None => format!("bytes={start}-"),
            };
            headers.push(("Range".to_owned(), range));
            headers.push(("Accept-Encoding".to_owned(), "identity".to_owned()));
        }
        let answer = self
            .exchange_on_with_headers(lane, None, Method::GET, &target, "", None, headers)
            .await?;
        match answer.status {
            200 | 206 => Ok((answer.body, answer.truncated)),
            404 => Err(StorageError::NotFound),
            status => Err(StorageError::Failed(format!(
                "Drive body read answered {status}: {}",
                String::from_utf8_lossy(&answer.body)
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lane_rotation_cycles_through_all_three_lanes() {
        let mut lane = Lane::Media;
        for _ in 0..3 {
            lane = next_lane(lane);
        }
        assert_eq!(lane, Lane::Media);
        assert_eq!(next_lane(Lane::Media), Lane::Bulk);
        assert_eq!(next_lane(Lane::Bulk), Lane::Reserved);
        assert_eq!(next_lane(Lane::Reserved), Lane::Media);
    }

    #[test]
    fn rate_limits_read_as_xray_core_reads_them() {
        assert!(rate_limited(
            br#"{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}"#
        ));
        assert!(rate_limited(
            br#"{"error":{"status":"RESOURCE_EXHAUSTED"}}"#
        ));
        assert!(!rate_limited(
            br#"{"error":{"errors":[{"reason":"forbidden"}]}}"#
        ));
        // A type that does not fit fails the whole decode, as in Go.
        assert!(!rate_limited(
            br#"{"error":{"status":5,"errors":[{"reason":"rateLimitExceeded"}]}}"#
        ));
        assert!(!rate_limited(b"not json"));
    }

    #[test]
    fn bodies_and_queries_are_spelled_as_xray_core_spells_them() {
        assert_eq!(quote_value(r"it's a\b"), r"it\'s a\\b");
        assert_eq!(
            metadata(Some("sessions~1-a"), Some("ZGF0YQ=="), Some("folder")),
            r#"{"description":"ZGF0YQ==","name":"sessions~1-a","parents":["folder"]}"#
        );
        let body = multipart_body(b"{}", b"data");
        assert_eq!(
            String::from_utf8(body).unwrap(),
            "--xdrive-boundary\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{}\r\n--xdrive-boundary\r\nContent-Type: application/octet-stream\r\n\r\ndata\r\n--xdrive-boundary--\r\n"
        );
    }
}
