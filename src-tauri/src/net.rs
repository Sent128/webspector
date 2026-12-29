//! The only way out to production and observability hosts (spec 5: rate limit, circuit breaker,
//! read-only, offline mode).

mod breaker;
mod reply;

use std::collections::HashMap;
use std::error::Error as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap};
use tokio::net::TcpStream;
use tokio::sync::OwnedMutexGuard;
use tokio::time::Instant;
use url::{Host, Url};

use crate::error::{AppError, Result};
use breaker::{Breaker, Outcome};
pub use reply::{Reply, api_url, bearer, body_error, json_headers, parse_url};

const USER_AGENT: &str = "Webspector/0.1 (passive; read-only)";

/// Public APIs that serve everyone, so they do not need the spacing that protects production.
const PUBLIC_APIS: [&str; 1] = ["api.osv.dev"];

/// There is no variant that can change remote state. `Query` is for search endpoints that are
/// read-only but take their filter in a POST body.
pub enum ReadRequest {
    Get { url: Url, headers: HeaderMap },
    Query { url: Url, headers: HeaderMap, body: Vec<u8> },
}

#[derive(Debug, Clone)]
pub struct Limits {
    /// Minimum time between two request starts on one host.
    pub spacing: Duration,
    pub public_api_spacing: Duration,
    /// For a whole request, or for the longest silence during a download.
    pub timeout: Duration,
    pub failures_to_open: u32,
    /// How long the circuit stays open when the host does not say.
    pub open_for: Duration,
    /// Longest `Retry-After` that is honoured.
    pub max_open: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            spacing: Duration::from_millis(500),
            public_api_spacing: Duration::from_millis(100),
            timeout: Duration::from_secs(15),
            failures_to_open: 3,
            open_for: Duration::from_secs(60),
            max_open: Duration::from_secs(600),
        }
    }
}

struct HostState {
    breaker: Breaker,
    next_start: Instant,
}

/// Holding it means being the one request in flight for the host.
type Slot = OwnedMutexGuard<HostState>;

/// When the request left, after any wait for the rate limit. Found in the response extensions.
#[derive(Debug, Clone, Copy)]
pub struct SentAt(pub Instant);

/// A bare TCP connection for a TLS handshake. Counts as the request in flight until dropped.
pub struct Connection {
    pub stream: TcpStream,
    pub connect_time: Duration,
    _slot: Slot,
}

pub struct Net {
    offline: Arc<AtomicBool>,
    limits: Limits,
    client: reqwest::Client,
    hosts: Mutex<HashMap<String, Arc<tokio::sync::Mutex<HostState>>>>,
}

impl Net {
    pub fn new(offline: Arc<AtomicBool>) -> Self { Self::with_limits(offline, Limits::default()) }

    pub fn with_limits(offline: Arc<AtomicBool>, limits: Limits) -> Self {
        // No proxy: it would receive traffic that offline mode promises to keep local, and it
        // could change the headers a scan reports.
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .no_proxy()
            .no_gzip()
            .connect_timeout(limits.timeout)
            .read_timeout(limits.timeout)
            .dns_resolver(GuardedResolver { offline: offline.clone() })
            .build()
            .expect("static client configuration");
        Self { offline, limits, client, hosts: Mutex::default() }
    }

    pub fn timeout(&self) -> Duration { self.limits.timeout }

    /// Refuses a host that is not loopback or private while offline mode is on.
    pub async fn guard(&self, url: &Url) -> Result<()> {
        require_http(url)?;
        if self.is_offline() && !is_local(url).await {
            return Err(blocked(&host_name(url)));
        }
        Ok(())
    }

    /// `guard` for requests that carry a token or evidence, which plain HTTP would show to anyone
    /// on the way.
    pub async fn guard_confidential(&self, url: &Url) -> Result<()> {
        self.guard(url).await?;
        if url.scheme() == "http" && !is_local(url).await {
            return Err(AppError::Invalid(tr!("{host} uses http, which is not encrypted, so the app does not send a token or evidence to it. Use https", host = host_name(url))));
        }
        Ok(())
    }

    /// Waits for the host's rate limit, then sends. Does not follow redirects.
    ///
    /// The response keeps the host's only slot until it is dropped or its body is read with
    /// anything other than `chunk`, so drop it before sending to the same host again.
    pub async fn send(&self, request: ReadRequest) -> Result<reqwest::Response> {
        self.dispatch(request, Some(self.limits.timeout)).await
    }

    /// Like `send`, but the timeout limits silence instead of the whole transfer.
    pub async fn download(&self, request: ReadRequest) -> Result<reqwest::Response> {
        self.dispatch(request, None).await
    }

    /// Opens a TCP connection under the same rate limit and circuit breaker as `send`.
    pub async fn connect(&self, url: &Url) -> Result<Connection> {
        self.guard(url).await?;
        let addresses = resolve(url).await?;
        if self.is_offline() && !all_local(&addresses) {
            return Err(blocked(&host_name(url)));
        }
        let mut slot = self.enter(url).await?;
        let started = Instant::now();
        let failure = match tokio::time::timeout(self.limits.timeout, TcpStream::connect(&addresses[..])).await {
            Ok(Ok(stream)) => return Ok(Connection { stream, connect_time: started.elapsed(), _slot: slot }),
            Ok(Err(error)) => error.to_string(),
            Err(_) => "timed out".into(),
        };
        slot.breaker.record(Outcome::Failure { retry_after: None }, Instant::now(), &self.limits);
        Err(AppError::Network(tr!("Could not connect to {host}: {reason}", host = host_name(url), reason = failure)))
    }

    fn is_offline(&self) -> bool { self.offline.load(Ordering::Relaxed) }

    async fn dispatch(&self, request: ReadRequest, total: Option<Duration>) -> Result<reqwest::Response> {
        let (url, headers, body) = match request {
            ReadRequest::Get { url, headers } => (url, headers, None),
            ReadRequest::Query { url, headers, body } => (url, headers, Some(body)),
        };
        if headers.contains_key(AUTHORIZATION) { self.guard_confidential(&url).await?; } else { self.guard(&url).await?; }
        let mut slot = self.enter(&url).await?;
        let host = host_name(&url);
        let mut builder = match body {
            None => self.client.get(url),
            Some(body) => self.client.post(url).body(body),
        }
        .headers(headers);
        if let Some(total) = total {
            builder = builder.timeout(total);
        }
        let sent_at = SentAt(Instant::now());
        let result = builder.send().await;
        let outcome = match &result {
            Ok(response) => Outcome::of(response.status(), response.headers()),
            Err(_) => Outcome::Failure { retry_after: None },
        };
        slot.breaker.record(outcome, Instant::now(), &self.limits);
        let mut response = result.map_err(|error| self.describe(&host, &error))?;
        response.extensions_mut().insert(sent_at);
        response.extensions_mut().insert(Arc::new(slot));
        Ok(response)
    }

    /// Waits for the host's slot and spacing, or fails at once while its circuit is open.
    async fn enter(&self, url: &Url) -> Result<Slot> {
        let host = host_name(url);
        let state = {
            let mut hosts = self.hosts.lock().expect("no panic while held");
            hosts.entry(host.clone()).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(HostState::new()))).clone()
        };
        let mut slot = state.lock_owned().await;
        slot.breaker.admit(Instant::now()).map_err(|wait| {
            AppError::CircuitOpen(tr!("Requests to {host} are paused. Try again in {seconds} seconds", host, seconds = wait.as_secs() + 1))
        })?;
        tokio::time::sleep_until(slot.next_start).await;
        let spacing =
            if PUBLIC_APIS.contains(&host.as_str()) { self.limits.public_api_spacing } else { self.limits.spacing };
        slot.next_start = Instant::now() + spacing;
        Ok(slot)
    }

    fn describe(&self, host: &str, error: &reqwest::Error) -> AppError {
        if error.is_timeout() {
            return AppError::Network(tr!("{host} did not answer within {seconds} seconds", host, seconds = self.limits.timeout.as_secs()));
        }
        // The innermost cause has no URL in it, unlike reqwest's own message.
        let mut cause = error.source();
        while let Some(inner) = cause.and_then(|e| e.source()) {
            cause = Some(inner);
        }
        let cause = cause.map_or_else(|| "the request could not be sent".into(), ToString::to_string);
        AppError::Network(tr!("Could not connect to {host}: {reason}", host, reason = cause))
    }
}

impl HostState {
    fn new() -> Self { Self { breaker: Breaker::Closed { failures: 0 }, next_start: Instant::now() } }
}

/// True when the host is, or every address it resolves to is, loopback, private, link-local or
/// unique local. False for a host that cannot be resolved.
pub async fn is_local(url: &Url) -> bool { resolve(url).await.is_ok_and(|addresses| all_local(&addresses)) }

/// A public site that points at this machine, the local network or a cloud metadata address.
pub async fn leads_inside(from: &Url, to: &Url) -> bool {
    from.host() != to.host() && is_local(to).await && !is_local(from).await
}

fn all_local(addresses: &[SocketAddr]) -> bool {
    addresses.iter().all(|address| match address.ip().to_canonical() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local(),
    })
}

fn require_http(url: &Url) -> Result<()> {
    if matches!(url.scheme(), "http" | "https") && url.has_host() {
        return Ok(());
    }
    Err(AppError::Invalid(tr!("Only http and https are supported, not {scheme}", scheme = url.scheme())))
}

fn host_name(url: &Url) -> String { url.host_str().unwrap_or_default().trim_end_matches('.').to_string() }

fn blocked(host: &str) -> AppError {
    AppError::OfflineBlocked(tr!("Offline mode is on, so the app does not connect to {host}, which is outside the local network", host))
}

/// Never empty on success.
async fn resolve(url: &Url) -> Result<Vec<SocketAddr>> {
    let port = url.port_or_known_default().unwrap_or(443);
    match url.host() {
        Some(Host::Domain(name)) => lookup(name, port).await,
        Some(Host::Ipv4(ip)) => Ok(vec![(ip, port).into()]),
        Some(Host::Ipv6(ip)) => Ok(vec![(ip, port).into()]),
        None => Err(AppError::Invalid(tr!("The URL has no host"))),
    }
}

async fn lookup(name: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let found: Vec<_> = tokio::net::lookup_host((name, port)).await.map(Iterator::collect).unwrap_or_default();
    if found.is_empty() {
        return Err(AppError::Network(tr!("No IP address was found for {name}. Check the host name and the internet connection", name)));
    }
    Ok(found)
}

/// Applies the offline rule again at connect time, so a DNS answer that changed after `guard`
/// cannot lead outside.
struct GuardedResolver {
    offline: Arc<AtomicBool>,
}

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let offline = self.offline.load(Ordering::Relaxed);
        Box::pin(async move {
            let addresses = lookup(name.as_str(), 0).await?;
            if offline && !all_local(&addresses) {
                return Err(blocked(name.as_str()).into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(test)]
pub mod testing {
    use super::*;

    /// Production behaviour with waits short enough for tests.
    pub fn fast_limits() -> Limits {
        Limits {
            spacing: Duration::from_millis(1),
            public_api_spacing: Duration::from_millis(1),
            timeout: Duration::from_secs(3),
            open_for: Duration::from_millis(300),
            ..Limits::default()
        }
    }

    pub fn fast_net() -> Net { Net::with_limits(Arc::default(), fast_limits()) }
}

#[cfg(test)]
mod tests;
