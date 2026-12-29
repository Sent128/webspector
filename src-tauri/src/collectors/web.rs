//! Passive web scan (spec 4.1). Sends only plain GET requests for the URL the user gave and the
//! pages it redirects to.

mod active;
mod parse;
mod rules;
mod tls;

use chrono::Utc;
use reqwest::header::{ACCEPT, ACCEPT_ENCODING, HeaderMap, HeaderValue, LOCATION, ORIGIN, SET_COOKIE};
use reqwest::{StatusCode, Version};
use url::Url;

use crate::error::{AppError, Result};
use crate::i18n::Message;
use crate::net::{Net, ReadRequest, SentAt, body_error, leads_inside, parse_url};
use crate::types::{CookieInfo, CorsInfo, Finding, FindingCategory, Redirect, Severity, TimingInfo, TimingSample, WebScan};
use parse::{mask_url, storable_headers, text};
use rules::finding;
use tls::{Probe, millis};

const MAX_REDIRECTS: usize = 5;
const MAX_BODY: usize = 2 << 20;
/// A foreign origin that can never belong to anyone (RFC 2606).
const FOREIGN_ORIGIN: &str = "https://webspector.invalid";

/// A scan that stops at an untrusted certificate sends nothing over that connection. It returns
/// the TLS description and its findings with `status` 0, an empty `http_version`, and no headers
/// or timing samples.
pub async fn scan(net: &Net, url: &str, active_for: Option<&str>, auth: Option<&HeaderMap>) -> Result<WebScan> {
    let start = parse_url(url)?;
    // Headers (a session cookie, an Authorization) sent with every request, so an authenticated
    // site answers with its real pages instead of a login screen.
    let auth = auth.cloned().unwrap_or_default();
    let scanned_at = Utc::now();
    let mut current = start.clone();
    let mut redirects = Vec::new();
    let mut cookies: Vec<CookieInfo> = Vec::new();
    let mut request_count = 0;
    let mut tls: Option<(url::Origin, Probe)> = None;
    let mut findings = Vec::new();

    let first = loop {
        if current.scheme() != "https" {
            tls = None;
        } else if tls.as_ref().is_none_or(|(origin, _)| *origin != current.origin()) {
            tls = Some((current.origin(), tls::probe(net, &current).await?));
        }
        if tls.as_ref().is_some_and(|(_, probe)| !probe.info.trusted) {
            break None;
        }
        let page = get(net, &current, auth.clone()).await?;
        request_count += 1;
        for cookie in page.headers.get_all(SET_COOKIE) {
            if let Some(cookie) = parse::cookie(&String::from_utf8_lossy(cookie.as_bytes()), scanned_at) {
                cookies.retain(|c| (&c.name, &c.domain, &c.path) != (&cookie.name, &cookie.domain, &cookie.path));
                cookies.push(cookie);
            }
        }
        match page.redirect_target(&current) {
            Some(next) if leads_inside(&start, &next).await => {
                findings.push(rules::redirect_inside(&mask_url(&next)));
                break Some(page);
            }
            Some(next) if redirects.len() < MAX_REDIRECTS => {
                redirects.push(Redirect { status: page.status.as_u16(), from: mask_url(&current), to: mask_url(&next) });
                current = next;
            }
            _ => break Some(page),
        }
    };

    let mut cors = CorsInfo { allow_origin: None, allow_credentials: false, reflects_origin: false };
    let mut samples = Vec::new();
    if let Some(first) = &first {
        cors = cors_of(&first.headers);
        samples.push(first.sample());
        let foreign_origin = {
            let mut headers = auth.clone();
            headers.insert(ORIGIN, HeaderValue::from_static(FOREIGN_ORIGIN));
            headers
        };
        for headers in [auth.clone(), foreign_origin] {
            let asks_cors = headers.contains_key(ORIGIN);
            let failure = match get(net, &current, headers).await {
                Ok(page) => {
                    request_count += 1;
                    if page.status == first.status {
                        samples.push(page.sample());
                        if asks_cors {
                            cors = cors_of(&page.headers);
                        }
                        continue;
                    }
                    tr!("the server answered HTTP {status} instead of {expected}", status = page.status.as_u16(), expected = first.status.as_u16())
                }
                Err(error) => {
                    // A request that failed on the way may still have reached the server.
                    request_count += u32::from(matches!(error, AppError::Network(_)));
                    error.into_message()
                }
            };
            findings.push(incomplete(samples.len(), failure));
            break;
        }
        findings.extend(rules::headers(&first.headers, tls.is_some()));
        findings.extend(notable_status(first));
    }

    let timing = TimingInfo {
        median_ttfb_ms: median(samples.iter().map(|s| s.ttfb_ms)),
        median_total_ms: median(samples.iter().map(|s| s.total_ms)),
        body_bytes: first.as_ref().map_or(0, |page| page.body_bytes),
        samples,
    };
    match &tls {
        Some((_, probe)) => {
            findings.extend(rules::tls(&probe.info).into_iter().filter(|f| probe.untested.is_none() || f.rule != "tls.version.no-tls13"));
            findings.extend(probe.untested.map(version_untested));
        }
        None => findings.push(rules::no_https()),
    }
    findings.extend(rules::cookies(&cookies, tls.is_some()));
    findings.extend(rules::cors(&cors));
    findings.extend(rules::timing(timing.median_ttfb_ms));

    let final_url = mask_url(&current);
    for found in &mut findings {
        found.location = Some(final_url.clone());
        found.evidence = found.evidence.take().map(|e| parse::mask_text(&e));
    }
    findings.sort_by_key(|f| f.severity);
    let mut scan = WebScan {
        url: mask_url(&start),
        final_url,
        scanned_at,
        redirects,
        status: first.as_ref().map_or(0, |page| page.status.as_u16()),
        http_version: first.as_ref().map(|page| version_name(page.version)).unwrap_or_default(),
        headers: first.as_ref().map(|page| storable_headers(&page.headers, &current)).unwrap_or_default(),
        tls: tls.map(|(_, probe)| probe.info),
        cookies,
        cors,
        timing,
        findings,
        request_count,
        active: None,
    };
    // The active scan starts from where the passive one ended, so it probes the real app rather
    // than a redirector in front of it, but only while that is still the host the user authorized.
    if let Some(host) = active_for {
        scan.active = Some(if current.host_str().is_some_and(|h| h.eq_ignore_ascii_case(host)) {
            let (extra, report) = active::run(net, &current, host, &auth).await?;
            scan.findings.extend(extra);
            scan.findings.sort_by_key(|f| f.severity);
            scan.request_count += report.request_count;
            report
        } else {
            crate::types::ActiveScanReport {
                authorized_host: host.to_owned(),
                pages_crawled: 0,
                params_tested: 0,
                request_count: 0,
                warnings: vec![tr!("The site redirected to another host, which the active scan was not allowed for, so it was skipped")],
            }
        });
    }
    Ok(scan)
}

struct Page {
    status: StatusCode,
    version: Version,
    headers: HeaderMap,
    ttfb_ms: f64,
    total_ms: f64,
    body_bytes: u32,
}

/// Reads and discards the body, up to `MAX_BODY`.
async fn get(net: &Net, url: &Url, mut headers: HeaderMap) -> Result<Page> {
    headers.insert(ACCEPT, HeaderValue::from_static("text/html,application/xhtml+xml,*/*;q=0.8"));
    // The client does not decompress, so sizes and headers are what a browser would receive.
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, deflate, br"));
    let mut response = net.send(ReadRequest::Get { url: url.clone(), headers }).await?;
    let sent_at = response.extensions().get::<SentAt>().expect("set by Net").0;
    let ttfb_ms = millis(sent_at.elapsed());
    let mut size = 0;
    while size < MAX_BODY {
        let chunk = response.chunk().await.map_err(|e| body_error(url.host_str().unwrap_or_default(), &e))?;
        let Some(chunk) = chunk else { break };
        size += chunk.len();
    }
    Ok(Page {
        status: response.status(),
        version: response.version(),
        ttfb_ms,
        total_ms: millis(sent_at.elapsed()),
        body_bytes: size.min(MAX_BODY) as u32,
        headers: std::mem::take(response.headers_mut()),
    })
}

impl Page {
    fn redirect_target(&self, from: &Url) -> Option<Url> {
        if !matches!(self.status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            return None;
        }
        let next = from.join(self.headers.get(LOCATION)?.to_str().ok()?).ok()?;
        (matches!(next.scheme(), "http" | "https") && next.has_host()).then_some(next)
    }

    fn sample(&self) -> TimingSample { TimingSample { ttfb_ms: self.ttfb_ms, total_ms: self.total_ms } }
}

fn cors_of(headers: &HeaderMap) -> CorsInfo {
    let allow_origin = text(headers, "access-control-allow-origin");
    CorsInfo {
        reflects_origin: allow_origin.as_deref().is_some_and(|o| o.trim().eq_ignore_ascii_case(FOREIGN_ORIGIN)),
        allow_credentials: text(headers, "access-control-allow-credentials").is_some_and(|v| v.trim() == "true"),
        allow_origin,
    }
}

fn notable_status(page: &Page) -> Option<Finding> {
    let code = page.status.as_u16();
    let info = |rule, title, detail| Some(finding(rule, Severity::Info, FindingCategory::Config, title, detail, None, None));
    match code {
        400.. => info(
            "web.status.error",
            tr!("The results come from an error page"),
            tr!("The server answered HTTP {code}. The headers may belong to a WAF or an error page, not to the app", code),
        ),
        301..=308 if page.headers.contains_key(LOCATION) => info(
            "web.redirects.unfinished",
            tr!("The final page was not reached"),
            tr!("The app follows at most {count} redirects, and only over http and https, so the results describe a response that still redirects", count = MAX_REDIRECTS),
        ),
        _ => None,
    }
}

fn incomplete(collected: usize, reason: Message) -> Finding {
    finding(
        "performance.samples.incomplete",
        Severity::Info,
        FindingCategory::Performance,
        tr!("Not all samples were collected"),
        tr!("{collected} of 3 were collected, so the timings are less accurate, and CORS was not tested with a foreign Origin: {reason}", collected, reason),
        None,
        None,
    )
}

fn version_untested(version: &str) -> Finding {
    finding(
        "tls.version.untested",
        Severity::Info,
        FindingCategory::Tls,
        tr!("Not every TLS version could be tested"),
        tr!("The connection to test {version} failed, so it is unknown whether the server supports it", version),
        None,
        None,
    )
}

fn version_name(version: Version) -> String {
    match version {
        Version::HTTP_2 => "HTTP/2".into(),
        Version::HTTP_3 => "HTTP/3".into(),
        other => format!("{other:?}"),
    }
}

fn median(values: impl Iterator<Item = f64>) -> f64 {
    let mut values: Vec<_> = values.collect();
    values.sort_by(f64::total_cmp);
    match values.len() {
        0 => 0.0,
        n if n % 2 == 1 => values[n / 2],
        n => f64::midpoint(values[n / 2 - 1], values[n / 2]),
    }
}

#[cfg(test)]
mod tests;
