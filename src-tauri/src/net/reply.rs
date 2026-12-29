//! Helpers shared by the API collectors: building URLs and headers, reading and judging replies.

use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Response, StatusCode};
use serde_json::Value;
use url::Url;

use super::{Net, ReadRequest};
use crate::error::{AppError, Result};

const MAX_BODY: usize = 32 << 20;

/// A fully read response from an API.
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Net {
    /// Sends and reads the whole body, whatever the status. `service` names the remote in messages.
    pub async fn fetch(&self, service: &str, request: ReadRequest) -> Result<Reply> {
        let mut response = self.send(request).await?;
        let body = read_body(service, &mut response).await?;
        Ok(Reply { status: response.status(), headers: std::mem::take(response.headers_mut()), body })
    }

    /// Sends and parses a successful JSON reply.
    pub async fn json(&self, service: &str, request: ReadRequest) -> Result<Value> {
        self.fetch(service, request).await?.success(service)?.json(service)
    }
}

impl Reply {
    pub fn success(self, service: &str) -> Result<Self> {
        let code = self.status.as_u16();
        // GitHub answers 403, not 429, when the hourly quota is used up.
        let quota_used = self.headers.get("x-ratelimit-remaining").is_some_and(|left| left == "0");
        Err(match code {
            200..=299 => return Ok(self),
            403 | 429 if code == 429 || quota_used => AppError::CircuitOpen(format!(
                "{service} จำกัดจำนวน request (HTTP {code}) ลองใหม่ภายหลัง"
            )),
            401 | 403 => AppError::Unauthorized(format!(
                "{service} ปฏิเสธคำขอ (HTTP {code}) ตรวจว่า token ยังไม่หมดอายุและมีสิทธิ์อ่านข้อมูลนี้"
            )),
            404 => AppError::NotFound(format!("{service} ไม่พบข้อมูลที่ขอ (HTTP 404) ตรวจชื่อและ base URL หรือสิทธิ์ของ token")),
            400 => AppError::Upstream(format!("{service} ไม่รับคำขอ (HTTP 400): {}", self.excerpt())),
            _ => AppError::Upstream(format!("{service} ตอบ HTTP {code}")),
        })
    }

    pub fn json(&self, service: &str) -> Result<Value> {
        serde_json::from_slice(&self.body)
            .map_err(|_| AppError::Upstream(format!("{service} ตอบกลับมาไม่ใช่ JSON ตรวจว่า base URL ชี้ไปที่ API")))
    }

    fn excerpt(&self) -> String {
        String::from_utf8_lossy(&self.body).chars().take(200).collect()
    }
}

async fn read_body(service: &str, response: &mut Response) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| body_error(service, &e))? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(AppError::Upstream(format!("{service} ตอบกลับใหญ่เกิน {} MB", MAX_BODY >> 20)));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub fn body_error(service: &str, error: &reqwest::Error) -> AppError {
    let reason = if error.is_timeout() { "หมดเวลารอ" } else { "การเชื่อมต่อขาด" };
    AppError::Network(format!("อ่านคำตอบจาก {service} ไม่ครบ: {reason}"))
}

/// Accepts `example.com` and assumes https.
pub fn parse_url(input: &str) -> Result<Url> {
    let input = input.trim();
    let url = if input.contains("://") { Url::parse(input) } else { Url::parse(&format!("https://{input}")) };
    let url = url.map_err(|_| AppError::Invalid("URL ไม่ถูกต้อง ตัวอย่างที่ใช้ได้: https://example.com".into()))?;
    super::require_http(&url)?;
    Ok(url)
}

/// Appends path segments to an API base URL, percent-encoding each one. An empty last segment
/// gives a trailing slash.
pub fn api_url(base: &str, segments: &[&str]) -> Result<Url> {
    let mut url = parse_url(base)?;
    url.set_query(None);
    url.set_fragment(None);
    if let Some(bad) = segments.iter().find(|s| matches!(**s, "." | "..")) {
        return Err(AppError::Invalid(format!("ใช้ชื่อ \"{bad}\" ไม่ได้")));
    }
    url.path_segments_mut().expect("http URLs have a path").pop_if_empty().extend(segments);
    Ok(url)
}

pub fn json_headers() -> HeaderMap {
    HeaderMap::from_iter([(ACCEPT, HeaderValue::from_static("application/json"))])
}

pub fn bearer(token: &str) -> Result<HeaderMap> {
    let mut value = HeaderValue::from_str(&format!("Bearer {}", token.trim()))
        .map_err(|_| AppError::Invalid("token มีอักขระที่ส่งใน HTTP header ไม่ได้".into()))?;
    value.set_sensitive(true);
    let mut headers = json_headers();
    headers.insert(AUTHORIZATION, value);
    Ok(headers)
}
