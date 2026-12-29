//! CloudWatch Logs `FilterLogEvents` and CloudWatch `GetMetricData`, signed with SigV4.

mod sigv4;

use chrono::{DateTime, Utc};
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::{Value, json};
use url::Url;

use crate::collectors::{logs, metrics};
use crate::error::{AppError, Result};
use crate::i18n::Message;
use crate::net::{Net, ReadRequest, Reply, api_url};
use crate::types::{MetricSeries, RawLogs};

const SERVICE: &str = "CloudWatch";
const MAX_PAGES: usize = 5;

pub struct AwsCredentials { pub access_key_id: String, pub secret_access_key: String, pub session_token: Option<String> }

/// One read-only API operation.
struct Operation { service: &'static str, content_type: &'static str, target: &'static str, permission: &'static str, missing: &'static str }

const LOGS: Operation = Operation {
    service: "logs", content_type: "application/x-amz-json-1.1", target: "Logs_20140328.FilterLogEvents",
    permission: "logs:FilterLogEvents", missing: "log group",
};
const METRICS: Operation = Operation {
    service: "monitoring", content_type: "application/x-amz-json-1.0", target: "GraniteServiceVersion20100801.GetMetricData",
    permission: "cloudwatch:GetMetricData", missing: "metric",
};

pub async fn fetch(net: &Net, region: &str, log_group: &str, filter: Option<&str>, metric_query: Option<&str>, aws: &AwsCredentials, hours: u32) -> Result<RawLogs> {
    if region.is_empty() || !region.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        return Err(AppError::Invalid(tr!("The AWS region is not valid. A valid example is ap-southeast-1")));
    }
    let partition = if region.starts_with("cn-") { ".cn" } else { "" };
    let endpoint = |service: &str| api_url(&format!("https://{service}.{region}.amazonaws.com{partition}"), &[""]);
    let collected = collect(net, &endpoint(LOGS.service)?, region, log_group, filter, aws, hours).await?;
    let mut logs = logs::parse("cloudwatch.log", &collected.text)?;
    logs.warnings.extend(collected.warnings);
    if let Some(expression) = metric_query.filter(|q| !q.trim().is_empty()) {
        match metric_data(net, &endpoint(METRICS.service)?, region, expression, aws, hours).await {
            Ok((found, warnings)) => { logs.metrics = found; logs.warnings.extend(warnings); }
            Err(error) => logs.warnings.push(tr!("Could not fetch metrics from CloudWatch: {error}", error)),
        }
        metrics::limit(&mut logs.metrics, &mut logs.warnings);
    }
    Ok(logs)
}

async fn metric_data(net: &Net, endpoint: &Url, region: &str, expression: &str, aws: &AwsCredentials, hours: u32) -> Result<(Vec<MetricSeries>, Vec<Message>)> {
    let end = Utc::now().timestamp();
    // About 60 points, in whole minutes as the API requires.
    let period = i64::from(hours) * 60;
    let body = json!({
        "MetricDataQueries": [{ "Id": "q1", "Expression": expression.trim(), "Period": period }],
        "StartTime": end - i64::from(hours) * 3600,
        "EndTime": end,
    });
    let reply = request(net, endpoint, region, &METRICS, aws, body.to_string().into_bytes()).await?;
    let list = |value: &Value| value.as_array().cloned().unwrap_or_default();
    let found = list(&reply["MetricDataResults"]).iter().filter_map(|series| {
        let points = list(&series["Timestamps"]).iter().zip(list(&series["Values"]))
            .filter_map(|(at, value)| Some((DateTime::from_timestamp(at.as_f64()? as i64, 0)?, value.as_f64()?))).collect();
        metrics::summarize(series["Label"].as_str().unwrap_or(expression).into(), None, points)
    }).collect();
    let mut warnings: Vec<Message> = list(&reply["Messages"]).iter().filter_map(|m| Some(format!("CloudWatch: {}", m["Value"].as_str()?).into())).collect();
    if reply["NextToken"].is_string() { warnings.push(tr!("CloudWatch has more metric data. Only the first page was fetched")); }
    Ok((found, warnings))
}

struct Collected {
    text: String,
    warnings: Vec<Message>,
}

async fn collect(
    net: &Net,
    endpoint: &Url,
    region: &str,
    log_group: &str,
    filter: Option<&str>,
    aws: &AwsCredentials,
    hours: u32,
) -> Result<Collected> {
    let end = Utc::now();
    let mut body = json!({
        "logGroupName": log_group,
        "startTime": (end - chrono::Duration::hours(hours.into())).timestamp_millis(),
        "endTime": end.timestamp_millis(),
    });
    if let Some(filter) = filter.filter(|f| !f.is_empty()) {
        body["filterPattern"] = filter.into();
    }
    let (mut events, mut warnings) = (Vec::new(), Vec::new());
    for page in 1..=MAX_PAGES {
        let mut reply = match request(net, endpoint, region, &LOGS, aws, body.to_string().into_bytes()).await {
            Err(error) if page > 1 => {
                warnings.push(tr!("Only {pages} pages of logs were fetched from CloudWatch: {error}", pages = page - 1, error));
                break;
            }
            reply => reply?,
        };
        if let Some(Value::Array(found)) = reply.get_mut("events").map(Value::take) {
            events.extend(found);
        }
        let Some(next) = reply["nextToken"].as_str() else { break };
        if page == MAX_PAGES {
            warnings.push(tr!("CloudWatch has more logs. Only the first {pages} pages were fetched. Shorten the period or add a filter pattern", pages = MAX_PAGES));
        }
        body["nextToken"] = next.into();
    }
    // Streams are interleaved. Grouping them keeps a stack trace that spans events in one piece,
    // and the stable sort keeps the time order inside each stream.
    events.sort_by(|a, b| a["logStreamName"].as_str().cmp(&b["logStreamName"].as_str()));
    let lines: Vec<_> = events.iter().filter_map(|e| e["message"].as_str()).map(|m| m.trim_end_matches(['\r', '\n'])).collect();
    Ok(Collected { text: lines.join("\n"), warnings })
}

async fn request(net: &Net, endpoint: &Url, region: &str, operation: &Operation, aws: &AwsCredentials, body: Vec<u8>) -> Result<Value> {
    let now = Utc::now();
    let host = match (endpoint.host_str().unwrap_or_default(), endpoint.port()) {
        (host, Some(port)) => format!("{host}:{port}"),
        (host, None) => host.to_string(),
    };
    let date = sigv4::amz_date(now);
    let mut signed = vec![("content-type", operation.content_type), ("host", &host), ("x-amz-date", &date)];
    if let Some(token) = &aws.session_token {
        signed.push(("x-amz-security-token", token));
    }
    signed.push(("x-amz-target", operation.target));
    let authorization = sigv4::authorization(aws, &sigv4::Scope { region, service: operation.service }, now, &signed, &body);

    let mut headers = HeaderMap::new();
    let unsigned = [("authorization", authorization.as_str())];
    for (name, value) in signed.into_iter().filter(|(name, _)| *name != "host").chain(unsigned) {
        let mut value = HeaderValue::from_str(value)
            .map_err(|_| AppError::Invalid(tr!("The AWS credentials contain characters that an HTTP header cannot carry")))?;
        value.set_sensitive(matches!(name, "authorization" | "x-amz-security-token"));
        headers.insert(name, value);
    }
    let reply = net.fetch(SERVICE, ReadRequest::Query { url: endpoint.clone(), headers, body }).await?;
    judge(reply, operation)?.json(SERVICE)
}

/// AWS answers HTTP 400 for most problems and names the real one in `__type`.
fn judge(reply: Reply, operation: &Operation) -> Result<Reply> {
    if reply.status.as_u16() != 400 {
        return reply.success(SERVICE);
    }
    let body = reply.json(SERVICE)?;
    let kind = body["__type"].as_str().unwrap_or_default().rsplit('#').next().unwrap_or_default();
    Err(match kind {
        "AccessDeniedException" | "AccessDenied" => AppError::Unauthorized(tr!("This AWS key lacks the permission {permission}", permission = operation.permission)),
        "UnrecognizedClientException" | "InvalidSignatureException" | "ExpiredTokenException" | "MissingAuthenticationTokenException" => {
            AppError::Unauthorized(tr!("AWS did not accept this access key, secret key or session token. Check that it has not expired"))
        }
        "ResourceNotFoundException" => AppError::NotFound(tr!("The {resource} was not found in the chosen region", resource = operation.missing)),
        "ThrottlingException" | "LimitExceededException" => AppError::Upstream(tr!("CloudWatch is limiting requests. Try again later")),
        _ => return reply.success(SERVICE),
    })
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    use super::*;
    use crate::net::testing::fast_net;

    fn aws(session_token: Option<&str>) -> AwsCredentials {
        AwsCredentials { access_key_id: "AKIDEXAMPLE".into(), secret_access_key: "s3cret".into(), session_token: session_token.map(Into::into) }
    }

    async fn run(server: &MockServer, session_token: Option<&str>) -> Result<Collected> {
        let aws = aws(session_token);
        let endpoint = api_url(&server.uri(), &[""]).unwrap();
        collect(&fast_net(), &endpoint, "ap-southeast-1", "/ecs/shop", Some("ERROR"), &aws, 2).await
    }

    #[tokio::test]
    async fn metric_data_becomes_one_summary_per_series() {
        let server = MockServer::start().await;
        Mock::given(method("POST")).respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "MetricDataResults": [{ "Id": "q1", "Label": "i-0abc", "Timestamps": [1767000120.0, 1767000060.0], "Values": [91.5, 40.5], "StatusCode": "Complete" }],
            "Messages": [{ "Code": "x", "Value": "partial" }]
        }))).mount(&server).await;
        let endpoint = api_url(&server.uri(), &[""]).unwrap();
        let sql = r#"SELECT AVG(CPUUtilization) FROM "AWS/EC2" GROUP BY InstanceId"#;
        let (found, warnings) = metric_data(&fast_net(), &endpoint, "ap-southeast-1", sql, &aws(None), 24).await.unwrap();
        let [m] = found.as_slice() else { panic!("{found:?}") };
        assert_eq!((m.name.as_str(), m.samples, m.avg, m.last, m.last_at.timestamp()), ("i-0abc", 2, 66.0, 91.5, 1767000120));
        assert_eq!(warnings, ["CloudWatch: partial".into()]);
        let request = &server.received_requests().await.unwrap()[0];
        assert_eq!(request.headers["x-amz-target"], "GraniteServiceVersion20100801.GetMetricData");
        assert!(request.headers["authorization"].to_str().unwrap().contains("/ap-southeast-1/monitoring/aws4_request"));
        let body: Value = request.body_json().unwrap();
        assert_eq!((body["MetricDataQueries"][0]["Expression"].as_str(), body["MetricDataQueries"][0]["Period"].as_i64()), (Some(sql), Some(1440)));
        assert_eq!(body["EndTime"].as_i64().unwrap() - body["StartTime"].as_i64().unwrap(), 86_400);
    }

    #[tokio::test]
    async fn signs_every_page_and_keeps_each_stream_together() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(|request: &Request| {
                let body: Value = request.body_json().unwrap();
                ResponseTemplate::new(200).set_body_json(match body["nextToken"].as_str() {
                    None => json!({ "nextToken": "p2", "events": [
                        { "logStreamName": "a", "message": "ERROR boom\n" },
                        { "logStreamName": "b", "message": "WARN slow" },
                    ] }),
                    Some(_) => json!({ "events": [{ "logStreamName": "a", "message": "    at pay (/app/pay.js:3:1)" }] }),
                })
            })
            .mount(&server)
            .await;
        let collected = run(&server, Some("session")).await.unwrap();
        assert_eq!(collected.text, "ERROR boom\n    at pay (/app/pay.js:3:1)\nWARN slow");
        assert!(collected.warnings.is_empty());

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        for request in &requests {
            assert_eq!(request.url.path(), "/");
            assert_eq!(request.headers["x-amz-target"], "Logs_20140328.FilterLogEvents");
            assert_eq!(request.headers["content-type"], "application/x-amz-json-1.1");
            assert_eq!(request.headers["x-amz-security-token"], "session");
            let authorization = request.headers["authorization"].to_str().unwrap();
            assert!(authorization.contains("/ap-southeast-1/logs/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, "));
            assert!(!authorization.contains("s3cret"));
        }
        let first: Value = requests[0].body_json().unwrap();
        assert_eq!((&first["logGroupName"], &first["filterPattern"]), (&json!("/ecs/shop"), &json!("ERROR")));
        assert_eq!(first["endTime"].as_i64().unwrap() - first["startTime"].as_i64().unwrap(), 2 * 3_600_000);
        assert_eq!(requests[1].body_json::<Value>().unwrap()["nextToken"], "p2");
    }

    #[tokio::test]
    async fn json_of_another_shape_holds_no_events() {
        for body in ["[]", "\"ok\"", r#"{"events":7}"#] {
            let server = MockServer::start().await;
            Mock::given(method("POST")).respond_with(ResponseTemplate::new(200).set_body_string(body)).mount(&server).await;
            assert_eq!(run(&server, None).await.unwrap().text, "", "{body}");
        }
    }

    #[tokio::test]
    async fn stops_after_five_pages_and_says_so() {
        let server = MockServer::start().await;
        let page = json!({ "nextToken": "more", "events": [{ "logStreamName": "a", "message": "ERROR x" }] });
        Mock::given(method("POST")).respond_with(ResponseTemplate::new(200).set_body_json(page)).mount(&server).await;
        let collected = run(&server, None).await.unwrap();
        assert_eq!((collected.text.lines().count(), collected.warnings.len()), (5, 1));
        assert_eq!(server.received_requests().await.unwrap().len(), 5);
    }

    #[tokio::test]
    async fn aws_error_types_become_the_matching_error() {
        for (kind, expected) in [("AccessDeniedException", "unauthorized"), ("ResourceNotFoundException", "notFound"), ("Other", "upstream")] {
            let server = MockServer::start().await;
            let body = json!({ "__type": format!("com.amazonaws.logs#{kind}"), "message": "x" });
            Mock::given(method("POST")).respond_with(ResponseTemplate::new(400).set_body_json(body)).mount(&server).await;
            let error = run(&server, None).await.err().unwrap();
            assert_eq!(serde_json::to_value(error).unwrap()["kind"], expected, "{kind}");
        }
    }

    #[tokio::test]
    async fn a_region_that_would_change_the_host_is_rejected() {
        let aws = AwsCredentials { access_key_id: "a".into(), secret_access_key: "b".into(), session_token: None };
        for region in ["", "evil.com/", "us-east-1.evil", "US"] {
            assert!(matches!(fetch(&fast_net(), region, "g", None, None, &aws, 1).await, Err(AppError::Invalid(_))), "{region}");
        }
    }
}
