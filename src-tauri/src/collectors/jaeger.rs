//! Jaeger v3 query API, which answers in OTLP JSON.

use chrono::{SecondsFormat, Utc};
use serde_json::{Value, json};

use crate::collectors::otlp;
use crate::error::{AppError, Result};
use crate::net::{Net, ReadRequest, api_url, json_headers};
use crate::types::RawLogs;

const SERVICE: &str = "Jaeger";
const MAX_TRACES: &str = "50";

pub async fn fetch(net: &Net, base_url: &str, service: &str, hours: u32) -> Result<RawLogs> {
    let end = Utc::now();
    let start = end - chrono::Duration::hours(hours.into());
    let time = |at: chrono::DateTime<Utc>| at.to_rfc3339_opts(SecondsFormat::Millis, true);
    let mut url = api_url(base_url, &["api", "v3", "traces"])?;
    // Jaeger 2.15 and older know only the snake_case names. Newer versions prefer camelCase.
    // Each ignores the names it does not know.
    for (camel, snake, value) in [
        ("query.serviceName", "query.service_name", service),
        ("query.startTimeMin", "query.start_time_min", &time(start)),
        ("query.startTimeMax", "query.start_time_max", &time(end)),
        ("query.searchDepth", "query.num_traces", MAX_TRACES),
    ] {
        url.query_pairs_mut().append_pair(camel, value).append_pair(snake, value);
    }
    let reply = net.fetch(SERVICE, ReadRequest::Get { url, headers: json_headers() }).await?;
    if reply.status == 404 && String::from_utf8_lossy(&reply.body).contains("No traces found") {
        let warning = tr!("Jaeger has no traces for service \"{service}\" in the last {hours} hours. Check the service name", service, hours);
        return Ok(RawLogs { warnings: vec![warning], ..RawLogs::default() });
    }
    otlp::parse(&merge(&reply.success(SERVICE)?.body)?)
}

/// Joins the JSON objects of a streamed answer, so that a parent span and its child can arrive in
/// different objects.
fn merge(body: &[u8]) -> Result<Value> {
    let mut resource_spans = Vec::new();
    for document in serde_json::Deserializer::from_slice(body).into_iter::<Value>() {
        let mut document =
            document.map_err(|_| AppError::Upstream(tr!("Jaeger did not answer with JSON. Check that the base URL points to Jaeger Query")))?;
        if let Some(message) = document["error"]["message"].as_str() {
            return Err(AppError::Upstream(format!("Jaeger: {message}").into()));
        }
        if let Some(Value::Array(spans)) = document.pointer_mut("/result/resourceSpans").map(Value::take) {
            resource_spans.extend(spans);
        }
    }
    Ok(json!({ "resourceSpans": resource_spans }))
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::path;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::net::testing::fast_net;

    async fn server(response: ResponseTemplate) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(path("/jaeger/api/v3/traces")).respond_with(response).mount(&server).await;
        server
    }

    fn part(service: &str, span: &str, parent: &str) -> String {
        json!({ "result": { "resourceSpans": [{
            "resource": { "attributes": [{ "key": "service.name", "value": { "stringValue": service } }] },
            "scopeSpans": [{ "spans": [{ "traceId": "t", "spanId": span, "parentSpanId": parent, "name": "op", "status": { "code": 2 } }] }]
        }] } })
        .to_string()
    }

    #[tokio::test]
    async fn joins_streamed_objects_into_one_graph() {
        let body = format!("{}\n{}", part("web", "a", ""), part("shop", "b", "a"));
        let server = server(ResponseTemplate::new(200).set_body_string(body)).await;
        let logs = fetch(&fast_net(), &format!("{}/jaeger", server.uri()), "web", 3).await.unwrap();
        assert_eq!((logs.total, logs.events.len()), (2, 2));
        assert_eq!((logs.dependencies[0].from.as_str(), logs.dependencies[0].to.as_str()), ("web", "shop"));

        let request = &server.received_requests().await.unwrap()[0];
        let query: std::collections::HashMap<_, _> = request.url.query_pairs().into_owned().collect();
        assert_eq!(query["query.serviceName"], "web");
        assert_eq!(query["query.service_name"], "web");
        assert_eq!((query["query.searchDepth"].as_str(), query["query.num_traces"].as_str()), ("50", "50"));
        let time = |key: &str| chrono::DateTime::parse_from_rfc3339(&query[key]).unwrap();
        assert_eq!((time("query.startTimeMax") - time("query.startTimeMin")).num_hours(), 3);
        assert_eq!(time("query.start_time_min"), time("query.startTimeMin"));
    }

    #[tokio::test]
    async fn no_traces_is_an_empty_result_with_a_warning() {
        let body = json!({ "error": { "httpCode": 404, "message": "No traces found" } });
        let server = server(ResponseTemplate::new(404).set_body_json(body)).await;
        let logs = fetch(&fast_net(), &format!("{}/jaeger", server.uri()), "web", 1).await.unwrap();
        assert_eq!((logs.total, logs.warnings.len()), (0, 1));
    }

    #[tokio::test]
    async fn json_of_another_shape_holds_no_traces() {
        for body in ["[]", "\"ok\"", r#"{"result":[]}"#, r#"{"result":{"resourceSpans":7}}"#] {
            let server = server(ResponseTemplate::new(200).set_body_string(body)).await;
            assert_eq!(fetch(&fast_net(), &format!("{}/jaeger", server.uri()), "web", 1).await.unwrap().total, 0, "{body}");
        }
    }

    #[tokio::test]
    async fn a_wrong_address_is_an_error() {
        let html = server(ResponseTemplate::new(200).set_body_string("<html>")).await;
        let result = fetch(&fast_net(), &format!("{}/jaeger", html.uri()), "web", 1).await;
        assert!(matches!(result, Err(AppError::Upstream(_))));
        assert!(matches!(fetch(&fast_net(), &html.uri(), "web", 1).await, Err(AppError::NotFound(_))));
    }
}
