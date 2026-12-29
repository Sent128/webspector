use super::*;
use crate::types::StackFrame;

fn events(text: &str) -> Vec<LogEvent> { parse("test.log", text).unwrap().events }

fn one(text: &str) -> LogEvent {
    let mut events = events(text);
    assert_eq!(events.len(), 1, "{events:#?}");
    events.remove(0)
}

/// `file:line function`, with a star on application frames.
fn show(frames: &[StackFrame]) -> Vec<String> {
    frames
        .iter()
        .map(|f| {
            let line = f.line.map(|n| format!(":{n}")).unwrap_or_default();
            format!("{}{}{line} {}", if f.in_app { "*" } else { "" }, f.file, f.function.as_deref().unwrap_or("-"))
        })
        .collect()
}

fn at(text: &str) -> Option<chrono::DateTime<chrono::Utc>> { Some(text.parse().unwrap()) }

#[test]
fn shop_log_keeps_only_problems() {
    let logs = parse("shop.log", include_str!("../../../tests/fixtures/shop.log")).unwrap();
    let count = |f: &dyn Fn(&LogEvent) -> bool| logs.events.iter().filter(|e| f(e)).count();

    assert_eq!(logs.total, 145);
    assert_eq!(count(&|e| e.message.contains("Cannot destructure property 'name'")), 20);
    assert_eq!(count(&|e| e.level == LogLevel::Warn), 8);
    assert_eq!(count(&|e| e.kind == EventKind::HttpServerError), 25);
    assert_eq!(count(&|e| e.message == "GET /api/orders -> 502"), 5);
    assert_eq!(logs.events.len(), 20 + 8 + 25 + 1);
    assert!(logs.warnings.is_empty());

    let crash = logs.events.iter().find(|e| !e.frames.is_empty()).unwrap();
    assert_eq!(
        show(&crash.frames),
        [
            "*/app/src/server.js:19 -",
            "*/app/src/cache.js:15 cached",
            "node:internal/process/task_queues:95 process.processTicksAndRejections",
            "*/app/src/orders.js:30 getOrder",
            "*/app/src/orders.js:22 formatOrder",
            "*/app/src/orders.js:14 receiptAddress",
        ]
    );
    let source = include_str!("../../../tests/fixtures/shop/src/orders.js");
    assert!(source.lines().nth(13).unwrap().contains("= order.customer;"));
}

#[test]
fn node_cause_replaces_the_wrapper_as_crash_site() {
    let e = one("2024-01-15T10:23:45.123Z error: checkout failed
Error: payment declined
    at charge (/app/dist/pay.js:10:5)
    at /app/dist/server.js:3:1 {
  [cause]: TypeError: Cannot read properties of null (reading 'id')
      at Object.lookup [as find] (/app/dist/customer.js:7:20)
      at async charge (/app/dist/pay.js:8:3)
      at Layer.handle (/app/node_modules/express/lib/router/layer.js:95:5)
      at new Gateway (webpack:///./src/gateway.ts:4:9)
}");
    assert_eq!(e.message, "checkout failed: Error: payment declined (caused by TypeError: Cannot read properties of null (reading 'id'))");
    assert_eq!(e.timestamp, at("2024-01-15T10:23:45.123Z"));
    assert_eq!(
        show(&e.frames),
        [
            "*webpack:///./src/gateway.ts:4 new Gateway",
            "/app/node_modules/express/lib/router/layer.js:95 Layer.handle",
            "*/app/dist/pay.js:8 charge",
            "*/app/dist/customer.js:7 Object.lookup",
        ]
    );
}

#[test]
fn python_chained_traceback_is_one_event() {
    let e = one("2024-01-15 10:23:45,123 - shop.orders - ERROR - Internal Server Error: /orders/7
Traceback (most recent call last):
  File \"/app/orders/repo.py\", line 31, in load
    return rows[0]
           ~~~~^^^
IndexError: list index out of range

During handling of the above exception, another exception occurred:

Traceback (most recent call last):
  File \"/usr/local/lib/python3.11/site-packages/django/core/handlers/exception.py\", line 55, in inner
    response = get_response(request)
  File \"/app/orders/views.py\", line 12, in get_order
    order = load(pk)
orders.errors.OrderMissing: 7
2024-01-15 10:23:46,000 - shop.orders - INFO - done");
    assert_eq!(e.message, "Internal Server Error: /orders/7: IndexError: list index out of range");
    assert_eq!(
        show(&e.frames),
        [
            "/usr/local/lib/python3.11/site-packages/django/core/handlers/exception.py:55 inner",
            "*/app/orders/views.py:12 get_order",
            "*/app/orders/repo.py:31 load",
        ]
    );
}

#[test]
fn java_cause_is_joined_with_the_frames_it_elides() {
    let e = one("2024-01-15 10:23:45.123 ERROR 4242 --- [nio-8080-exec-3] c.a.shop.OrderController      : Request failed
org.springframework.web.util.NestedServletException: Request processing failed
\tat org.springframework.web.servlet.FrameworkServlet.doGet(FrameworkServlet.java:1014) ~[spring-webmvc-5.3.9.jar:5.3.9]
\tat com.acme.shop.OrderService.get(OrderService.java:40)
\tat com.acme.shop.OrderController.show(OrderController.java:21)
\tat java.base/java.lang.Thread.run(Thread.java:833)
Caused by: java.lang.NullPointerException: customer is null
\tat com.acme.shop.UserService.find(UserService.java:42)
\t... 3 more
2024-01-15 10:23:46.000  INFO 4242 --- [main] c.a.shop.App : ok");
    assert_eq!(
        e.message,
        "c.a.shop.OrderController : Request failed: org.springframework.web.util.NestedServletException: Request processing failed (caused by java.lang.NullPointerException: customer is null)"
    );
    assert_eq!(
        show(&e.frames),
        [
            "Thread.java:833 java.lang.Thread.run",
            "*OrderController.java:21 com.acme.shop.OrderController.show",
            "*OrderService.java:40 com.acme.shop.OrderService.get",
            "*UserService.java:42 com.acme.shop.UserService.find",
        ]
    );
}

#[test]
fn go_panic_reads_the_first_goroutine() {
    let e = one("2024/01/15 10:23:45 listening on :8080
panic: runtime error: invalid memory address or nil pointer dereference
[signal SIGSEGV: segmentation violation code=0x1 addr=0x18 pc=0x6a1b2c]

goroutine 19 [running]:
shop/orders.(*Service).Total(0x0, {0x7a1c20, 0xc000012345})
\t/app/orders/service.go:42 +0x1a
main.main.func1({0x7f, 0x1}, 0xc0000)
\t/app/main.go:17 +0x64
net/http.HandlerFunc.ServeHTTP(0x0?, {0x7a1c20?, 0x0?}, 0x0?)
\t/usr/local/go/src/net/http/server.go:2136 +0x29
created by net/http.(*Server).Serve in goroutine 1
\t/usr/local/go/src/net/http/server.go:3086 +0x5cb

goroutine 1 [IO wait]:
main.other()
\t/app/other.go:1 +0x1
exit status 2");
    assert_eq!(e.level, LogLevel::Fatal);
    assert_eq!(e.message, "panic: runtime error: invalid memory address or nil pointer dereference");
    assert_eq!(
        show(&e.frames),
        [
            "/usr/local/go/src/net/http/server.go:3086 net/http.(*Server).Serve",
            "/usr/local/go/src/net/http/server.go:2136 net/http.HandlerFunc.ServeHTTP",
            "*/app/main.go:17 main.main.func1",
            "*/app/orders/service.go:42 shop/orders.(*Service).Total",
        ]
    );
}

#[test]
fn ruby_logger_and_backtrace() {
    let e = one("E, [2024-01-15T10:23:45.123456 #42] ERROR -- : NoMethodError (undefined method `price' for nil:NilClass):

app/models/order.rb:12:in `total'
app/controllers/orders_controller.rb:8:in `show'
/usr/local/bundle/gems/actionpack-7.0.4/lib/action_controller/metal/basic_implicit_render.rb:6:in `send_action'");
    assert_eq!(e.message, "NoMethodError (undefined method `price' for nil:NilClass):");
    assert_eq!(e.timestamp, at("2024-01-15T10:23:45.123456Z"));
    assert_eq!(
        show(&e.frames),
        [
            "/usr/local/bundle/gems/actionpack-7.0.4/lib/action_controller/metal/basic_implicit_render.rb:6 send_action",
            "*app/controllers/orders_controller.rb:8 show",
            "*app/models/order.rb:12 total",
        ]
    );
}

#[test]
fn php_frames_get_the_function_they_run_in() {
    let e = one("[15-Jan-2024 10:23:45 UTC] PHP Fatal error:  Uncaught TypeError: Unsupported operand types: null * int in /var/www/src/Order.php:42
Stack trace:
#0 /var/www/src/OrderController.php(17): App\\Order->total(Object(App\\Cart))
#1 /var/www/vendor/laravel/framework/src/Router.php(261): App\\OrderController->show()
#2 {main}
  thrown in /var/www/src/Order.php on line 42");
    assert_eq!(e.level, LogLevel::Fatal);
    assert_eq!(
        show(&e.frames),
        [
            "/var/www/vendor/laravel/framework/src/Router.php:261 {main}",
            "*/var/www/src/OrderController.php:17 App\\OrderController->show",
            "*/var/www/src/Order.php:42 App\\Order->total",
        ]
    );
}

#[test]
fn php_messages_in_a_row_stay_separate() {
    let events = events("[15-Jan-2024 10:23:45 UTC] PHP Warning:  Undefined variable $x in /var/www/a.php on line 3
[15-Jan-2024 10:23:45 UTC] PHP Fatal error:  Uncaught Error: boom in /var/www/a.php:4
[15-Jan-2024 10:23:46 UTC] PHP Fatal error:  Allowed memory size exhausted in /var/www/b.php on line 9");
    let summary: Vec<_> = events.iter().map(|e| (e.level, show(&e.frames).join(","))).collect();
    assert_eq!(summary, [(LogLevel::Warn, "*/var/www/a.php:3 -".into()), (LogLevel::Fatal, "*/var/www/a.php:4 -".into()), (LogLevel::Fatal, "*/var/www/b.php:9 -".into())]);
}

#[test]
fn dotnet_console_crash() {
    let e = one("Unhandled exception. System.NullReferenceException: Object reference not set to an instance of an object.
   at Shop.Services.OrderService.GetTotal(Order order, Int32 qty) in /src/Shop/Services/OrderService.cs:line 42
   at Shop.Api.OrdersController.Get(Int32 id)
   at System.Threading.Tasks.Task.InnerInvoke()");
    assert_eq!(e.level, LogLevel::Fatal);
    assert_eq!(
        show(&e.frames),
        [
            "<unknown> System.Threading.Tasks.Task.InnerInvoke",
            "*<unknown> Shop.Api.OrdersController.Get",
            "*/src/Shop/Services/OrderService.cs:42 Shop.Services.OrderService.GetTotal",
        ]
    );
}

#[test]
fn rust_panic_with_and_without_backtrace() {
    let e = one("thread 'main' panicked at src/orders.rs:12:9:
called `Option::unwrap()` on a `None` value
stack backtrace:
   0: rust_begin_unwind
             at /rustc/9fc6b43126469e3858e2fe86cafb4f0fd5068869/library/std/src/panicking.rs:597:5
   1: shop::orders::total
             at ./src/orders.rs:12:9
   2: shop::main
             at ./src/main.rs:5:5
note: Some details are omitted, run with `RUST_BACKTRACE=full` for a verbose backtrace.");
    assert_eq!(e.message, "called `Option::unwrap()` on a `None` value");
    assert_eq!(
        show(&e.frames),
        [
            "*./src/main.rs:5 shop::main",
            "*./src/orders.rs:12 shop::orders::total",
            "/rustc/9fc6b43126469e3858e2fe86cafb4f0fd5068869/library/std/src/panicking.rs:597 rust_begin_unwind",
        ]
    );
    let bare = "thread 'main' panicked at src/orders.rs:12:9:\nindex out of bounds: the len is 0 but the index is 0\nnote: run with `RUST_BACKTRACE=1`";
    assert_eq!(show(&parse_stack(bare)), ["*src/orders.rs:12 -"]);
}

#[test]
fn only_code_of_the_project_is_in_app() {
    let in_app = |file: &str, function: &str| parse_stack(&format!("panic: x\n\ngoroutine 1 [running]:\n{function}()\n\t{file}:1 +0x1"))[0].in_app;
    assert!(in_app("/src/internal/orders/service.go", "shop/internal/orders.Total"));
    assert!(in_app("shop/internal/orders/service.go", "shop/internal/orders.Total"));
    assert!(!in_app("net/http/server.go", "net/http.HandlerFunc.ServeHTTP"));
    assert!(!in_app("/root/go/pkg/mod/github.com/gin-gonic/gin@v1.9.1/context.go", "github.com/gin-gonic/gin.(*Context).Next"));
}

#[test]
fn crashes_without_timestamps_stay_separate() {
    let crash = "TypeError: x is not a function\n    at run (/app/a.js:1:2)\n";
    let messages: Vec<_> = events(&format!("Server started\n{crash}{crash}Server started\n{crash}")).into_iter().map(|e| e.frames.len()).collect();
    assert_eq!(messages, [1, 1, 1]);
}

#[test]
fn json_lines_with_pino_levels_and_embedded_stack() {
    let text = r#"{"level":30,"time":1705314225123,"name":"shop","msg":"started"}
{"level":50,"time":1705314225123,"name":"shop","err":{"type":"TypeError","message":"boom","stack":"TypeError: boom\n    at pay (/app/src/pay.js:9:3)\n    at main (/app/src/main.js:1:1)"},"msg":"payment failed"}
{"level":40,"time":1705314226000,"name":"shop","msg":"retrying"}
{"level":30,"time":1705314227000,"req":{"method":"POST","url":"/api/pay?card=4242"},"res":{"statusCode":503},"responseTime":1200,"msg":"request completed"}
"#;
    let logs = parse("app.json", text).unwrap();
    assert_eq!(logs.total, 4);
    let summary: Vec<_> = logs.events.iter().map(|e| (e.kind, e.level, e.message.as_str())).collect();
    assert_eq!(
        summary,
        [
            (EventKind::Error, LogLevel::Error, "payment failed: TypeError: boom"),
            (EventKind::Error, LogLevel::Warn, "retrying"),
            (EventKind::HttpServerError, LogLevel::Error, "POST /api/pay -> 503"),
        ]
    );
    let crash = &logs.events[0];
    assert_eq!(show(&crash.frames), ["*/app/src/main.js:1 main", "*/app/src/pay.js:9 pay"]);
    assert_eq!(crash.timestamp, at("2024-01-15T10:23:45.123Z"));
    assert_eq!(crash.service.as_deref(), Some("shop"));
    assert_eq!(logs.events[2].duration_ms, Some(1200.0));
}

#[test]
fn json_array_and_pretty_document() {
    let array = r#"[
  {"@timestamp":"2024-01-15T10:23:45Z","severity":"INFO","message":"ok"},
  {"@timestamp":"2024-01-15T10:23:46+07:00","log.level":"ERROR","service.name":"cart","error":{"message":"disk full"}},
  {"@timestamp":"2024-01-15T10:23:47Z","severity":"CRITICAL","service":{"name":"cart"},"message":"down"}
]"#;
    let logs = parse("a.json", array).unwrap();
    assert_eq!(logs.total, 3);
    assert_eq!(logs.events.iter().map(|e| e.message.as_str()).collect::<Vec<_>>(), ["disk full", "down"]);
    assert_eq!(logs.events[0].timestamp, at("2024-01-15T03:23:46Z"));
    assert!(logs.events.iter().all(|e| e.service.as_deref() == Some("cart")));
    assert_eq!(logs.events[1].level, LogLevel::Fatal);

    let export = r#"{"took":1,"hits":{"hits":[{"_id":"1","_source":{"level":"error","message":"from kibana"}},{"_id":"2","_source":{"level":"info","message":"x"}}]}}"#;
    assert_eq!(one(export).message, "from kibana");
    // A record without a message is shown as it is.
    assert_eq!(one(r#"{"level":"error","code":"E42"}"#).message, r#"{"level":"error","code":"E42"}"#);

    let pretty = "{\n  \"level\": \"error\",\n  \"message\": \"one\"\n}\n{\n  \"level\": \"warn\",\n  \"message\": \"two\"\n}\n";
    assert_eq!(events(pretty).len(), 2);
}

#[test]
fn mongo_slow_query() {
    let e = one(r#"{"t":{"$date":"2024-01-15T10:23:45.123+00:00"},"s":"I","c":"COMMAND","id":51803,"ctx":"conn7","msg":"Slow query","attr":{"ns":"shop.orders","command":{"find":"orders","filter":{"customer":7},"lsid":{"id":1},"$db":"shop"},"durationMillis":2310}}"#);
    assert_eq!(e.kind, EventKind::SlowQuery);
    assert_eq!(e.duration_ms, Some(2310.0));
    assert_eq!(e.message, r#"shop.orders {"find":"orders","filter":{"customer":7}}"#);
    assert_eq!(e.timestamp, at("2024-01-15T10:23:45.123Z"));
}

#[test]
fn access_log_keeps_5xx_without_query_string() {
    let e = one(r#"shop.example:443 203.0.113.7 - alice [15/Jan/2024:10:23:45 +0700] "GET /api/orders/7?token=abc HTTP/2.0" 504 167 "-" "curl/8"
203.0.113.7 - - [15/Jan/2024:10:23:46 +0700] "POST /login HTTP/1.1" 401 12 "-" "say \"hi\" 500 "
"#);
    assert_eq!((e.kind, e.message.as_str()), (EventKind::HttpServerError, "GET /api/orders/7 -> 504"));
    assert_eq!(e.timestamp, at("2024-01-15T03:23:45Z"));
}

#[test]
fn nginx_and_apache_error_logs() {
    let e = one(r#"2024/01/15 10:23:45 [error] 31#31: *5 connect() failed (111: Connection refused) while connecting to upstream, client: 203.0.113.7, server: shop.example, request: "GET /api/orders?id=1 HTTP/1.1", upstream: "http://10.0.0.5:3000/api/orders?id=1", host: "shop.example"
2024/01/15 10:23:46 [notice] 1#1: signal process started"#);
    assert_eq!(e.message, "connect() failed (111: Connection refused) while connecting to upstream, request GET /api/orders, upstream http://10.0.0.5:3000/api/orders");
    assert_eq!(e.service.as_deref(), Some("nginx"));

    let e = one("[Mon Jan 15 10:23:45.123456 2024] [core:error] [pid 35708:tid 4328636416] [client 203.0.113.7:5000] AH00037: Symbolic link not allowed\n[Mon Jan 15 10:23:46 2024] [mpm_event:notice] [pid 1:tid 1] AH00489: configured");
    assert_eq!(e.message, "AH00037: Symbolic link not allowed");
    assert_eq!(e.timestamp, at("2024-01-15T10:23:45.123456Z"));
}

#[test]
fn an_error_after_a_mysql_slow_query_is_its_own_record() {
    let events = events("# Time: 2024-01-15T10:23:45.123456Z\n# Query_time: 5.25  Lock_time: 0.0\nSELECT *\nFROM orders;\n2024-01-15 10:24:00 ERROR boom\n");
    let found: Vec<_> = events.iter().map(|e| (e.kind, e.message.as_str())).collect();
    assert_eq!(found, [(EventKind::SlowQuery, "SELECT *\nFROM orders;"), (EventKind::Error, "boom")]);
}

#[test]
fn mysql_slow_log() {
    let events = events("/usr/sbin/mysqld, Version: 8.0.36 (MySQL Community Server - GPL). started with:
Tcp port: 3306  Unix socket: /var/run/mysqld/mysqld.sock
Time                 Id Command    Argument
# Time: 2024-01-15T10:23:45.123456Z
# User@Host: shop[shop] @ web [10.0.0.5]  Id:    12
# Query_time: 5.250000  Lock_time: 0.000123 Rows_sent: 10  Rows_examined: 1500000
use shop;
SET timestamp=1705314225;
SELECT *
FROM orders WHERE customer_id = 42;
# User@Host: shop[shop] @ web [10.0.0.5]  Id:    13
# Query_time: 2.0  Lock_time: 0.0 Rows_sent: 0  Rows_examined: 9
SET timestamp=1705314226;
UPDATE stock SET n = n - 1;
");
    let summary: Vec<_> = events.iter().map(|e| (e.kind, e.message.as_str(), e.duration_ms, e.timestamp)).collect();
    assert_eq!(
        summary,
        [
            (EventKind::SlowQuery, "SELECT *\nFROM orders WHERE customer_id = 42;", Some(5250.0), at("2024-01-15T10:23:45Z")),
            (EventKind::SlowQuery, "UPDATE stock SET n = n - 1;", Some(2000.0), at("2024-01-15T10:23:46Z")),
        ]
    );
}

#[test]
fn postgres_log_mixes_slow_statements_and_errors() {
    let logs = parse("postgresql.log", "2024-01-15 10:23:45.123 UTC [77] shop@shop LOG:  duration: 5123.456 ms  statement: SELECT *
\tFROM orders
\tWHERE id = 7
2024-01-15 10:23:46.000 UTC [77] shop@shop LOG:  duration: 0.1 ms
2024-01-15 10:23:47.000 UTC [78] shop@shop ERROR:  duplicate key value violates unique constraint \"orders_pkey\"
2024-01-15 10:23:47.000 UTC [78] shop@shop DETAIL:  Key (id)=(7) already exists.
2024-01-15 10:23:47.000 UTC [78] shop@shop STATEMENT:  INSERT INTO orders VALUES (7)
2024-01-15 10:23:48.000 UTC [1] LOG:  checkpoint starting: time").unwrap();
    assert_eq!(logs.total, 4);
    let [slow, error] = logs.events.as_slice() else { panic!("{:#?}", logs.events) };
    assert_eq!((slow.kind, slow.duration_ms), (EventKind::SlowQuery, Some(5123.456)));
    assert_eq!(slow.message, "SELECT *\n\tFROM orders\n\tWHERE id = 7");
    assert_eq!(error.message, "duplicate key value violates unique constraint \"orders_pkey\"");
    assert!(error.raw.contains("STATEMENT:  INSERT INTO orders"));
}

#[test]
fn compose_output_is_split_by_service() {
    let events = events("web-1    | 2024-01-15T10:23:45Z ERROR boom
redis-1  | 1:M 15 Jan 2024 10:23:45.123 * Ready to accept connections
web-1    | TypeError: x
web-1    |     at run (/app/a.js:1:2)
redis-1  | 1:M 15 Jan 2024 10:23:46.123 # WARNING overcommit_memory is set to 0
");
    assert_eq!(events.len(), 2, "{events:#?}");
    let web = events.iter().find(|e| e.service.as_deref() == Some("web")).unwrap();
    assert_eq!((web.message.as_str(), web.frames.len()), ("boom: TypeError: x", 1));
}

#[test]
fn container_runtimes_that_wrap_each_line() {
    let docker = r#"{"log":"Error: connect ECONNREFUSED 10.0.0.5:5432\n","stream":"stderr","time":"2024-01-15T10:23:45.123456789Z"}
{"log":"    at TCPConnectWrap.afterConnect (/app/src/db.js:4:2)\n","stream":"stderr","time":"2024-01-15T10:23:45.123456799Z"}
{"log":"listening\n","stream":"stdout","time":"2024-01-15T10:23:46.0Z"}"#;
    let kubelet = "2024-01-15T10:23:45.123456789Z stderr F Error: connect ECONNREFUSED 10.0.0.5:5432
2024-01-15T10:23:45.123456799Z stderr F     at TCPConnectWrap.afterConnect (/app/src/db.js:4:2)
2024-01-15T10:23:46.0Z stdout F listening";
    let timestamps = kubelet.replace(" stderr F", "").replace(" stdout F", "");
    for text in [docker, kubelet, &timestamps] {
        let e = one(text);
        assert_eq!((e.message.as_str(), e.frames.len()), ("Error: connect ECONNREFUSED 10.0.0.5:5432", 1), "{text}");
        assert_eq!(e.timestamp, at("2024-01-15T10:23:45.123456789Z"));
    }
}

#[test]
fn other_line_formats() {
    for (line, level, message, service) in [
        ("ERROR: disk full", LogLevel::Error, "disk full", None),
        ("[WARN] 2024-01-15 10:23:45 slow disk", LogLevel::Warn, "slow disk", None),
        ("2024-01-15 10:23:45 [http-1] ERROR c.a.Foo - failed", LogLevel::Error, "c.a.Foo - failed", None),
        ("10:23:45.123 [main] ERROR c.a.Foo - failed", LogLevel::Error, "c.a.Foo - failed", None),
        ("[shop] ERROR failed", LogLevel::Error, "failed", None),
        ("ERROR:root:failed", LogLevel::Error, "root:failed", None),
        ("[2024-01-15 10:23:45 +0000] [7] [ERROR] Exception in worker", LogLevel::Error, "Exception in worker", None),
        ("[2024-01-15 10:23:45] production.ERROR: no such table", LogLevel::Error, "no such table", None),
        ("E0115 10:23:45.123456      42 server.go:17] lease lost", LogLevel::Error, "lease lost", None),
        ("Jan 15 10:23:45 web-01 shop-api[42]: ERROR: out of memory", LogLevel::Error, "out of memory", Some("shop-api")),
        ("\u{1b}[31mERROR\u{1b}[0m red", LogLevel::Error, "red", None),
        ("fail: Shop.Worker[13]", LogLevel::Error, "Shop.Worker[13]", None),
        (r#"time="2024-01-15T10:23:45Z" level=error msg="cannot \"dial\"" service=cart"#, LogLevel::Error, "cannot \"dial\"", Some("cart")),
    ] {
        let e = one(line);
        assert_eq!((e.level, e.message.as_str(), e.service.as_deref()), (level, message, service), "{line}");
    }
    let e = one("2024-01-15T10:23:45Z GET /api/orders?x=1 500 12.3 ms - 100\n2024-01-15T10:23:45Z GET /ok 200 1 ms - 1");
    assert_eq!((e.kind, e.message.as_str()), (EventKind::HttpServerError, "GET /api/orders -> 500"));
}

#[test]
fn words_that_look_like_levels_do_not_count() {
    for line in [
        "2024-01-15 10:23:45 INFO finished with 0 ERROR lines",
        "2024-01-15 10:23:45 error handler registered",
        "2024-01-15 10:23:45 INFO critical: none",
    ] {
        assert!(events(line).is_empty(), "{line}");
    }
}

#[test]
fn unusable_input_is_rejected_with_a_reason() {
    for text in ["", "  \n", "just some prose\nwithout any structure\n", "{\"name\":\"shop\",\"version\":\"1.0\"}", "[{\"level\":", "a\0b"] {
        let e = parse("notes.txt", text).unwrap_err();
        assert!(matches!(&e, AppError::Invalid(m) if m.to_string().contains("notes.txt")), "{text:?} gave {e:?}");
    }
}

#[test]
fn text_with_wide_characters_after_odd_spacing() {
    assert!(parse_stack("     กError: x\n\u{a0}ข้อผิดพลาด:\n").is_empty());
    assert_eq!(one("2024-01-15 10:23:45 ERROR ชำระเงินไม่สำเร็จ").message, "ชำระเงินไม่สำเร็จ");
}

#[test]
fn mangled_input_never_panics() {
    let mut state = 42_u64;
    let mut random = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as usize % below
    };
    let junk: Vec<char> = "ก\"[]{}: \n\t()\\|#09/.E'$=@é-\u{1b}\u{a0}".chars().collect();
    let samples: Vec<Vec<char>> = include_str!("tests.rs").split("\n\n").map(|s| s.replace("\\t", "\t").chars().collect()).collect();
    for i in 0..5_000 {
        let mut text = samples[i % samples.len()].clone();
        for _ in 0..8 {
            let at = random(text.len());
            if random(2) == 0 { text[at] = junk[random(junk.len())]; } else { text.insert(at, junk[random(junk.len())]); }
        }
        let text: String = text.into_iter().collect();
        parse_stack(&text);
        if let Ok(logs) = parse("mangled.log", &text) { crate::context::dedupe::group(logs.events); }
    }
}

#[test]
fn damaged_json_keeps_what_was_readable() {
    let lines = "{\"level\":\"error\",\"msg\":\"one\"}\n{\"level\":\"err\n{\"level\":\"error\",\"msg\":\"two\"}\n";
    let logs = parse("app.log", lines).unwrap();
    assert_eq!(logs.events.len(), 2);
    assert!(logs.warnings[0].to_string().contains("line 2"), "{:?}", logs.warnings);

    let cut = "[{\"level\":\"error\",\"msg\":\"one\"},\n{\"level\":\"error\",\"msg\":\"tw";
    let logs = parse("app.json", cut).unwrap();
    assert_eq!((logs.events.len(), logs.warnings.len()), (1, 1));
}

#[test]
fn work_grows_linearly_with_size() {
    let shop = include_str!("../../../tests/fixtures/shop.log");
    // One record that never ends is the case that goes quadratic when lines are re-scanned.
    let endless = format!("2024-01-15 10:00:00 ERROR x\n{}", "    at run (/app/a.js:1:2)\n".repeat(2000));
    for text in [shop.to_owned(), endless, "x".repeat(20_000) + "\n"] {
        let time = |n: usize| {
            let big = text.repeat(n);
            let start = std::time::Instant::now();
            let _ = parse("big.log", &big);
            start.elapsed().as_secs_f64()
        };
        let (small, large) = (time(8), time(64));
        assert!(large < small * 8.0 * 3.0 + 0.05, "8 copies took {small}s, 64 took {large}s");
    }
}

/// `cargo test --lib fifty_megabytes -- --ignored --nocapture`
#[test]
#[ignore = "prints timings"]
fn fifty_megabytes() {
    const SIZE: usize = 50 * 1024 * 1024;
    let shop = include_str!("../../../tests/fixtures/shop.log");
    let json = "{\"level\":30,\"time\":1705314225123,\"name\":\"shop\",\"req\":{\"method\":\"GET\",\"url\":\"/api/orders/7\"},\"msg\":\"request completed\"}\n{\"level\":50,\"time\":1705314225123,\"err\":{\"message\":\"boom\",\"stack\":\"TypeError: boom\\n    at pay (/app/src/pay.js:9:3)\"},\"msg\":\"payment failed\"}\n";
    let slow = "# Time: 2024-01-15T10:23:45.123456Z\n# User@Host: shop[shop] @ web [10.0.0.5]  Id:    12\n# Query_time: 5.250000  Lock_time: 0.000123\nSET timestamp=1705314225;\nSELECT * FROM orders WHERE customer_id = 42;\n";
    for (name, sample) in [("text", shop), ("json", json), ("mysql", slow)] {
        let text = sample.repeat(SIZE / sample.len());
        let start = std::time::Instant::now();
        let logs = parse(name, &text).unwrap();
        let parsed = start.elapsed();
        let groups = crate::context::dedupe::group(logs.events);
        println!("{name}: {} records, parse {parsed:.2?}, group {:.2?} into {}", logs.total, start.elapsed() - parsed, groups.len());
    }
}
