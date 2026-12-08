use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    extract::{Path, State},
    routing::{delete, get, put},
};
use clap::Parser;
use http_body_util::BodyExt;
use serde_json::json;
use tower::ServiceExt;

use super::*;
use crate::Options;

const OWNER: &str = "alice.pilot.dhttp.net";

struct Call {
    method: http::Method,
    uri: Uri,
    body: Option<Value>,
}
type Rules = Arc<Mutex<BTreeMap<(String, String, String), String>>>;

fn listed(rules: &Rules, grantee: Option<&str>) -> Json<Value> {
    let items = rules.lock().unwrap().iter()
        .filter(|((name, _, _), _)| grantee.is_none_or(|grantee| grantee == name))
        .map(|((grantee, method, path), effect)| json!({"grantee":grantee,"method":method,"path":path,"effect":effect}))
        .collect::<Vec<_>>();
    Json(json!({"items": items}))
}

fn set(
    rules: Rules,
    grantee: String,
    method: String,
    path: String,
    body: Value,
) -> (StatusCode, &'static str) {
    if grantee == "alice.pilot" {
        return (
            StatusCode::BAD_REQUEST,
            "contact \"alice.pilot\" does not exist",
        );
    }
    if path == "/std/acl" {
        return (
            StatusCode::BAD_REQUEST,
            "cannot remove the last administrator",
        );
    }
    assert_eq!(body.as_object().unwrap().len(), 1);
    rules.lock().unwrap().insert(
        (grantee, method, path),
        body["effect"].as_str().unwrap().to_owned(),
    );
    (StatusCode::NO_CONTENT, "")
}

struct Server {
    router: Router,
    calls: Mutex<Vec<Call>>,
}
impl Server {
    fn new() -> Self {
        let router = Router::new()
            .route("/std/acl/rule/list", get(|State(rules): State<Rules>| async move { listed(&rules, None) }))
            .route("/std/acl/rule/{grantee}", get(|State(rules): State<Rules>, Path(grantee): Path<String>| async move {
                listed(&rules, Some(&grantee))
            }))
            .route("/std/acl/rule/{grantee}/{method}", put(
                |State(rules): State<Rules>, Path((grantee, method)): Path<(String, String)>, Json(body): Json<Value>| async move {
                    set(rules, grantee, method, "/".into(), body)
                }
            ).delete(|State(rules): State<Rules>, Path((grantee, method)): Path<(String, String)>| async move {
                rules.lock().unwrap().remove(&(grantee, method, "/".into()));
                StatusCode::NO_CONTENT
            }))
            .route("/std/acl/rule/{grantee}/{method}/{*resource}", put(
                |State(rules): State<Rules>, Path((grantee, method, resource)): Path<(String, String, String)>, Json(body): Json<Value>| async move {
                    set(rules, grantee, method, format!("/{resource}"), body)
                }
            ).delete(|State(rules): State<Rules>, Path((grantee, method, resource)): Path<(String, String, String)>| async move {
                rules.lock().unwrap().remove(&(grantee, method, format!("/{resource}")));
                StatusCode::NO_CONTENT
            }))
            .route("/std/acl/permission/list", get(|| async { Json(json!({"std/profile · profile":{"title":{"en":"Profile"},"endpoints":{}}})) }))
            .route("/std/acl/review/list", get(|| async { Json(json!({"pending":[{"id":12}],"expired":[]})) }))
            .route("/std/acl/review/{id}", delete(|Path(id): Path<u64>| async move {
                assert_eq!(id, 12);
                StatusCode::NO_CONTENT
            }).get(|Path(id): Path<u64>| async move {
                assert_eq!(id, 12);
                Json(json!({"status":"pending"}))
            }).patch(|Path(id): Path<u64>, Json(body): Json<Value>| async move {
                assert_eq!(id, 12);
                assert_eq!(body, json!({"action":"allow","remember":true}));
                StatusCode::NO_CONTENT
            }))
            .with_state(Rules::default());
        Self {
            router,
            calls: Mutex::new(Vec::new()),
        }
    }
}
impl Transport for Server {
    async fn send(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, Error> {
        assert_eq!(request.uri().scheme_str(), Some("https"));
        assert_eq!(request.uri().authority().unwrap().as_str(), OWNER);
        assert_eq!(request.headers()[http::header::ACCEPT], "application/json");
        let body = if request.body().is_empty() {
            None
        } else {
            assert_eq!(
                request.headers()[http::header::CONTENT_TYPE],
                "application/json"
            );
            Some(serde_json::from_slice(request.body()).unwrap())
        };
        self.calls.lock().unwrap().push(Call {
            method: request.method().clone(),
            uri: request.uri().clone(),
            body,
        });
        let response = self
            .router
            .clone()
            .oneshot(request.map(axum::body::Body::from))
            .await
            .unwrap();
        let (parts, body) = response.into_parts();
        Ok(Response::from_parts(
            parts,
            body.collect().await.unwrap().to_bytes().to_vec(),
        ))
    }
}
async fn run(transport: &impl Transport, args: &[&str]) -> Result<String, Error> {
    let options =
        Options::try_parse_from(std::iter::once("access").chain(args.iter().copied())).unwrap();
    let (_, command) = options.into_parts()?;
    execute(transport, &OWNER.parse().unwrap(), command).await
}

#[tokio::test]
async fn authenticated_api_crud_updates_service_and_json_contract() {
    let server = Server::new();
    let written = run(&server, &["/api/", "allow", "*?", "--method", "GET"])
        .await
        .unwrap();
    assert_eq!(written, "Set allow policy: /api GET *?\n");
    let output = run(&server, &["/api", "list"]).await.unwrap();
    assert_eq!(
        output,
        "PATH\tMETHOD\tEFFECT\tGRANTEE\n/api\tGET\tallow\t*?\n"
    );
    run(&server, &["/api", "deny", "*?", "--method", "GET"])
        .await
        .unwrap();
    assert!(
        run(&server, &["/api", "list"])
            .await
            .unwrap()
            .contains("GET\tdeny")
    );
    assert_eq!(
        run(&server, &["/api", "list"])
            .await
            .unwrap()
            .lines()
            .count(),
        2
    );
    run(&server, &["/api", "remove", "*?", "--method", "GET"])
        .await
        .unwrap();
    assert!(run(&server, &["list", "--wide"]).await.unwrap().is_empty());
    let calls = server.calls.lock().unwrap();
    assert_eq!(calls[0].method, http::Method::PUT);
    assert_eq!(
        calls[0].uri.path_and_query().unwrap().as_str(),
        "/std/acl/rule/%2A%3F/GET/api"
    );
    assert_eq!(calls[0].body, Some(json!({"effect":"allow"})));
    let delete = calls
        .iter()
        .find(|call| call.method == http::Method::DELETE)
        .unwrap();
    assert_eq!(
        delete.uri.path_and_query().unwrap().as_str(),
        "/std/acl/rule/%2A%3F/GET/api"
    );
    assert_eq!(delete.body, None);
}

#[tokio::test]
async fn method_filtering_and_clear_use_api_reads_then_exact_deletes() {
    let server = Server::new();
    for method in ["GET", "POST"] {
        run(&server, &["/api", "allow", "*?", "--method", method])
            .await
            .unwrap();
    }
    run(&server, &["/api", "review", "staff@example.com"])
        .await
        .unwrap();
    let output = run(&server, &["--method", "POST", "/api", "list"])
        .await
        .unwrap();
    assert!(output.contains("POST"));
    assert!(!output.contains("GET"));
    run(&server, &["/api", "remove", "--all", "--method", "GET"])
        .await
        .unwrap();
    let output = run(&server, &["list", "--wide"]).await.unwrap();
    assert!(!output.contains("GET"));
    assert!(output.contains("POST"));
    assert!(output.contains("review\tstaff@example.com"));
    let removed = run(&server, &["remove", "/api"]).await.unwrap();
    assert_eq!(removed, "Removed 2 policies across 1 API prefixes.\n");
    assert!(run(&server, &["list"]).await.unwrap().is_empty());
}

#[tokio::test]
async fn root_and_nested_api_paths_round_trip_through_router() {
    let server = Server::new();
    for path in ["/", "/api/users", "/api/literal%2Fsegment"] {
        run(&server, &[path, "review", "**"]).await.unwrap();
        let output = run(&server, &[path, "list"]).await.unwrap();
        assert!(
            output.contains(&format!("{path}\t*\treview\t**")),
            "{output}"
        );
        run(&server, &[path, "clear"]).await.unwrap();
    }
    assert!(run(&server, &["list", "--wide"]).await.unwrap().is_empty());
    let calls = server.calls.lock().unwrap();
    assert_eq!(
        calls[0].uri.path_and_query().unwrap().as_str(),
        "/std/acl/rule/%2A%2A/%2A"
    );
    assert!(
        calls
            .iter()
            .any(|call| call.uri.path_and_query().unwrap().as_str()
                == "/std/acl/rule/%2A%2A/%2A/api/users")
    );
}

#[tokio::test]
async fn named_contacts_and_management_protection_are_enforced_by_server() {
    let server = Server::new();
    run(&server, &["/api", "allow", "Alice.Pilot~"])
        .await
        .unwrap();
    assert!(
        run(&server, &["/api", "list"])
            .await
            .unwrap()
            .contains("alice.pilot~")
    );
    let error = run(&server, &["/api", "allow", "alice.pilot"])
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        Error::Api {
            status: StatusCode::BAD_REQUEST,
            ..
        }
    ));
    assert!(
        error
            .to_string()
            .contains("contact \"alice.pilot\" does not exist")
    );
    let error = run(&server, &["/std/acl", "deny", "alice.pilot~"])
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        Error::Api {
            status: StatusCode::BAD_REQUEST,
            ..
        }
    ));
    assert!(error.to_string().contains("administrator"));
    assert!(
        run(&server, &["/std/acl", "list"])
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn explicit_removal_defaults_to_wildcard_method_and_is_idempotent() {
    let server = Server::new();
    run(&server, &["/api", "allow", "**"]).await.unwrap();
    run(&server, &["/api", "deny", "?", "--method", "POST"])
        .await
        .unwrap();
    run(&server, &["/api", "remove", "**"]).await.unwrap();
    run(&server, &["/api", "remove", "**"]).await.unwrap();
    assert!(
        run(&server, &["/api", "list"])
            .await
            .unwrap()
            .contains("POST\tdeny\t?")
    );
    let calls = server.calls.lock().unwrap();
    assert!(
        calls
            .iter()
            .filter(|call| call.method == http::Method::DELETE)
            .all(|call| call.body.is_none() && call.uri.path() == "/std/acl/rule/%2A%2A/%2A/api")
    );
}

#[tokio::test]
async fn grouped_grantees_and_global_method_filters_round_trip() {
    let server = Server::new();
    run(
        &server,
        &["--method", "GET", "/team", "review", "staff@EXAMPLE.COM"],
    )
    .await
    .unwrap();
    run(&server, &["/other", "allow", "?"]).await.unwrap();
    assert_eq!(
        run(&server, &["--method", "GET", "list"])
            .await
            .unwrap()
            .trim(),
        "/team"
    );
    assert!(
        run(&server, &["list", "--wide"])
            .await
            .unwrap()
            .contains("review\tstaff@example.com")
    );
    run(
        &server,
        &["/team", "remove", "staff@example.com", "--method", "GET"],
    )
    .await
    .unwrap();
    assert!(run(&server, &["/team", "list"]).await.unwrap().is_empty());
}

struct Script(Mutex<VecDeque<Response<Vec<u8>>>>);
impl Transport for Script {
    async fn send(&self, _: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, Error> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected management request"))
    }
}
fn scripted(status: StatusCode, body: &str) -> Script {
    Script(Mutex::new(VecDeque::from([Response::builder()
        .status(status)
        .body(body.as_bytes().to_vec())
        .unwrap()])))
}

#[tokio::test]
async fn forbidden_and_pending_responses_never_report_success_or_retry() {
    for (status, body) in [
        (
            StatusCode::FORBIDDEN,
            r#"{"error":"forbidden","message":"no permission"}"#,
        ),
        (
            StatusCode::BAD_REQUEST,
            r#"{"error":"need_review","review_id":12,"status_url":"/std/acl/review/12"}"#,
        ),
        (
            StatusCode::ACCEPTED,
            r#"{"error":"need_review","review_id":12,"status_url":"/std/acl/review/12"}"#,
        ),
    ] {
        let script = scripted(status, body);
        let error = run(&script, &["/api", "allow", "*?"]).await.unwrap_err();
        assert!(matches!(error, Error::Api { status: actual, .. } if actual == status));
        if status == StatusCode::FORBIDDEN {
            assert!(error.to_string().contains("forbidden: no permission"));
        } else {
            assert!(error.to_string().contains(body));
        }
        if status == StatusCode::ACCEPTED {
            assert!(error.to_string().contains("has not completed"));
        }
    }
}

#[tokio::test]
async fn malformed_json_and_unexpected_statuses_are_errors() {
    let error = run(&scripted(StatusCode::OK, "not JSON"), &["list"])
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Json { .. }));
    let error = run(&scripted(StatusCode::OK, "[]"), &["list"])
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Json { .. }));
    let error = run(&scripted(StatusCode::NO_CONTENT, ""), &["/api", "list"])
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        Error::Api {
            status: StatusCode::NO_CONTENT,
            ..
        }
    ));
}

#[tokio::test]
async fn compact_cli_output_retains_canonical_acl_requests() {
    let server = Server::new();
    let canonical = "/std/forward/alice.pilot.dhttp.net/std/profile";
    let short = "/std/forward/alice.pilot~/std/profile";
    let written = run(&server, &[short, "allow", "Alice.Pilot~"])
        .await
        .unwrap();
    assert!(written.contains(short));
    assert!(written.contains("alice.pilot~"));
    let output = run(&server, &[short, "list"]).await.unwrap();
    assert!(output.contains(short));
    assert!(!output.contains("dhttp.net"));
    let calls = server.calls.lock().unwrap();
    assert_eq!(
        calls[0].uri.path(),
        format!("/std/acl/rule/alice.pilot.dhttp.net/%2A{canonical}")
    );
    assert_eq!(calls[0].body, Some(json!({"effect":"allow"})));
    for (value, expected) in [
        ("alice.dhttp.net.evil", "alice.dhttp.net.evil"),
        ("staff@alice.dhttp.net", "staff@alice~"),
        ("not-dhttp.net", "not-dhttp.net"),
    ] {
        assert_eq!(display_identity(value), expected);
    }
}

#[tokio::test]
async fn grantee_permission_and_review_commands_use_resource_routes() {
    let server = Server::new();
    run(&server, &["/team", "review", "staff@EXAMPLE.COM"])
        .await
        .unwrap();
    run(&server, &["/other", "allow", "?"]).await.unwrap();
    let scoped = run(
        &server,
        &["list", "--grantee", "staff@example.com", "--wide"],
    )
    .await
    .unwrap();
    assert!(scoped.contains("/team"));
    assert!(!scoped.contains("/other"));
    assert!(
        run(&server, &["permission", "list"])
            .await
            .unwrap()
            .contains("std/profile")
    );
    assert!(
        run(&server, &["review", "list"])
            .await
            .unwrap()
            .contains("12")
    );
    assert!(
        run(&server, &["review", "get", "12"])
            .await
            .unwrap()
            .contains("pending")
    );
    run(&server, &["review", "decide", "12", "allow", "--remember"])
        .await
        .unwrap();
    run(&server, &["review", "remove", "12"]).await.unwrap();

    let calls = server.calls.lock().unwrap();
    let requests = calls[2..]
        .iter()
        .map(|call| (call.method.as_str(), call.uri.path()))
        .collect::<Vec<_>>();
    assert_eq!(
        requests,
        [
            ("GET", "/std/acl/rule/staff%40example.com"),
            ("GET", "/std/acl/permission/list"),
            ("GET", "/std/acl/review/list"),
            ("GET", "/std/acl/review/12"),
            ("PATCH", "/std/acl/review/12"),
            ("DELETE", "/std/acl/review/12"),
        ]
    );
}
