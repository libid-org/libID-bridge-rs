//! HTTP-level tests over the axum router: the public configuration, the
//! callback document's invariance and policy, and the absence of any other
//! route.

#[expect(dead_code, reason = "each suite uses its part of the module")]
mod common;

use std::sync::Arc;

use crate::common::Distribution;
use axum::{
    body::Body,
    http::{
        header,
        Request,
        StatusCode,
    },
};
use http_body_util::BodyExt;
use libid_bridge_rs::{
    routes,
    state::AppState,
};
use tower::ServiceExt;

const APP_ORIGIN: &str = "https://app.example";

/// The shared Distribution's origin: the deployment's CCDP origin, which every
/// gated route admits and the callback document names.
fn ccdp_origin() -> &'static str {
    Distribution::shared().origin()
}

/// A deployment admitting two applications, with `overrides` replacing any
/// flag they name, serving the artifact its Distribution answered with.
async fn deployment(overrides: &[&str]) -> Arc<AppState> {
    let mut args = vec![
        "--allowed-app-origins",
        "https://app.example,https://wallet.example",
    ];
    args.extend_from_slice(overrides);
    common::state(&args).await
}

/// The default deployment: GitHub enabled.
async fn test_state() -> Arc<AppState> {
    deployment(&[]).await
}

fn app(state: Arc<AppState>) -> axum::Router {
    routes::build_router(state, None)
}

#[tokio::test]
async fn health_answers_ok_and_carries_nosniff_like_every_other_route() {
    let resp = app(test_state().await)
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()[axum::http::header::X_CONTENT_TYPE_OPTIONS],
        "nosniff"
    );
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&bytes[..], b"OK");
}

/// `/ready` follows the callback document: `503` until one is held, `200` from
/// then on, through a retrieval that fails later.
#[tokio::test]
async fn ready_answers_ok_once_a_document_is_held() {
    let distribution = common::Distribution::healthy().await;
    let bridge = common::bridge(&["--ccdp-origin", distribution.origin()]);
    let ready = || async {
        app(bridge.state.clone())
            .oneshot(
                Request::get(routes::READY_PATH)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    };

    assert_eq!(ready().await, StatusCode::SERVICE_UNAVAILABLE);

    common::retrieve_once(&bridge).await.unwrap();
    assert_eq!(ready().await, StatusCode::OK);

    distribution.now_serves(common::Reply {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        ..common::Reply::artifact()
    });
    common::retrieve_once(&bridge)
        .await
        .expect_err("a 500 produces no document");
    assert_eq!(ready().await, StatusCode::OK);
}

// ─── the public ceremony configuration ───────────────────────────────────────

async fn get_config(origin: Option<&str>, query: &str) -> axum::response::Response {
    let headers: Vec<(&str, &str)> = origin.into_iter().map(|o| ("origin", o)).collect();
    config_with(test_state().await, &headers, query).await
}

/// The same route with arbitrary headers.
async fn config_with(
    state: Arc<AppState>,
    headers: &[(&str, &str)],
    query: &str,
) -> axum::response::Response {
    let mut req = Request::get(format!("/api/v1/ceremony/config{query}"));
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    app(state)
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn body_of(resp: axum::response::Response) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

/// Every byte of a refusal's body: one key, no space.
#[tokio::test]
async fn a_refusal_says_why_in_these_bytes() {
    let resp = get_config(None, "").await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        &bytes[..],
        br#"{"message":"this route is callable only from an admitted origin"}"#
    );
}

/// An admitted application is answered with its own origin, never `*` and
/// never the list.
#[tokio::test]
async fn config_answers_each_admitted_origin_with_that_exact_origin() {
    for origin in [APP_ORIGIN, "https://wallet.example"] {
        let resp = get_config(Some(origin), "").await;
        assert_eq!(resp.status(), StatusCode::OK, "{origin}");
        let h = resp.headers();
        assert_eq!(h.get("access-control-allow-origin").unwrap(), origin);
        assert!(h.get("access-control-allow-credentials").is_none());
        assert_eq!(h.get("cache-control").unwrap(), "no-store");
        assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(h.get("content-type").unwrap(), "application/json");
    }
}

/// A caller that is not admitted gets no configuration and no allow-origin
/// header; absent and unlisted are answered alike.
#[tokio::test]
async fn config_refuses_an_absent_or_unlisted_origin() {
    for origin in [
        None,
        Some("https://evil.example"),
        // A browser sends this for an opaque origin.
        Some("null"),
        // Near misses. A browser sends none of these for an admitted page.
        Some("https://APP.example"),
        Some("https://app.example/"),
        Some("https://app.example:8443"),
    ] {
        let resp = get_config(origin, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{origin:?}");
        assert!(resp.headers().get("access-control-allow-origin").is_none());
        let body = body_of(resp).await;
        assert!(
            body.get("platforms").is_none(),
            "{origin:?} learned nothing"
        );
    }
}

/// An origin pattern admits the subdomains of its suffix at every depth, each
/// answered with the origin that asked rather than with the pattern, and the
/// near misses an exact member refuses stay refused.
#[tokio::test]
async fn config_admits_a_subdomain_of_a_pattern_and_still_refuses_the_near_misses() {
    let state = deployment(&["--allowed-app-origins", "*.handles.link"]).await;
    for admitted in [
        "https://improve-account-linking.handles.link",
        "https://a.b.c.d.e.handles.link",
        "https://x_y.handles.link",
        "https://xn--80ak6aa92e.handles.link",
        "https://.handles.link",
    ] {
        let resp = config_with(state.clone(), &[("origin", admitted)], "").await;
        assert_eq!(resp.status(), StatusCode::OK, "{admitted}");
        assert_eq!(
            resp.headers()["access-control-allow-origin"],
            admitted,
            "the origin that asked is echoed, never the pattern"
        );
    }
    for refused in [
        "https://handles.link",
        "http://x.handles.link",
        "https://x.handles.link:8443",
        "https://evilhandles.link",
        "https://handles.link.evil.test",
        "https://x.handles.link.",
        "https://X.handles.link",
    ] {
        let resp = config_with(state.clone(), &[("origin", refused)], "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{refused}");
        assert!(resp.headers().get("access-control-allow-origin").is_none());
    }
}

/// `*` admits every origin a browser stamps, each answered with the origin
/// that asked. The member itself never reaches the allow-origin header, and
/// offered as the request's `Origin` it is refused.
#[tokio::test]
async fn config_admits_every_origin_under_a_star_and_never_echoes_it() {
    let state = deployment(&["--allowed-app-origins", "https://app.example,*"]).await;
    for admitted in [
        APP_ORIGIN,
        "https://anything.example",
        "https://a.b.c.handles.link",
        "https://app.example:8443",
        "http://localhost:3000",
    ] {
        let resp = config_with(state.clone(), &[("origin", admitted)], "").await;
        assert_eq!(resp.status(), StatusCode::OK, "{admitted}");
        assert_eq!(
            resp.headers()["access-control-allow-origin"],
            admitted,
            "the origin that asked is echoed, never the member"
        );
    }
    for refused in ["*", "null", "https://app.example/", "https://APP.example"] {
        let resp = config_with(state.clone(), &[("origin", refused)], "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{refused}");
        assert!(resp.headers().get("access-control-allow-origin").is_none());
    }
}

/// A member's own spelling is not an origin a browser stamps. Offered as the
/// request's `Origin` it is refused, so it never becomes the origin the answer
/// names.
#[tokio::test]
async fn config_refuses_a_pattern_spelling_as_the_request_origin() {
    let state = deployment(&["--allowed-app-origins", "*.handles.link"]).await;
    for spelling in [
        "*.handles.link",
        "*",
        "https://*.handles.link",
        "https://*.*",
    ] {
        let resp = config_with(state.clone(), &[("origin", spelling)], "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{spelling}");
        assert!(resp.headers().get("access-control-allow-origin").is_none());
    }
}

/// Two `Origin` headers is not a request a browser sends, and taking the first
/// would let a caller choose which one is read.
#[tokio::test]
async fn config_refuses_an_origin_sent_twice() {
    let two_origins = config_with(
        test_state().await,
        &[("origin", APP_ORIGIN), ("origin", "https://evil.example")],
        "",
    )
    .await;
    assert_eq!(two_origins.status(), StatusCode::FORBIDDEN, "two origins");
}

/// Neither is an authority input, and the handler does not read them.
#[tokio::test]
async fn config_admits_nothing_on_referer_or_host() {
    let resp = config_with(
        test_state().await,
        &[
            ("referer", "http://127.0.0.1:8722/"),
            ("host", "127.0.0.1:8722"),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

/// The response varies on `Origin` and `Sec-Fetch-Site`, on refusals too.
#[tokio::test]
async fn config_varies_on_origin_and_fetch_site() {
    let admitted = config_with(test_state().await, &[("origin", APP_ORIGIN)], "").await;
    assert_eq!(admitted.status(), StatusCode::OK);
    assert_eq!(
        admitted.headers().get("vary").unwrap(),
        "origin, sec-fetch-site"
    );

    let refused = config_with(
        test_state().await,
        &[("origin", "https://evil.example")],
        "",
    )
    .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        refused.headers().get("vary").unwrap(),
        "origin, sec-fetch-site"
    );
}

/// A page served from this bridge's own origin reads the configuration with
/// no `Origin` and no CORS: `Sec-Fetch-Site: same-origin` alone admits it,
/// whatever the allowlist holds.
#[tokio::test]
async fn config_admits_a_same_origin_read() {
    let resp =
        config_with(test_state().await, &[("sec-fetch-site", "same-origin")], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let h = resp.headers();
    assert!(
        h.get("access-control-allow-origin").is_none(),
        "a same-origin read needs no CORS header"
    );
    assert_eq!(h.get("vary").unwrap(), "origin, sec-fetch-site");
    assert_eq!(h.get("cache-control").unwrap(), "no-store");
    assert_eq!(h.get("content-type").unwrap(), "application/json");
    let body = body_of(resp).await;
    assert_eq!(body["ccdpOrigin"], ccdp_origin());
}

/// Fetch metadata admits nothing but exactly one `Sec-Fetch-Site:
/// same-origin`; `Referer`, `Host` and forwarding headers admit nothing; and
/// an explicit `Origin` is judged as an `Origin`, whatever the metadata says.
#[tokio::test]
async fn config_does_not_infer_admission_from_fetch_metadata_alone() {
    for headers in [
        vec![("sec-fetch-site", "same-site")],
        vec![("sec-fetch-site", "cross-site")],
        vec![("sec-fetch-site", "none")],
        vec![("sec-fetch-site", "SAME-ORIGIN")],
        vec![
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-site", "same-origin"),
        ],
        vec![
            ("origin", "https://evil.example"),
            ("sec-fetch-site", "same-origin"),
        ],
        vec![("origin", "null"), ("sec-fetch-site", "same-origin")],
        vec![
            ("referer", "https://bridge.example/"),
            ("host", "bridge.example"),
        ],
        vec![
            ("x-forwarded-host", "app.example"),
            ("forwarded", "for=203.0.113.9;host=app.example;proto=https"),
        ],
    ] {
        let resp = config_with(test_state().await, &headers, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{headers:?}");
        assert!(resp.headers().get("access-control-allow-origin").is_none());
    }

    let resp = config_with(
        test_state().await,
        &[("origin", APP_ORIGIN), ("sec-fetch-site", "cross-site")],
        "",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "an admitted Origin is judged as one"
    );
    assert_eq!(
        resp.headers().get("access-control-allow-origin").unwrap(),
        APP_ORIGIN
    );
}

/// The record carries exactly `ccdpOrigin` and `platforms`; the github entry
/// carries exactly its client id and its public client credential. No
/// allowlist, redirect URI, notary setting or version travels.
#[tokio::test]
async fn config_carries_the_public_credential_and_no_allowlist() {
    let body = body_of(get_config(Some(APP_ORIGIN), "").await).await;
    let object = body.as_object().unwrap();
    let mut keys: Vec<_> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["ccdpOrigin", "platforms"]);
    assert_eq!(body["ccdpOrigin"], ccdp_origin());

    let github = body["platforms"]["github"].as_object().unwrap();
    let mut keys: Vec<_> = github.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["clientCredential", "clientId"]);
    assert_eq!(github["clientId"], common::CLIENT_ID);
    assert_eq!(github["clientCredential"], common::CLIENT_CREDENTIAL);

    let raw = body.to_string();
    assert!(!raw.contains(APP_ORIGIN));
    assert!(
        !raw.contains("redirectUri"),
        "an application derives the redirect URI"
    );
    assert!(
        !raw.contains("notaryAddress"),
        "an application resolves the notary"
    );
    assert!(
        !raw.contains("circuitUrl"),
        "an application selects no artifact"
    );
}

/// An enabled X platform is published as its client id and nothing else:
/// X's ceremony runs browser to notary as a public client, and its entry
/// carries no credential.
#[tokio::test]
async fn config_publishes_an_x_entry_of_exactly_its_client_id() {
    let state = deployment(&[
        "--platforms",
        &format!(
            r#"[{{"id":"github","client_id":"{}","client_credential":"{}"}},{{"id":"x","client_id":"WHRlc3RjbGllbnQ6MTpjaQ"}}]"#,
            common::CLIENT_ID,
            common::CLIENT_CREDENTIAL
        ),
    ])
    .await;
    let body = body_of(config_with(state, &[("origin", APP_ORIGIN)], "").await).await;

    assert_eq!(
        body["platforms"]["x"],
        serde_json::json!({ "clientId": "WHRlc3RjbGllbnQ6MTpjaQ" })
    );
    assert_eq!(body["platforms"]["github"]["clientId"], common::CLIENT_ID);
}

/// The record is composed at startup and waits on nothing: an admitted
/// caller reads it before the refresher has run once.
#[tokio::test]
async fn config_answers_an_admitted_caller_before_any_retrieval() {
    let state = common::bridge(&[]).state;
    let resp = config_with(state, &[("origin", APP_ORIGIN)], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_of(resp).await["ccdpOrigin"], ccdp_origin());
}

/// A caller that must preflight its read is answered by the same admission
/// rule as the read: one admitted `Origin`, `GET`, the headers it asked for,
/// no credentials.
#[tokio::test]
async fn config_answers_the_preflight_of_an_admitted_origin() {
    async fn preflight(
        state: Arc<AppState>,
        headers: &[(&str, &str)],
    ) -> axum::response::Response {
        let mut req = Request::builder()
            .method("OPTIONS")
            .uri("/api/v1/ceremony/config");
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        app(state)
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    let resp = preflight(
        test_state().await,
        &[
            ("origin", APP_ORIGIN),
            ("access-control-request-method", "GET"),
            ("access-control-request-headers", "x-request-id"),
        ],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let h = resp.headers();
    assert_eq!(h["access-control-allow-origin"], APP_ORIGIN);
    assert_eq!(h["access-control-allow-methods"], "GET");
    assert_eq!(h["access-control-allow-headers"], "x-request-id");
    assert_eq!(h["vary"], "origin, access-control-request-headers");
    assert!(
        h.get("access-control-allow-credentials").is_none(),
        "the record is read without credentials"
    );
    assert_eq!(h["cache-control"], "no-store");

    // A preflight asking for no header is granted none.
    let resp = preflight(
        test_state().await,
        &[
            ("origin", ccdp_origin()),
            ("access-control-request-method", "GET"),
        ],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(resp.headers()["access-control-allow-origin"], ccdp_origin());
    assert!(resp.headers().get("access-control-allow-headers").is_none());
}

/// A preflight is judged as the read is: an unlisted origin, two origins, or
/// none at all is answered without a grant, whatever the fetch metadata says.
#[tokio::test]
async fn config_refuses_the_preflight_of_an_origin_it_would_refuse() {
    for headers in [
        vec![
            ("origin", "https://evil.example"),
            ("access-control-request-method", "GET"),
        ],
        vec![
            ("origin", APP_ORIGIN),
            ("origin", ccdp_origin()),
            ("access-control-request-method", "GET"),
        ],
        vec![
            ("access-control-request-method", "GET"),
            ("sec-fetch-site", "same-origin"),
        ],
    ] {
        let mut req = Request::builder()
            .method("OPTIONS")
            .uri("/api/v1/ceremony/config");
        for (name, value) in &headers {
            req = req.header(*name, *value);
        }
        let resp = app(test_state().await)
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{headers:?}");
        assert!(resp.headers().get("access-control-allow-origin").is_none());
        assert!(resp.headers().get("access-control-allow-methods").is_none());
    }
}

/// The configuration route serves `GET` and its preflight: `HEAD` is refused
/// like any other method, before the handler runs, so an admitted origin is
/// granted nothing by it.
#[tokio::test]
async fn config_admits_only_get_and_its_preflight() {
    let state = test_state().await;
    for method in ["HEAD", "POST", "PUT"] {
        let req = Request::builder()
            .method(method)
            .uri(routes::CONFIG_PATH)
            .header("origin", APP_ORIGIN)
            .body(Body::empty())
            .unwrap();
        let resp = app(state.clone()).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED, "{method}");
        let h = resp.headers();
        assert_eq!(h[header::ALLOW], "GET, OPTIONS", "{method}");
        assert!(
            h.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
            "{method}"
        );
    }
}

/// This bridge's own origin, sent as an `Origin`, is admitted exactly when
/// it is listed as an application origin, like any other: the bridge does
/// not know its own origin.
#[tokio::test]
async fn the_bridges_own_origin_is_admitted_only_when_listed() {
    const BRIDGE_ORIGIN: &str = "https://bridge.example";
    let resp = get_config(Some(BRIDGE_ORIGIN), "").await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "unlisted");

    let listed = deployment(&[
        "--allowed-app-origins",
        "https://app.example,https://bridge.example",
    ])
    .await;
    let resp = config_with(listed, &[("origin", BRIDGE_ORIGIN)], "").await;
    assert_eq!(resp.status(), StatusCode::OK, "listed");
    assert_eq!(resp.headers()["access-control-allow-origin"], BRIDGE_ORIGIN);
}

/// The origin is decided before the query.
#[tokio::test]
async fn config_refuses_a_query_but_reads_the_origin_first() {
    assert_eq!(
        get_config(Some(APP_ORIGIN), "?tenant=1").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        get_config(Some("https://evil.example"), "?tenant=1")
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
}

/// A request body is refused like a query, after the origin is decided,
/// whether its length is declared or it is chunked; an admitted caller can
/// read the refusal.
#[tokio::test]
async fn config_refuses_a_request_body_but_reads_the_origin_first() {
    let state = test_state().await;
    for (name, value) in [("content-length", "2"), ("transfer-encoding", "chunked")] {
        for (origin, status, allowed) in [
            (APP_ORIGIN, StatusCode::BAD_REQUEST, Some(APP_ORIGIN)),
            ("https://evil.example", StatusCode::FORBIDDEN, None),
        ] {
            let req = Request::get(routes::CONFIG_PATH)
                .header("origin", origin)
                .header(name, value)
                .body(Body::from("{}"))
                .unwrap();
            let resp = app(state.clone()).oneshot(req).await.unwrap();
            assert_eq!(resp.status(), status, "{name} from {origin}");
            let allow = resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN);
            assert_eq!(
                allow.map(|v| v.to_str().unwrap()),
                allowed,
                "{name} from {origin}"
            );
        }
    }
}

/// A `Content-Length` of zero announces no body, so it is no reason to refuse.
#[tokio::test]
async fn a_declared_empty_body_is_no_body() {
    let state = test_state().await;
    for path in [routes::CONFIG_PATH, routes::CALLBACK_PATH] {
        let req = Request::get(path)
            .header("origin", APP_ORIGIN)
            .header("content-length", "0")
            .body(Body::empty())
            .unwrap();
        let resp = app(state.clone()).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
    }
}

/// A body is refused for being there, whatever header framed it: one that
/// arrives with neither a length nor an encoding is refused too.
#[tokio::test]
async fn an_unframed_request_body_is_refused() {
    let state = test_state().await;
    for path in [routes::CONFIG_PATH, routes::CALLBACK_PATH] {
        let req = Request::get(path)
            .header("origin", APP_ORIGIN)
            .body(Body::from("{}"))
            .unwrap();
        let resp = app(state.clone()).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{path}");
    }
}

/// Over HTTP/1, a body framed by a length or by chunked encoding, an empty
/// chunked one included, reaches both routes as a body; a zero length does
/// not.
#[tokio::test]
async fn http1_framing_decides_whether_a_body_is_carried() {
    use tokio::io::{
        AsyncReadExt,
        AsyncWriteExt,
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = app(test_state().await);
    tokio::spawn(async move { axum::serve(listener, router).await });

    for path in [routes::CONFIG_PATH, routes::CALLBACK_PATH] {
        for (framing, status) in [
            ("content-length: 2\r\n\r\n{}", "400"),
            (
                "transfer-encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
                "400",
            ),
            ("transfer-encoding: chunked\r\n\r\n0\r\n\r\n", "400"),
            ("content-length: 0\r\n\r\n", "200"),
        ] {
            let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
            let request = format!(
                "GET {path} HTTP/1.1\r\nhost: bridge\r\norigin: {APP_ORIGIN}\r\n\
                 connection: close\r\n{framing}"
            );
            socket.write_all(request.as_bytes()).await.unwrap();
            let mut answer = Vec::new();
            socket.read_to_end(&mut answer).await.unwrap();
            let answer = String::from_utf8_lossy(&answer);
            assert!(
                answer.starts_with(&format!("HTTP/1.1 {status} ")),
                "{path} {framing:?}: {answer}"
            );
        }
    }
}

/// A path this bridge does not serve is a `404` with no CORS header, whatever
/// the request carries: no preflight is answered there, no origin is granted
/// a relationship, and `/api/v1/ceremony/github-token` performs no exchange
/// and dials no notary, GitHub enabled or not.
#[tokio::test]
async fn a_path_this_bridge_does_not_serve_answers_nothing() {
    const TOKEN_BODY: &str = r#"{"code":"6b7f2c1d9e4a8035","codeVerifier":"iMSTNh6gQkRnBGlY1c0MUOsD7MCO4G8C7ph1_gIZs5I","notaryAddress":"https://127.0.0.1:7048"}"#;
    let x_only = deployment(&["--platforms", r#"[{"id":"x","client_id":"abc"}]"#]).await;

    for path in ["/api/v1/ceremony/github-token", "/does-not-exist"] {
        for state in [test_state().await, x_only.clone()] {
            let sent = [
                Request::post(path)
                    .header("origin", ccdp_origin())
                    .header("content-type", "application/json")
                    .body(Body::from(TOKEN_BODY))
                    .unwrap(),
                Request::builder()
                    .method("OPTIONS")
                    .uri(path)
                    .header("origin", ccdp_origin())
                    .header("access-control-request-method", "POST")
                    .header("access-control-request-headers", "content-type")
                    .body(Body::empty())
                    .unwrap(),
                Request::get(path)
                    .header("origin", ccdp_origin())
                    .body(Body::empty())
                    .unwrap(),
            ];
            for request in sent {
                let method = request.method().clone();
                let resp = app(state.clone()).oneshot(request).await.unwrap();
                assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{method} {path}");
                let h = resp.headers();
                assert!(h.get("access-control-allow-origin").is_none());
                assert!(h.get("access-control-allow-methods").is_none());
            }
        }
    }
}

// ─── the callback document ───────────────────────────────────────────────────

async fn get_callback(path: &str, headers: &[(&str, &str)]) -> axum::response::Response {
    let mut req = Request::get(path);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    app(test_state().await)
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// One document, whatever arrives: no query, `Origin` or `Referer` changes a
/// byte of it.
#[tokio::test]
async fn the_callback_document_is_the_same_bytes_whatever_the_request() {
    /// Status, sorted headers, body -- everything a response is.
    type Observed = (StatusCode, Vec<(String, String)>, bytes::Bytes);
    let mut seen: Vec<Observed> = Vec::new();
    for (path, headers) in [
        ("/auth/callback", vec![]),
        ("/auth/callback?code=abc&state=v1.9e1f", vec![]),
        ("/auth/callback?error=access_denied&state=v1.9e1f", vec![]),
        ("/auth/callback", vec![("origin", "https://evil.example")]),
        (
            "/auth/callback",
            vec![("referer", "https://github.com/login")],
        ),
        // X's return: a long code, and X's own page as the referrer.
        (
            "/auth/callback?code=WjE2YmZDNVFrWXNOVHdyOHdLbWZ6dWpqUzRXbjZ4R1pyY2JmT2JJWGhMTXFhOjE3NTgwMDAwMDAwMDA6MTowOmFjOjE&state=v1.9e1f",
            vec![("referer", "https://x.com/")],
        ),
        // A fragment never reaches the wire.
        ("/auth/callback#id_token=x&state=v1.9e1f", vec![]),
    ] {
        let resp = get_callback(path, &headers).await;
        let status = resp.status();
        let mut hs: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
            .collect();
        hs.sort();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        seen.push((status, hs, body));
    }
    for other in &seen[1..] {
        assert_eq!(other, &seen[0]);
    }
    assert_eq!(seen[0].0, StatusCode::OK);
}

/// The response policy the contract lists; `cross-origin-opener-policy:
/// unsafe-none` keeps the opener.
#[tokio::test]
async fn the_callback_document_carries_the_exact_response_policy() {
    let resp = get_callback("/auth/callback", &[]).await;
    let h = resp.headers();
    assert_eq!(h.get("cross-origin-opener-policy").unwrap(), "unsafe-none");
    assert!(h.get("cross-origin-embedder-policy").is_none());
    assert_eq!(h.get("content-type").unwrap(), "text/html; charset=utf-8");
    assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(h.get("cache-control").unwrap(), "no-store");
    assert_eq!(h.get("referrer-policy").unwrap(), "no-referrer");

    let csp = h.get("content-security-policy").unwrap().to_str().unwrap();
    let directive = |name: &str| -> String {
        csp.split(';')
            .map(str::trim)
            .find(|d| d.split(' ').next() == Some(name))
            .unwrap_or_else(|| panic!("{name} missing from {csp}"))
            .to_owned()
    };
    for name in [
        "default-src",
        "object-src",
        "base-uri",
        "form-action",
        "frame-ancestors",
    ] {
        assert_eq!(directive(name), format!("{name} 'none'"));
    }
    assert_eq!(directive("frame-src"), "frame-src 'none'");
    // The Distribution is where Callback navigates, never a policy source.
    assert!(!csp.contains(ccdp_origin()), "{csp}");
    assert_eq!(directive("connect-src"), "connect-src 'none'");
    assert_eq!(directive("style-src"), "style-src 'unsafe-inline'");

    // Directive-scoped: `'unsafe-inline'` is legitimate in `style-src`.
    let script_src = directive("script-src");
    let tokens: Vec<&str> = script_src.split(' ').skip(1).collect();
    assert!(!tokens.is_empty(), "no hash in {script_src}");
    for token in &tokens {
        assert!(
            token.starts_with("'sha256-") && token.ends_with('\''),
            "{token} in {script_src} is not a hash"
        );
    }
    // No external script source: the artifact bundles its dependencies.
    assert!(
        !script_src.contains(ccdp_origin()),
        "an external script source survived in {script_src}"
    );

    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body).unwrap();
    assert!(html.contains("<main id=\"libid-root\"></main>"));
    assert!(
        !html.contains(common::CLIENT_CREDENTIAL),
        "the document carries no platform configuration"
    );

    // One module script, and one hash naming it.
    assert_eq!(html.matches("<script type=\"module\">").count(), 1);
    assert_eq!(tokens.len(), 1, "one script, one hash: {script_src}");

    // The deployment data reached the slot, and the marker did not survive.
    assert!(
        html.contains(APP_ORIGIN),
        "the admitted origins are inserted"
    );
    assert!(
        !html.contains("__LIBID_CALLBACK_CONFIG__"),
        "marker substituted"
    );
}

/// The callback document is a navigation target, and only that: `HEAD` is
/// refused like any other method, before the handler runs.
#[tokio::test]
async fn the_callback_document_admits_only_get() {
    let state = test_state().await;
    for method in ["HEAD", "POST", "PUT"] {
        let req = Request::builder()
            .method(method)
            .uri(routes::CALLBACK_PATH)
            .body(Body::empty())
            .unwrap();
        let resp = app(state.clone()).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED, "{method}");
        assert_eq!(resp.headers()[header::ALLOW], "GET", "{method}");
    }
    // The handler counts every request it answers.
    let counted = state.metrics.rendered();
    assert!(
        !counted.contains("libid_bridge_callback_requests_total{"),
        "{counted}"
    );
}

/// A callback request carrying a body is refused before the document is
/// looked at, whether its length is declared or it is chunked.
#[tokio::test]
async fn the_callback_refuses_a_request_body() {
    let state = test_state().await;
    for (name, value) in [("content-length", "2"), ("transfer-encoding", "chunked")] {
        let req = Request::get("/auth/callback?code=abc&state=v1.9e1f")
            .header(name, value)
            .body(Body::from("{}"))
            .unwrap();
        let resp = app(state.clone()).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{name}");
    }
    // The handler counts every document and every unavailable answer.
    let counted = state.metrics.rendered();
    assert!(
        !counted.contains("libid_bridge_callback_requests_total{"),
        "{counted}"
    );
}

/// One callback path; nothing else is routed.
#[tokio::test]
async fn the_bridge_serves_no_ccdp_document_and_no_alias() {
    for path in [
        "/ccdp/callback",
        "/ccdp/prover",
        "/ccdp/versions.json",
        "/auth/v1/callback",
        "/api/v1/ceremony/callback",
    ] {
        let resp = get_callback(path, &[]).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

/// A deployment whose Distribution has not answered serves everything else,
/// the record included, and says of the callback that it has no document and
/// why.
#[tokio::test]
async fn a_deployment_without_its_distribution_serves_everything_else() {
    let unreachable = common::unreachable_origin().await;
    let bridge = common::bridge(&["--ccdp-origin", &unreachable]);
    // The retrieval the refresher would perform, once, which records why it
    // produced nothing.
    common::retrieve_once(&bridge)
        .await
        .expect_err("an unreachable Distribution answers nothing");
    let state = bridge.state;

    for (path, expected) in [
        ("/health", StatusCode::OK),
        (routes::CONFIG_PATH, StatusCode::FORBIDDEN),
        ("/metrics", StatusCode::OK),
    ] {
        let resp = app(state.clone())
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), expected, "{path}");
    }

    // The record needs nothing from the Distribution.
    let resp = config_with(state.clone(), &[("origin", APP_ORIGIN)], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        body_of(resp).await["platforms"]["github"]["clientId"],
        common::CLIENT_ID
    );

    let resp = app(state.clone())
        .oneshot(
            Request::get(routes::CALLBACK_PATH)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp.headers()[axum::http::header::RETRY_AFTER], "5");
    let html = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!html.contains("<script"), "the page is inert: {html}");
    assert!(
        html.contains("ccdp/callback.html"),
        "it names what could not be retrieved: {html}"
    );
}

/// A Distribution that answers later is served from then on, and a retrieval
/// that fails after that leaves the document already served in place.
#[tokio::test]
async fn a_document_survives_a_distribution_that_stops_answering() {
    let distribution = Distribution::serving(common::Reply::artifact()).await;
    let bridge = common::bridge(&["--ccdp-origin", distribution.origin()]);

    assert!(common::retrieve_once(&bridge).await.unwrap());
    let served = callback_body(bridge.state.clone()).await;
    assert!(served.contains("<script"), "the document is served");

    distribution.now_serves(common::Reply {
        status: StatusCode::BAD_GATEWAY,
        ..common::Reply::artifact()
    });
    common::retrieve_once(&bridge)
        .await
        .expect_err("a 502 produces no document");
    assert_eq!(
        callback_body(bridge.state.clone()).await,
        served,
        "the document already served stays"
    );
}

/// What the deployment counted reaches the metrics route.
#[tokio::test]
async fn the_metrics_route_reports_what_happened() {
    let state = test_state().await;
    let _ = callback_body(state.clone()).await;

    let resp = app(state)
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    for line in [
        "libid_bridge_artifact_retrievals_total{outcome=\"published\"} 1",
        "libid_bridge_callback_requests_total{outcome=\"document\"} 1",
        "libid_bridge_callback_document_available 1",
    ] {
        assert!(text.contains(line), "{line} missing from:\n{text}");
    }
}

/// The body the callback route answers with.
async fn callback_body(state: Arc<AppState>) -> String {
    let resp = app(state)
        .oneshot(
            Request::get(routes::CALLBACK_PATH)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap()
}

/// A Distribution whose own policy would let arbitrary script run is refused:
/// those sources would otherwise become the ones this bridge serves its own
/// origin's document under.
#[tokio::test]
async fn a_distribution_policy_this_bridge_would_not_serve_under_is_refused() {
    for policy in [
        "default-src 'none'; script-src 'unsafe-inline'",
        "default-src 'none'; script-src https://cdn.example",
        "default-src 'none'; script-src 'nonce-abc'",
        "default-src 'none'",
    ] {
        let distribution = Distribution::serving(common::Reply {
            policy: Some(policy.to_owned()),
            ..common::Reply::artifact()
        })
        .await;
        let bridge = common::bridge(&["--ccdp-origin", distribution.origin()]);
        common::retrieve_once(&bridge).await.expect_err(policy);

        let resp = app(bridge.state)
            .oneshot(
                Request::get(routes::CALLBACK_PATH)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{policy}");
    }
}

/// A caller refused for something other than its origin can read the refusal;
/// one refused for its origin cannot tell that from a malformed request.
#[tokio::test]
async fn an_admitted_caller_can_read_why_it_was_refused() {
    let state = test_state().await;
    let allow = axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN;

    let queried = app(state.clone())
        .oneshot(
            Request::get(format!("{}?t=1", routes::CONFIG_PATH))
                .header("origin", APP_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(queried.status(), StatusCode::BAD_REQUEST);
    assert_eq!(queried.headers()[&allow], APP_ORIGIN);

    let unlisted = app(state)
        .oneshot(
            Request::get(routes::CONFIG_PATH)
                .header("origin", "https://evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unlisted.status(), StatusCode::FORBIDDEN);
    assert!(!unlisted.headers().contains_key(&allow));
}

/// A read and its preflight from an unlisted origin are refused alike.
#[tokio::test]
async fn config_and_its_preflight_refuse_an_unlisted_origin_alike() {
    let state = test_state().await;
    let mut messages = Vec::new();
    for method in ["GET", "OPTIONS"] {
        let req = Request::builder()
            .method(method)
            .uri(routes::CONFIG_PATH)
            .header("origin", "https://evil.example")
            .body(Body::empty())
            .unwrap();
        let resp = app(state.clone()).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{method}");
        messages.push(resp.into_body().collect().await.unwrap().to_bytes());
    }
    assert_eq!(messages[0], messages[1]);
}
