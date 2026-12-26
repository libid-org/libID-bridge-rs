//! What the tests build a deployment from: a Distribution on loopback serving
//! the fixture artifact, and a configuration naming it. Compiled into each
//! integration test that declares the module.

use std::{
    collections::{
        BTreeMap,
        VecDeque,
    },
    env,
    fs,
    path::{
        Path,
        PathBuf,
    },
    process,
    sync::{
        atomic::{
            AtomicU64,
            Ordering,
        },
        Arc,
        LazyLock,
        Mutex,
        OnceLock,
    },
};

use axum::{
    body::Body,
    extract::State,
    response::{
        IntoResponse,
        Response,
    },
    routing::get,
    Router,
};
use base64::{
    engine::general_purpose::STANDARD,
    Engine as _,
};
use bytes::Bytes;
use futures_util::stream;
use hyper::{
    header,
    HeaderMap,
    StatusCode,
};

use libid_bridge_rs::{
    artifact::upstream::ARTIFACT_PATH,
    config,
    state::AppState,
    Bridge,
};
use serde::Deserialize;
use sha2::{
    Digest as _,
    Sha256,
};
use tokio::{
    net::TcpListener,
    runtime::{
        Builder,
        Runtime,
    },
    sync::oneshot,
};

/// The artifact a live Distribution serves.
///
/// `tests/fixtures/callback.html` is the libID testnet Distribution's own
/// bytes, taken on 2026-09-22 with:
///
/// ```text
/// curl -s https://testnet.ccdp.lib.id/ccdp/callback.html \
///     -o tests/fixtures/callback.html
/// ```
///
/// Refreshing it needs nothing else: [`artifact_hashes`] hashes the module
/// the file carries, so the fixture Distribution serves the policy that file
/// deserves, the way a Distribution's build does.
pub(crate) const ARTIFACT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/callback.html"
));

/// The runtime shared fixtures are served on. `#[tokio::test]` drops each
/// test's runtime, and every task on it, when the test returns; this one is
/// never dropped.
pub(crate) fn runtime() -> &'static Runtime {
    static RUNTIME: LazyLock<Runtime> = LazyLock::new(|| {
        Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("a runtime for the shared fixtures")
    });
    &RUNTIME
}

/// The script hashes the fixture artifact is served with: what a Distribution
/// computes over the code it ships, and what the bridge carries into the
/// policy it composes.
pub(crate) fn artifact_hashes() -> Vec<String> {
    const OPEN: &str = "<script type=\"module\">";
    let start = ARTIFACT.find(OPEN).expect("the fixture carries one module") + OPEN.len();
    let end = start + ARTIFACT[start..].find("</script>").expect("it closes");
    let digest = Sha256::digest(&ARTIFACT.as_bytes()[start..end]);
    vec![format!("'sha256-{}'", STANDARD.encode(digest))]
}

/// The `Content-Security-Policy` a Distribution serves the fixture artifact
/// under: hash-only, as the artifact contract requires.
pub(crate) fn artifact_policy() -> String {
    format!(
        "default-src 'none'; script-src {}; style-src 'unsafe-inline'",
        artifact_hashes().join(" ")
    )
}

/// What the fixture Distribution answers with next.
#[derive(Clone)]
pub(crate) struct Reply {
    /// The status line.
    pub status: StatusCode,
    /// The `Content-Type`.
    pub media: &'static str,
    /// The `ETag`, when it sends one.
    pub etag: Option<&'static str>,
    /// The body.
    pub body: String,
    /// A `Content-Encoding` to claim, for a Distribution that ignores what
    /// the request admitted.
    pub encoding: Option<&'static str>,
    /// Send the body with no `content-length`, as a chunked answer does.
    pub chunked: bool,
    /// The `Content-Security-Policy` it is served under, which names the
    /// hashes of the code it carries. `None` sends none.
    pub policy: Option<String>,
}

impl Reply {
    /// The artifact, as a healthy Distribution serves it.
    pub(crate) fn artifact() -> Reply {
        Reply {
            status: StatusCode::OK,
            media: "text/html; charset=utf-8",
            etag: Some("W/\"the-artifact\""),
            body: ARTIFACT.to_owned(),
            encoding: None,
            chunked: false,
            policy: Some(artifact_policy()),
        }
    }

    /// The same artifact under a new validator.
    pub(crate) fn replacement() -> Reply {
        Reply {
            etag: Some("W/\"the-replacement\""),
            ..Reply::artifact()
        }
    }
}

/// What the fixture has been told to say, and what it has been asked.
#[derive(Clone)]
struct Answers {
    /// Every request the fixture saw, in order.
    seen: Arc<Mutex<Vec<HeaderMap>>>,
    /// What it answers when nothing is queued.
    standing: Arc<Mutex<Reply>>,
    /// Answers for the next requests, ahead of the standing one.
    queued: Arc<Mutex<VecDeque<Reply>>>,
}

/// A Distribution, on loopback and in plaintext, served on [`runtime`].
pub(crate) struct Distribution {
    origin: String,
    answers: Answers,
}

impl Distribution {
    /// A Distribution answering with `reply`.
    pub(crate) async fn serving(reply: Reply) -> Distribution {
        let answers = Answers {
            seen: Arc::default(),
            standing: Arc::new(Mutex::new(reply)),
            queued: Arc::default(),
        };
        let router = Router::new()
            .route(ARTIFACT_PATH, get(answer))
            .with_state(answers.clone());
        let (bound, address) = oneshot::channel();
        runtime().spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let _ = bound.send(listener.local_addr().unwrap());
            let _ = axum::serve(listener, router).await;
        });
        let origin = format!("http://{}", address.await.unwrap());
        Distribution { origin, answers }
    }

    /// A Distribution serving the artifact.
    pub(crate) async fn healthy() -> Distribution {
        Distribution::serving(Reply::artifact()).await
    }

    /// Where it is, as a deployment's `--ccdp-origin`.
    pub(crate) fn origin(&self) -> &str {
        &self.origin
    }

    /// Answer every request from now on with this.
    pub(crate) fn now_serves(&self, reply: Reply) {
        *self.answers.standing.lock().unwrap() = reply;
    }

    /// Answer the next request with this, once.
    pub(crate) fn answers_next(&self, reply: Reply) {
        self.answers.queued.lock().unwrap().push_back(reply);
    }

    /// How many queued answers are still waiting to be given.
    pub(crate) fn still_queued(&self) -> usize {
        self.answers.queued.lock().unwrap().len()
    }

    /// Every request seen so far, in order.
    pub(crate) fn requests(&self) -> Vec<HeaderMap> {
        self.answers.seen.lock().unwrap().clone()
    }
}

async fn answer(State(answers): State<Answers>, headers: HeaderMap) -> Response {
    answers.seen.lock().unwrap().push(headers.clone());
    let reply = match answers.queued.lock().unwrap().pop_front() {
        Some(queued) => queued,
        None => answers.standing.lock().unwrap().clone(),
    };
    // Only a `200` revalidates into a `304`.
    let asked = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());
    if reply.status == StatusCode::OK && reply.etag.is_some() && asked == reply.etag {
        // With the policy of now: a `304` updates the headers it carries.
        let mut unchanged = StatusCode::NOT_MODIFIED.into_response();
        if let Some(policy) = &reply.policy {
            unchanged.headers_mut().insert(
                header::CONTENT_SECURITY_POLICY,
                policy.parse().expect("a header value"),
            );
        }
        return unchanged;
    }
    let mut response = Response::builder()
        .status(reply.status)
        .header(header::CONTENT_TYPE, reply.media);
    if let Some(etag) = reply.etag {
        response = response.header(header::ETAG, etag);
    }
    if let Some(encoding) = reply.encoding {
        response = response.header(header::CONTENT_ENCODING, encoding);
    }
    if let Some(policy) = &reply.policy {
        response = response.header(header::CONTENT_SECURITY_POLICY, policy);
    }
    let body = if reply.chunked {
        Body::from_stream(stream::iter([Ok::<_, String>(Bytes::from(reply.body))]))
    } else {
        Body::from(reply.body)
    };
    response.body(body).unwrap().into_response()
}

impl Distribution {
    /// One healthy Distribution, started once and shared by every test that
    /// builds a deployment.
    pub(crate) fn shared() -> &'static Distribution {
        static SHARED: OnceLock<Distribution> = OnceLock::new();
        SHARED.get_or_init(|| {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| runtime().block_on(Distribution::healthy()))
                    .join()
                    .expect("the shared Distribution starts")
            })
        })
    }
}

/// A file for the duration of a test, removed when the test lets go of it.
pub(crate) struct ScratchFile(PathBuf);

impl ScratchFile {
    /// `contents`, in a file of this process's own.
    pub(crate) fn holding(contents: &str) -> ScratchFile {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = env::temp_dir().join(format!(
            "libid-{}-{}.toml",
            process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&path, contents).expect("a scratch configuration file");
        ScratchFile(path)
    }

    /// Where it is.
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// The client id every fixture deployment enables GitHub with.
pub(crate) const CLIENT_ID: &str = "Iv1.0123456789abcdef";

/// The public client credential every fixture deployment publishes
/// for GitHub.
pub(crate) const CLIENT_CREDENTIAL: &str = "d3b07384d113edec49eaa6238ad5ff00c1f2e3a4";

/// The deployment a test starts from, with `args` replacing any default it
/// names.
///
/// It is written to a file and read back, as the binary reads one.
/// `--allowed-app-origins`, `--ccdp-origin` and `--platforms` are this
/// fixture's own spellings of the file's keys; the first is a comma-separated
/// list because a test reads more easily that way, and the last carries the
/// JSON records a `[[platforms]]` table parses into. The CCDP origin is the
/// shared Distribution's unless `args` names another.
pub(crate) fn config(args: &[&str]) -> config::Settings {
    let mut origins = "https://app.example".to_owned();
    let mut ccdp_origin = Distribution::shared().origin().to_owned();
    let mut platforms = format!(
        r#"[{{"id":"github","client_id":"{CLIENT_ID}","client_credential":"{CLIENT_CREDENTIAL}"}}]"#
    );
    for pair in args.chunks(2) {
        let [flag, value] = pair else {
            panic!("test flags come in pairs, got {pair:?}")
        };
        match *flag {
            "--allowed-app-origins" => origins = (*value).to_owned(),
            "--ccdp-origin" => ccdp_origin = (*value).to_owned(),
            "--platforms" => platforms = (*value).to_owned(),
            other => panic!("the fixture names no {other}"),
        }
    }

    let listed = origins
        .split(',')
        .map(|o| format!("{o:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    let file = ScratchFile::holding(&format!(
        "allowed_app_origins = [{listed}]\nccdp_origin = {ccdp_origin:?}\n"
    ));
    let mut settings = config::Settings::read(file.path()).expect("the fixture resolves");
    drop(file);
    // The records a `[[platforms]]` table would have produced. The file path
    // for them is covered by the configuration suite.
    settings.platforms =
        serde_json::from_str(&platforms).expect("the fixture's platform records");
    settings
}

/// An origin nothing answers on: a Distribution this deployment cannot reach.
pub(crate) async fn unreachable_origin() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    origin
}

/// A deployment started from [`config`], the way the binary starts one, with
/// nothing retrieved yet.
pub(crate) fn bridge(args: &[&str]) -> Bridge {
    Bridge::start(&config(args)).expect("a deployment the fixtures can serve")
}

/// A deployment whose refresher a test drives by hand.
pub(crate) trait Retrieves {
    /// One retrieval, as the refresher performs it: `Ok(true)` published a
    /// document, and an error left whatever is published in place.
    async fn retrieve_once(&self) -> Result<bool, String>;
}

impl Retrieves for Bridge {
    async fn retrieve_once(&self) -> Result<bool, String> {
        self.refresher.revalidate().await.map_err(|e| e.to_string())
    }
}

/// The public configuration as a caller reads it. A field it does not name is
/// refused, so nothing else travels.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Record {
    pub(crate) ccdp_origin: String,
    pub(crate) platforms: BTreeMap<String, Client>,
}

/// One platform's entry in it.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Client {
    pub(crate) client_id: String,
    pub(crate) client_credential: Option<String>,
}

impl Client {
    pub(crate) fn of(client_id: &str, client_credential: Option<&str>) -> Client {
        Client {
            client_id: client_id.to_owned(),
            client_credential: client_credential.map(str::to_owned),
        }
    }
}

/// The body of a refusal, which says why and nothing else.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Refusal {
    pub(crate) message: String,
}

/// The state of a deployment started from [`config`], with the artifact its
/// Distribution answered with already published.
pub(crate) async fn state(args: &[&str]) -> Arc<AppState> {
    let bridge = bridge(args);
    bridge
        .retrieve_once()
        .await
        .expect("the fixture Distribution answers the artifact");
    bridge.state
}
