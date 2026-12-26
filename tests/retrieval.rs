//! Retrieving the callback artifact, and the refresher that keeps it current.

#[expect(dead_code, reason = "each suite uses its part of the module")]
mod common;

mod upstream {
    use std::{
        sync::Arc,
        time::Duration,
    };

    use hyper::{
        header,
        StatusCode,
    };
    use libid_bridge_rs::{
        artifact::{
            policy::{
                ArtifactError,
                MARKER,
                MAX_ARTIFACT_BYTES,
            },
            upstream::*,
            Published,
        },
        config::Settings,
        origin::{
            Admitted,
            Origin,
        },
        Bridge,
    };
    use tokio::{
        net::TcpListener,
        runtime::Runtime,
    };
    use tokio_rustls::{
        rustls::{
            pki_types::PrivateKeyDer,
            ServerConfig,
        },
        TlsAcceptor,
    };

    use crate::common::{
        self,
        Distribution,
        Reply,
        ARTIFACT,
    };

    fn origin(spelling: &str) -> Origin {
        Origin::parse("T", spelling).expect("an origin the tests dial")
    }

    /// An `https` origin that presents a certificate nothing trusts.
    async fn untrusted_tls_origin() -> String {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("a self-signed certificate");
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into()),
            )
            .expect("a server configuration");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(socket).await;
                });
            }
        });
        format!("https://localhost:{port}")
    }

    /// Retrieve, and answer with the refusal.
    async fn refused(upstream: Upstream, unless: &str) -> FetchError {
        match upstream.retrieve(&origins(), None).await {
            Err(refusal) => refusal,
            Ok(_) => panic!("{unless}"),
        }
    }

    /// The origins a deployment admits.
    fn origins() -> Vec<Admitted> {
        vec![Admitted::Exact(origin("https://app.example"))]
    }

    /// A healthy Distribution, a deployment pointed at it, and what that
    /// deployment published.
    async fn deployed() -> (Distribution, Bridge, Arc<Published>) {
        let distribution = Distribution::healthy().await;
        let bridge = distribution.bridge().await;
        let before = bridge.published();
        (distribution, bridge, before)
    }

    /// A deployment pointed at this test's own Distribution.
    fn config(ccdp_origin: &str) -> Settings {
        common::config(&["--ccdp-origin", ccdp_origin])
    }

    impl Distribution {
        /// This Distribution as a deployment retrieves from it.
        fn upstream(&self) -> Upstream {
            Upstream::new(&origin(self.origin())).expect("a URL the tests dial")
        }

        /// A deployment pointed at this Distribution, started the way the
        /// binary starts one and given the one retrieval its refresher would
        /// make first.
        async fn bridge(&self) -> Bridge {
            let bridge = Bridge::start(&config(self.origin())).unwrap();
            bridge
                .refresher
                .revalidate()
                .await
                .expect("the fixture Distribution answers the artifact");
            bridge
        }
    }

    trait Serving {
        /// What a deployment is serving. It has published one by the time any
        /// of these tests looks.
        fn published(&self) -> Arc<Published>;

        /// The document of it, as text.
        fn served(&self) -> String;
    }

    impl Serving for Bridge {
        fn published(&self) -> Arc<Published> {
            self.state
                .callback
                .borrow()
                .clone()
                .expect("a document is published")
        }

        fn served(&self) -> String {
            String::from_utf8(self.published().document.body.to_vec()).unwrap()
        }
    }

    /// A deployment serves the artifact its Distribution built.
    #[tokio::test]
    async fn a_retrieved_artifact_is_what_gets_served() {
        let distribution = Distribution::healthy().await;
        let bridge = distribution.bridge().await;

        let published = bridge.published();
        assert_eq!(published.etag.as_deref(), Some("W/\"the-artifact\""));
        // Composed: the deployment's data is in the document, the marker gone.
        assert!(bridge.served().contains("https://app.example"));
        assert!(!bridge.served().contains(MARKER));
        // And the policy names the hash of what is being served.
        assert!(published
            .document
            .csp
            .to_str()
            .unwrap()
            .contains("'sha256-"));
    }

    /// A deployment whose Distribution answers nothing it can serve starts
    /// anyway, publishes no document, and records why, naming the URL.
    #[tokio::test]
    async fn a_deployment_that_cannot_retrieve_starts_and_says_why() {
        let distribution = Distribution::serving(Reply {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            ..Reply::artifact()
        })
        .await;
        let bridge = Bridge::start(&config(distribution.origin()))
            .expect("a deployment starts without its Distribution");
        bridge
            .refresher
            .revalidate()
            .await
            .expect_err("a 500 produces no document");

        assert!(bridge.state.callback.borrow().is_none());
        let why = bridge.state.failure.borrow().clone().expect("a reason");
        assert!(why.contains(distribution.origin()), "{why}");
        assert!(why.contains(ARTIFACT_PATH), "{why}");
    }

    /// A Distribution that has nothing new says so, and nothing is republished.
    #[tokio::test]
    async fn an_unchanged_artifact_leaves_the_published_document_alone() {
        // The Distribution answers the revalidation, so it lives to the end.
        let (_distribution, bridge, before) = deployed().await;

        let replaced = bridge.refresher.revalidate().await.unwrap();
        assert!(!replaced, "a 304 replaces nothing");
        // The same value, not an equal one: nothing was composed again.
        assert!(Arc::ptr_eq(&before, &bridge.published()));
    }

    /// The artifact as before, under a policy naming other hashes.
    fn under_another_policy(etag: Option<&'static str>) -> Reply {
        Reply {
            etag,
            policy: Some(format!("script-src {OTHER_HASH}")),
            ..Reply::artifact()
        }
    }

    /// A hash source the fixture artifact does not arrive with.
    const OTHER_HASH: &str = "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='";

    trait Replacement {
        /// What is served has the body it had `before`, under a policy naming
        /// the new hash.
        fn assert_only_the_policy_changed(&self, before: &Published);
    }

    impl Replacement for Published {
        fn assert_only_the_policy_changed(&self, before: &Published) {
            assert_eq!(self.document.body, before.document.body);
            let policy = self.document.csp.to_str().unwrap();
            assert!(
                policy.contains(&format!("script-src {OTHER_HASH};")),
                "{policy}"
            );
        }
    }

    /// A `304` that carries another policy replaces the policy of the
    /// document in hand.
    #[tokio::test]
    async fn a_304_with_another_policy_replaces_the_policy() {
        let (distribution, bridge, before) = deployed().await;
        distribution.now_serves(under_another_policy(Reply::artifact().etag));

        assert!(bridge.refresher.revalidate().await.unwrap());

        let after = bridge.published();
        after.assert_only_the_policy_changed(&before);
        assert_eq!(after.etag, before.etag);
    }

    /// The same document in a `200` under another policy is a replacement.
    #[tokio::test]
    async fn the_same_document_under_another_policy_is_republished() {
        let distribution = Distribution::serving(Reply {
            etag: None,
            ..Reply::artifact()
        })
        .await;
        let bridge = distribution.bridge().await;
        let before = bridge.published();
        distribution.now_serves(under_another_policy(None));

        assert!(bridge.refresher.revalidate().await.unwrap());

        bridge.published().assert_only_the_policy_changed(&before);
    }

    /// A `304` need not repeat the policy; without one nothing is replaced.
    #[tokio::test]
    async fn a_304_without_a_policy_leaves_the_published_document_alone() {
        let (distribution, bridge, before) = deployed().await;
        distribution.now_serves(Reply {
            policy: None,
            ..Reply::artifact()
        });

        assert!(!bridge.refresher.revalidate().await.unwrap());
        assert!(Arc::ptr_eq(&before, &bridge.published()));
    }

    /// The policy of a `304` is held to the rule of a `200`: hashes alone.
    #[tokio::test]
    async fn a_304_whose_policy_is_not_hash_only_is_refused() {
        let (distribution, bridge, before) = deployed().await;
        distribution.now_serves(Reply {
            policy: Some("script-src 'unsafe-inline'".to_owned()),
            ..Reply::artifact()
        });

        let refusal = bridge
            .refresher
            .revalidate()
            .await
            .expect_err("a policy that is not hash-only");
        assert!(matches!(refusal, FetchError::Artifact(_)), "{refusal}");
        assert!(Arc::ptr_eq(&before, &bridge.published()));
    }

    /// A failed refresh retains the last valid result and its validator.
    #[tokio::test]
    async fn an_artifact_that_will_not_scan_retains_the_last_valid_one() {
        let (distribution, bridge, before) = deployed().await;

        distribution.now_serves(Reply {
            etag: Some("W/\"the-replacement\""),
            body: "<!doctype html><body><p>not an artifact".to_owned(),
            ..Reply::artifact()
        });
        let refusal = bridge
            .refresher
            .revalidate()
            .await
            .expect_err("an artifact with no slot is not serveable");
        assert!(matches!(refusal, FetchError::Artifact(_)), "{refusal}");

        assert!(Arc::ptr_eq(&before, &bridge.published()));
        assert_eq!(
            bridge.published().etag.as_deref(),
            Some("W/\"the-artifact\"")
        );
    }

    /// The publish itself: a Distribution with something new produces a new
    /// document, a new policy and a new validator, all at once.
    #[tokio::test]
    async fn a_new_artifact_replaces_the_published_one_whole() {
        let (distribution, bridge, before) = deployed().await;
        distribution.now_serves(Reply::replacement());

        assert!(bridge.refresher.revalidate().await.unwrap());

        let after = bridge.published();
        assert!(!Arc::ptr_eq(&before, &after));
        assert_eq!(after.etag.as_deref(), Some("W/\"the-replacement\""));
        // One value replaced: the policy names the hashes of the document served.
        assert_eq!(
            after.document.csp, before.document.csp,
            "the same bundle hashes the same, whatever validator carried it"
        );
        assert!(String::from_utf8(after.document.body.to_vec())
            .unwrap()
            .contains("https://app.example"));
    }

    /// A schedule fast enough to assert on, in real time.
    const BRISK: Schedule = Schedule {
        interval: Duration::from_millis(10),
        floor: Duration::from_millis(10),
    };

    /// A refresh that fails, one that finds nothing new, and one that
    /// replaces: the first two leave the served document as it is, and the
    /// loop reaches the third.
    #[tokio::test]
    async fn the_loop_survives_a_failed_refresh_and_replaces_on_a_later_one() {
        let (distribution, bridge, before) = deployed().await;
        let Bridge {
            state, refresher, ..
        } = bridge;

        // Answered in order, then the standing replacement.
        distribution.answers_next(Reply {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            ..Reply::artifact()
        });
        distribution.answers_next(Reply::artifact());
        distribution.now_serves(Reply::replacement());

        let mut published = state.callback.clone();
        // The channel starts empty, so the first document is itself a change:
        // mark it seen, and what follows is the replacement.
        published.borrow_and_update();
        let loop_task = tokio::spawn(refresher.run(BRISK));
        // Resolves on the first send, so nothing before it published.
        published.changed().await.expect("the loop publishes");
        // Stopped, though nothing below depends on how promptly it stops.
        loop_task.abort();

        let after = published
            .borrow_and_update()
            .clone()
            .expect("the loop published a document");
        assert!(!Arc::ptr_eq(&before, &after));
        assert_eq!(after.etag.as_deref(), Some("W/\"the-replacement\""));
        // Both queued answers were given before the replacement was reached.
        assert_eq!(distribution.still_queued(), 0);
        assert!(distribution.requests().len() >= 4);
    }

    /// A Distribution that sends no validator answers every refresh with the
    /// document itself; the same bytes are not a replacement, so nothing is
    /// published and the served value is the one startup published.
    #[tokio::test]
    async fn the_same_document_under_no_validator_is_not_republished() {
        let distribution = Distribution::healthy().await;
        distribution.now_serves(Reply {
            etag: None,
            ..Reply::artifact()
        });
        let bridge = distribution.bridge().await;
        let before = bridge.published();
        assert_eq!(before.etag, None, "the Distribution sent no validator");

        for _ in 0..3 {
            assert!(
                !bridge
                    .refresher
                    .revalidate()
                    .await
                    .expect("a refresh that reaches the Distribution"),
                "the same document is not a replacement"
            );
        }
        assert!(Arc::ptr_eq(&before, &bridge.published()));

        // A document that did change is published, validator or not.
        distribution.now_serves(Reply {
            etag: None,
            // Outside the modules, so the hashes its policy names still hold.
            body: ARTIFACT.replace("<title>libID", "<title>libID "),
            ..Reply::artifact()
        });
        assert!(bridge
            .refresher
            .revalidate()
            .await
            .expect("a refresh that reaches the Distribution"));
        assert!(!Arc::ptr_eq(&before, &bridge.published()));
    }

    /// An artifact served without a hash-only `script-src` is refused: the
    /// hashes of the code it carries are what the composed policy names, and
    /// this bridge computes none of its own.
    #[tokio::test]
    async fn an_artifact_whose_policy_is_not_hash_only_is_refused() {
        let distribution = Distribution::healthy().await;
        let bridge = distribution.bridge().await;

        for policy in [
            None,
            Some("default-src 'none'".to_owned()),
            Some("script-src 'unsafe-inline'".to_owned()),
            Some("script-src https://cdn.example".to_owned()),
        ] {
            distribution.now_serves(Reply {
                etag: Some("W/\"the-replacement\""),
                policy,
                ..Reply::artifact()
            });
            let refusal = bridge
                .refresher
                .revalidate()
                .await
                .expect_err("an artifact this bridge cannot write a policy for");
            assert!(
                matches!(
                    refusal,
                    FetchError::Artifact(ArtifactError::UpstreamPolicy(_))
                ),
                "{refusal}"
            );
        }

        // What the deployment published at startup is still what it serves.
        assert_eq!(
            bridge.published().etag.as_deref(),
            Some("W/\"the-artifact\"")
        );
    }

    /// A `3xx` is refused, not followed.
    #[tokio::test]
    async fn a_redirect_is_refused_rather_than_followed() {
        let distribution = Distribution::healthy().await;
        let bridge = distribution.bridge().await;
        distribution.now_serves(Reply {
            status: StatusCode::FOUND,
            etag: None,
            ..Reply::artifact()
        });

        let refusal = bridge
            .refresher
            .revalidate()
            .await
            .expect_err("a redirect is not an artifact");
        assert!(
            matches!(refusal, FetchError::Redirect(StatusCode::FOUND)),
            "{refusal}"
        );
        // One request, so nothing was followed.
        assert_eq!(distribution.requests().len(), 2);
    }

    /// A body over the bound is refused, with or without a `content-length`.
    #[tokio::test]
    async fn a_body_over_the_bound_is_refused() {
        let oversize = "x".repeat(MAX_ARTIFACT_BYTES + 1);
        for chunked in [false, true] {
            let distribution = Distribution::serving(Reply {
                etag: None,
                body: oversize.clone(),
                chunked,
                ..Reply::artifact()
            })
            .await;
            let refusal = refused(
                distribution.upstream(),
                &format!("chunked={chunked}: an oversize body is refused"),
            )
            .await;
            assert!(
                matches!(refusal, FetchError::TooLarge),
                "chunked={chunked}: {refusal}"
            );
        }
    }

    /// A response that is not `text/html` is refused before scanning.
    #[tokio::test]
    async fn an_answer_that_is_not_html_is_refused() {
        for media in [
            "application/json",
            "text/plain",
            "text/htmlx",
            "text/html-fragment",
            "",
        ] {
            let distribution = Distribution::serving(Reply {
                media,
                etag: None,
                body: "{}".to_owned(),
                ..Reply::artifact()
            })
            .await;
            let refusal =
                refused(distribution.upstream(), "this is not the artifact").await;
            assert!(
                matches!(refusal, FetchError::Media(_)),
                "{media:?}: {refusal}"
            );
        }
    }

    /// Every spelling of `text/html` is admitted: the type is
    /// case-insensitive, and parameters begin after optional whitespace and a
    /// `;`.
    #[test]
    fn every_spelling_of_text_html_is_the_artifact() {
        for media in [
            "text/html",
            "text/html; charset=utf-8",
            "text/html;charset=utf-8",
            "TEXT/HTML",
            "Text/HTML; charset=UTF-8",
            "  text/html",
            "text/html ",
        ] {
            assert!(is_html(media), "{media:?} names the artifact");
        }
        for media in ["text/htmlx", "text/html-fragment", "application/json", ""] {
            assert!(!is_html(media), "{media:?} does not name the artifact");
        }
    }

    /// The request carries nothing a deployment did not configure.
    #[tokio::test]
    async fn the_request_carries_nothing_a_deployment_did_not_configure() {
        let distribution = Distribution::healthy().await;
        let bridge = distribution.bridge().await;
        bridge.refresher.revalidate().await.unwrap();

        let requests = distribution.requests();
        let [first, second] = &requests[..] else {
            panic!(
                "the first retrieval and one revalidation, got {}",
                requests.len()
            )
        };
        for request in [first, second] {
            for absent in [
                header::COOKIE,
                header::AUTHORIZATION,
                header::REFERER,
                header::ORIGIN,
            ] {
                assert!(request.get(&absent).is_none(), "{absent} was sent");
            }
            assert_eq!(
                request.get(header::ACCEPT_ENCODING).unwrap(),
                "identity",
                "the artifact must arrive as the bytes that get hashed"
            );
        }
        // The first retrieval is unconditional; the second carries the
        // validator the first was published with.
        assert!(first.get(header::IF_NONE_MATCH).is_none());
        assert_eq!(
            second.get(header::IF_NONE_MATCH).unwrap(),
            "W/\"the-artifact\""
        );
    }

    /// A Distribution outlives the runtime that started it: the shared one is
    /// started by whichever test reaches it first, and that test's runtime is
    /// dropped when the test returns.
    #[test]
    fn a_distribution_outlives_the_runtime_that_started_it() {
        let runtime = || Runtime::new().unwrap();
        let distribution = runtime().block_on(Distribution::healthy());
        let published =
            runtime().block_on(distribution.upstream().retrieve(&origins(), None));
        assert!(published.unwrap().is_some());
    }
    /// A peer presenting a certificate the compiled-in anchors do not carry is
    /// refused, and the refusal names the certificate.
    #[tokio::test]
    async fn an_untrusted_certificate_is_refused_as_a_certificate() {
        let untrusted = untrusted_tls_origin().await;
        let refusal = refused(
            Upstream::new(&origin(&untrusted)).expect("a URL the tests dial"),
            "an untrusted peer is not a Distribution",
        )
        .await;
        let detail = format!("{refusal}");
        assert!(
            detail.contains("certificate") && detail.contains("UnknownIssuer"),
            "the refusal must name the certificate, and this one says: {detail}"
        );
    }

    /// An encoded body is refused: the request admitted `identity` alone.
    #[tokio::test]
    async fn a_body_that_arrives_encoded_is_refused() {
        let distribution = Distribution::serving(Reply {
            etag: None,
            encoding: Some("br"),
            ..Reply::artifact()
        })
        .await;
        let refusal = refused(
            distribution.upstream(),
            "an encoded body is not the artifact this bridge would hash",
        )
        .await;
        assert!(matches!(refusal, FetchError::Encoded(_)), "{refusal}");
    }

    /// A `304` to a request that carried no validator is refused, and a
    /// deployment cannot start on it.
    #[tokio::test]
    async fn a_304_to_a_request_that_asked_nothing_is_refused() {
        let distribution = Distribution::serving(Reply {
            status: StatusCode::NOT_MODIFIED,
            etag: None,
            ..Reply::artifact()
        })
        .await;
        let refusal = refused(
            distribution.upstream(),
            "an unasked 304 leaves nothing to serve",
        )
        .await;
        assert!(
            matches!(refusal, FetchError::UnaskedNotModified),
            "{refusal}"
        );
        let bridge = Bridge::start(&config(distribution.origin())).unwrap();
        assert!(bridge.refresher.revalidate().await.is_err());
        assert!(bridge.state.callback.borrow().is_none());
    }

    /// `Host` carries the port only when it is not the scheme's default.
    /// The client writes it from the URL, so it is read off a request a
    /// Distribution actually received.
    #[tokio::test]
    async fn the_host_header_omits_a_default_port() {
        let distribution = Distribution::healthy().await;
        let _ = distribution.bridge().await;
        let host = distribution.requests()[0][header::HOST]
            .to_str()
            .unwrap()
            .to_owned();
        let port = distribution
            .origin()
            .rsplit_once(':')
            .expect("a loopback origin carries its port")
            .1;
        assert_eq!(host, format!("127.0.0.1:{port}"));
        assert_eq!(
            Upstream::new(&origin("https://lib.id:443"))
                .expect("a URL the tests dial")
                .url(),
            format!("https://lib.id{ARTIFACT_PATH}"),
            "a default port is not part of the URL the client dials"
        );
    }
}
