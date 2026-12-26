//! The callback document this bridge serves: the CCDP Distribution's artifact
//! with one unversioned list in place of its one marker, under a
//! Content-Security-Policy composed here around the script hashes the artifact
//! arrived with.
//!
//! The document is not parsed. The marker is substituted for, the hashes are
//! carried, and the policy admits those hashes and no other script source, so
//! what the Distribution ships is what the Distribution is answerable for.

pub mod policy;
pub mod upstream;

use std::fmt::{
    self,
    Write as _,
};

use axum::http::HeaderValue;
use bytes::Bytes;
use serde::Serialize;

use policy::ArtifactError;

use crate::origin::{
    Admitted,
    Origin,
};

/// What the deployment contributes to the document.
pub struct DeploymentInputs<'a> {
    /// The CCDP Distribution this bridge selects: the inserted list's second
    /// position.
    pub ccdp_origin: &'a Origin,
    /// The effective admission set, which the Callback authenticates an
    /// application against. It contains the CCDP origin, literally.
    pub allowed_origins: &'a [Admitted],
}

/// The finished document: the exact bytes, and the policy they are served
/// under.
#[derive(PartialEq, Eq)]
pub struct CallbackDocument {
    /// The document, composed once.
    pub body: Bytes,
    /// Its `Content-Security-Policy`, naming the script hashes the artifact
    /// arrived with.
    pub csp: HeaderValue,
}

impl CallbackDocument {
    /// Configure one artifact and compose the response it is served as: the
    /// one constructor, where the deployment's data goes in and the policy is
    /// written.
    ///
    /// `hashes` are the script sources the artifact's own policy named, and
    /// become the only script sources the composed policy admits. The marker
    /// occurs once and is replaced by escaped data, so no byte those hashes
    /// cover moves and nothing inserted can be read as markup.
    pub fn compose(
        html: &str,
        hashes: &[String],
        inputs: &DeploymentInputs<'_>,
    ) -> Result<CallbackDocument, ArtifactError> {
        let markers = html.matches(policy::MARKER).count();
        if markers != 1 {
            return Err(ArtifactError::Markers(markers));
        }

        // One unversioned list: `[allowedOrigins, ccdpOrigin]`, written in
        // place of the marker. The encoder emits no `<`, `>` or `&`, so the
        // inserted bytes can neither end the element that holds them nor open
        // one of their own.
        let record = Island((inputs.allowed_origins, inputs.ccdp_origin));
        let body = html.replace(policy::MARKER, &record.to_string());

        Ok(CallbackDocument {
            body: Bytes::from(body),
            csp: policy_header(hashes)?,
        })
    }

    /// The same body under the policy that names `hashes`.
    pub fn under(&self, hashes: &[String]) -> Result<CallbackDocument, ArtifactError> {
        Ok(CallbackDocument {
            body: self.body.clone(),
            csp: policy_header(hashes)?,
        })
    }
}

/// A composed document and the validator it was retrieved under.
///
/// One value, published as one unit, and that is the point: the ETag advances
/// only where a document does. A `200` whose body this bridge refuses publishes
/// nothing, so the next revalidation cannot send `If-None-Match` for a document
/// that was never served -- which would turn one bad artifact into a permanent
/// `304` for a document nobody has.
///
/// Two are equal when nothing a visitor or the next revalidation gets differs.
#[derive(PartialEq, Eq)]
pub struct Published {
    /// The document, and the policy it is served under.
    pub document: CallbackDocument,
    /// The `ETag` the document arrived with, sent back as `If-None-Match`.
    pub etag: Option<String>,
}

/// The response policy of `hashes`, as the header value it is served in.
fn policy_header(hashes: &[String]) -> Result<HeaderValue, ArtifactError> {
    let csp = policy(hashes);
    HeaderValue::from_str(&csp)
        .map_err(|e| ArtifactError::Policy(format!("{csp:?}: {e}")))
}

/// The response policy: the same directives for every deployment, with the
/// script hashes the artifact arrived with as its only script sources.
pub fn policy(hashes: &[String]) -> String {
    [
        "default-src 'none'".to_owned(),
        "object-src 'none'".to_owned(),
        "base-uri 'none'".to_owned(),
        "form-action 'none'".to_owned(),
        "frame-ancestors 'none'".to_owned(),
        // Hashes only; the artifact bundles its dependencies.
        format!("script-src {}", hashes.join(" ")),
        // The artifact's own inline styles.
        "style-src 'unsafe-inline'".to_owned(),
        // Callback navigates its window to the Distribution and frames nothing.
        "frame-src 'none'".to_owned(),
        "connect-src 'none'".to_owned(),
    ]
    .join("; ")
}

/// Data shown as a JSON island, escaped so it cannot end the script element
/// that carries it: `<`, `>`, `&`, the line separators and every non-ASCII
/// character leave as `\uXXXX` escapes, so the inserted data is ASCII.
pub struct Island<T>(pub T);

impl<T: Serialize> fmt::Display for Island<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rendered = serde_json::to_string(&self.0).map_err(|_| fmt::Error)?;
        for c in rendered.chars() {
            match c {
                '<' | '>' | '&' => write!(f, "\\u{:04x}", c as u32)?,
                c if c.is_ascii() => f.write_char(c)?,
                c => {
                    for unit in c.encode_utf16(&mut [0; 2]) {
                        write!(f, "\\u{unit:04x}")?;
                    }
                }
            }
        }
        Ok(())
    }
}
