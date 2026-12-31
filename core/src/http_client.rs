//! The HTTP client the core calls other servers with: add-ons and the identity provider.

use std::time::Duration;

use anyhow::Context;

use crate::tls;

/// A client that trusts the public web PKI, gives up after ten seconds and follows no redirect: the
/// core calls the server it was given the address of, not wherever that one sends it. A redirect
/// comes back as the answer.
pub fn http_client() -> anyhow::Result<reqwest::Client> {
    let tls = tls::client_config(tls::public_authorities())?;
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .context("building the HTTP client")
}
