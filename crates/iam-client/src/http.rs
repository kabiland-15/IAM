//! The one HTTP client, and reading a response without trusting its size.

use std::time::Duration;

use reqwest::redirect::Policy;

/// Builds the client for every call to the IAM service.
///
/// * No redirects are followed: a redirect could send the Basic credentials (or the token in an introspection call) to
///   another host.
/// * One overall timeout per call, connecting and reading the body together.
/// * No default headers and no cookie store, so nothing is sent that a call did not ask for.
pub(crate) fn build(
    request_timeout: Duration,
    connect_timeout: Duration,
) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(request_timeout)
        .connect_timeout(connect_timeout)
        .user_agent(concat!("iam-client/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("The HTTP client could not be built: {e}"))
}

/// Reads at most `max` bytes of the body. A longer one is an error, not a truncation.
pub(crate) async fn read_limited(
    mut response: reqwest::Response,
    max: usize,
) -> Result<Vec<u8>, String> {
    if response.content_length().is_some_and(|n| n > max as u64) {
        return Err(format!("the reply is larger than {max} bytes"));
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > max {
                    return Err(format!("the reply is larger than {max} bytes"));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(body),
            Err(e) => return Err(format!("reading the reply failed: {}", e.without_url())),
        }
    }
}
