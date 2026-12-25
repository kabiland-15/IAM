//! Sign-in, the SSO session, signing keys and token issuing.
//!
//! This is the part of the IAM that the Java edition took from Spring Authorization Server. Rust has no equivalent, so it is written
//! here, **narrowly**: Authorization Code with PKCE (S256 only) and refresh-token rotation, for first-party applications. Everything
//! cryptographic is a vetted crate (`ring` for the signing keys, `jsonwebtoken` for JWTs, `argon2`, `aes-gcm`, `sha2`, `subtle`); what is
//! written here is the protocol logic around them, covered by tests. What is not built is listed in the README.

pub mod authz;
pub mod keys;
pub mod login;
pub mod registry;
pub mod server;
pub mod session;
