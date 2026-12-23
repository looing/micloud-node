//! Minimal MPL-2.0 library subset of https://github.com/jacek4yang/rust-xhttp
//! Revision 8de99be3ed1b9446a23763d1b6c36976177eb124. Only the protocol modules
//! below are included. The original application's sockets, TLS implementation,
//! dispatch and binaries are not linked. See LICENSE.
#[allow(clippy::chunks_exact_to_as_chunks)]
pub mod vless {
    pub mod encryption;
}
pub mod xhttp;
