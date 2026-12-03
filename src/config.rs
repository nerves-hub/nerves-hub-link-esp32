//! Connection configuration.

use std::ffi::{CStr, CString};
use std::fmt;

use crate::error::Error;
use crate::extensions::Enabled;
use crate::shared_secret::SharedSecret;
use crate::message::{Serializer, DEVICE_API_VERSION};
use crate::tls_session::TlsSession;

/// How the device proves who it is.
///
/// Either of NervesHub's schemes: a client certificate handed to mbedTLS, or
/// an HMAC shared secret sent as headers on the websocket upgrade (see
/// [`crate::shared_secret`]).
///
/// # Why `&'static CStr`
///
/// ESP-IDF's TLS configuration takes `X509<'static>`, and mbedTLS wants PEM as
/// a NUL-terminated C string. Rather than leak on every reconnect, the bytes
/// are converted and leaked by [`Credentials::client_certificate`], once per
/// call, and a clone shares them. A device's identity lives as long as the
/// program does, so a one-time leak is an honest representation of that — the
/// alternative is a self-referential `Config`.
///
/// `Debug` prints neither the private key nor the shared secret.
#[derive(Clone)]
pub enum Credentials {
    ClientCertificate {
        certificate: &'static CStr,
        private_key: &'static CStr,
    },
    /// An HMAC shared secret, issued per product or per device.
    ///
    /// Unlike a certificate, a shared secret says nothing about which device is
    /// presenting it, so the identifier is carried alongside. NervesHub will
    /// register an unknown identifier on first connection.
    SharedSecret {
        identifier: String,
        secret: SharedSecret,
    },
}

// By hand, so that a `{:?}` of a `Config` -- in a log line, which the logging
// extension then sends on, or in a panic message -- says which credentials
// these are without carrying them.
impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Credentials::ClientCertificate { certificate, .. } => f
                .debug_struct("ClientCertificate")
                .field("certificate_bytes", &certificate.to_bytes().len())
                .field("private_key", &"<redacted>")
                .finish(),
            Credentials::SharedSecret { identifier, secret } => f
                .debug_struct("SharedSecret")
                .field("identifier", identifier)
                .field("secret", secret)
                .finish(),
        }
    }
}

impl Credentials {
    /// Authenticate with a shared secret rather than a certificate.
    pub fn shared_secret(
        identifier: impl Into<String>,
        key: impl Into<String>,
        secret: impl Into<String>,
    ) -> Self {
        Credentials::SharedSecret {
            identifier: identifier.into(),
            secret: SharedSecret::new(key, secret),
        }
    }

    /// Take PEM bytes and prepare them for mbedTLS.
    ///
    /// A trailing NUL is appended if absent: mbedTLS reads PEM as a C string,
    /// and an unterminated blob parses as a truncated certificate, which
    /// surfaces much later as an opaque handshake failure.
    ///
    /// The PEM is leaked, for as long as the program runs (see
    /// [`Credentials`]), so call this once and clone what it returns, which
    /// leaks nothing more. An application that made fresh credentials for each
    /// session would lose a certificate and key's worth of heap each time.
    /// `identity::load` reads the device's once and hands back clones after.
    pub fn client_certificate(certificate: Vec<u8>, private_key: Vec<u8>) -> Result<Self, Error> {
        Ok(Credentials::ClientCertificate {
            certificate: leak_pem(certificate, "certificate")?,
            private_key: leak_pem(private_key, "private key")?,
        })
    }
}

fn leak_pem(mut bytes: Vec<u8>, what: &str) -> Result<&'static CStr, Error> {
    if bytes.is_empty() {
        return Err(Error::Identity(format!("{what} is empty")));
    }

    // Trailing NULs are stripped so a blob that already has one does not end up
    // with two, which CString rejects as an interior NUL.
    while bytes.last() == Some(&0) {
        bytes.pop();
    }

    let cstring =
        CString::new(bytes).map_err(|_| Error::Identity(format!("{what} contains a NUL byte")))?;

    Ok(Box::leak(cstring.into_boxed_c_str()))
}

/// The TLS versions a connection may use.
///
/// TLS 1.3 has to be built in, with `CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=y`, and
/// ESP-IDF only allows that with `CONFIG_MBEDTLS_SSL_KEEP_PEER_CERTIFICATE=y`.
/// See the README's "TLS 1.3" for what that costs a saved TLS 1.2 session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsVersion {
    /// Whatever the build has, at the highest version the server agrees to.
    /// With TLS 1.3 built in, that is 1.3 from a server that speaks it.
    #[default]
    Any,
    /// TLS 1.2 only.
    Tls12,
    /// TLS 1.3 only. A build without it refuses to connect, where esp-tls
    /// would quietly carry on with 1.2.
    Tls13,
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Host only — no scheme, no path. e.g. `devices.nerves-hub.org`.
    pub host: String,
    pub port: u16,
    pub credentials: Credentials,
    /// PEM root used to verify the server. `None` uses the IDF bundle.
    pub server_ca: Option<&'static CStr>,
    /// Whether to connect over TLS. True unless deliberately turned off.
    ///
    /// Plain `ws://` sends the shared-secret headers in clear and lets anything
    /// on the path impersonate the server, so it is for a bench on a trusted
    /// network and nothing else.
    pub use_tls: bool,
    /// Reported on join; NervesHub gates features on it.
    pub device_api_version: String,
    /// Phoenix heartbeat interval. Must stay under the server's socket timeout
    /// (three minutes on NervesHub).
    ///
    /// It is also how a dead connection is noticed: a heartbeat still
    /// unanswered when the next is due ends the session, so one can go
    /// unnoticed for up to two intervals.
    pub heartbeat_interval_secs: u64,
    /// How long a connection has to come up: DNS, TCP, the TLS handshake and
    /// the websocket upgrade, end to end. Past it the attempt is abandoned as
    /// a transport error.
    ///
    /// Ten seconds is plenty on WiFi. It isn't over LTE-M: from an ESP32-S3,
    /// the TLS handshake alone has been measured at 5.5 s and at 11.5 s on
    /// consecutive boots, the difference all network. Cellular devices want
    /// something like 30.
    pub connect_timeout_secs: u64,
    /// Reconnect backoff, in seconds, walked in order then repeating the last.
    pub reconnect_backoff_secs: Vec<u64>,
    /// Report download progress every N percent.
    pub progress_step_percent: u8,
    /// Which extensions to offer. None by default — an extension sends data an
    /// operator may not expect a device to send, so it is asked for explicitly.
    pub extensions: Enabled,
    /// Which TLS versions a connection may use. [`TlsVersion::Any`] unless
    /// asked: the build decides what there is (ESP-IDF leaves TLS 1.3 out
    /// unless it is turned on), and the server picks the highest both have.
    pub tls_version: TlsVersion,
    /// The TLS session the next connection offers to resume, and where each
    /// handshake leaves the one after it. Empty to start with, which still
    /// resumes across reconnects within a boot; a device that sleeps restores
    /// it from RTC memory. See [`TlsSession`].
    pub tls_session: TlsSession,
    /// How messages are written on the socket. JSON unless asked otherwise;
    /// msgpack is smaller and needs a NervesHub from July 2026 or later. See
    /// [`Serializer`].
    pub serializer: Serializer,
}

impl Config {
    pub fn new(host: impl Into<String>, credentials: Credentials) -> Self {
        Self {
            host: host.into(),
            port: 443,
            credentials,
            server_ca: None,
            device_api_version: DEVICE_API_VERSION.to_string(),
            use_tls: true,
            heartbeat_interval_secs: 30,
            connect_timeout_secs: 10,
            reconnect_backoff_secs: vec![1, 2, 5, 10, 30, 60],
            progress_step_percent: 5,
            extensions: Enabled::none(),
            tls_version: TlsVersion::Any,
            tls_session: TlsSession::new(),
            serializer: Serializer::Json,
        }
    }

    /// The socket URL, including the `vsn` that selects the serializer.
    pub fn socket_url(&self) -> String {
        let scheme = if self.use_tls { "wss" } else { "ws" };
        format!("{}://{}:{}{}", scheme, self.host, self.port, self.socket_path())
    }

    /// The path the websocket upgrade asks for, query and all.
    pub fn socket_path(&self) -> String {
        format!("/device-socket/websocket?vsn={}", self.serializer.vsn())
    }

    pub fn backoff_for(&self, attempt: usize) -> u64 {
        let backoff = &self.reconnect_backoff_secs;

        if backoff.is_empty() {
            return 5;
        }

        *backoff
            .get(attempt)
            .unwrap_or_else(|| backoff.last().expect("checked non-empty above"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config::new(
            "devices.nerves-hub.org",
            Credentials::client_certificate(b"cert-pem".to_vec(), b"key-pem".to_vec()).unwrap(),
        )
    }

    // A `Config` gets printed: in a log line while bringing a device up, in a
    // panic message. Neither should hand out the device's identity.
    #[test]
    fn debug_keeps_the_private_key_and_the_secret_to_itself() {
        let certificate = Config::new(
            "devices.nerves-hub.org",
            Credentials::client_certificate(b"CERT-PEM".to_vec(), b"KEY-PEM-BYTES".to_vec()).unwrap(),
        );
        let printed = format!("{certificate:?}");
        assert!(!printed.contains("KEY-PEM-BYTES"), "{printed}");
        assert!(printed.contains("certificate_bytes: 8"), "{printed}");

        let secret = Config::new(
            "devices.nerves-hub.org",
            Credentials::shared_secret("device-1", "nhp_key", "the-secret-value"),
        );
        let printed = format!("{secret:?}");
        assert!(!printed.contains("the-secret-value"), "{printed}");
        assert!(printed.contains("device-1") && printed.contains("nhp_key"), "{printed}");
    }

    // The default is what this crate always used, so a WiFi device sees no
    // change; only a device that asks for longer waits longer.
    #[test]
    fn the_connect_timeout_defaults_to_ten_seconds() {
        assert_eq!(config().connect_timeout_secs, 10);
    }

    #[test]
    fn pem_is_nul_terminated_for_mbedtls() {
        let Credentials::ClientCertificate { certificate, .. } =
            Credentials::client_certificate(b"pem".to_vec(), b"key".to_vec()).unwrap()
        else {
            panic!("client_certificate must produce a ClientCertificate")
        };

        assert_eq!(certificate.to_bytes_with_nul(), b"pem\0");
    }

    #[test]
    fn an_already_terminated_pem_is_not_double_terminated() {
        let Credentials::ClientCertificate { certificate, .. } =
            Credentials::client_certificate(b"pem\0".to_vec(), b"key".to_vec()).unwrap()
        else {
            panic!("client_certificate must produce a ClientCertificate")
        };

        assert_eq!(certificate.to_bytes_with_nul(), b"pem\0");
    }

    #[test]
    fn empty_pem_is_rejected() {
        assert!(Credentials::client_certificate(vec![], b"key".to_vec()).is_err());
    }

    #[test]
    fn socket_url_requests_the_json_serializer() {
        assert_eq!(
            config().socket_url(),
            "wss://devices.nerves-hub.org:443/device-socket/websocket?vsn=2.0.0"
        );
    }

    // The upgrade request is built from the path alone once the transport
    // under the websocket is this crate's, so it has to carry the query.
    #[test]
    fn socket_path_keeps_the_serializer_query() {
        assert_eq!(config().socket_path(), "/device-socket/websocket?vsn=2.0.0");
    }

    #[test]
    fn socket_url_asks_for_msgpack_when_configured() {
        let mut config = config();
        config.serializer = Serializer::MsgPack;

        assert_eq!(
            config.socket_url(),
            "wss://devices.nerves-hub.org:443/device-socket/websocket?vsn=3.0.0"
        );
    }

    #[test]
    fn backoff_walks_then_holds_at_the_last_value() {
        let config = config();

        assert_eq!(config.backoff_for(0), 1);
        assert_eq!(config.backoff_for(3), 10);
        assert_eq!(config.backoff_for(5), 60);
        // Past the end, keep retrying at the slowest rate rather than giving up.
        assert_eq!(config.backoff_for(500), 60);
    }

    #[test]
    fn backoff_survives_an_empty_schedule() {
        let mut config = config();
        config.reconnect_backoff_secs = vec![];
        assert_eq!(config.backoff_for(0), 5);
    }
}
