//! Describes a server's TLS setup from handshakes alone. No application data is sent.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::version::{TLS12, TLS13};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, ProtocolVersion, SignatureScheme, SupportedProtocolVersion};
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use url::{Host, Url};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
use x509_parser::public_key::PublicKey;

use crate::error::{AppError, Result};
use crate::i18n::Message;
use crate::net::Net;
use crate::types::{CertificateInfo, TlsInfo};

pub struct Probe {
    pub info: TlsInfo,
    /// The version whose own handshake could not be attempted, so its support is unknown.
    pub untested: Option<&'static str>,
}

/// One handshake that offers TLS 1.2 and 1.3, then one that offers only the version the first
/// did not settle. rustls cannot offer anything older.
pub async fn probe(net: &Net, url: &Url) -> Result<Probe> {
    let main = match handshake(net, url, &[&TLS13, &TLS12]).await? {
        Attempt::Completed(done) => done,
        Attempt::Refused(reason) => {
            return Err(AppError::Network(tr!("The TLS handshake with {host} failed: {reason} (this app supports only TLS 1.2 and 1.3)", host = url.host_str().unwrap_or_default(), reason)));
        }
    };
    let used_tls13 = main.version == ProtocolVersion::TLSv1_3;
    let (other, other_name) = if used_tls13 { (&TLS12, "TLS 1.2") } else { (&TLS13, "TLS 1.3") };
    let (supports_other, untested) = match handshake(net, url, &[other]).await {
        Ok(Attempt::Completed(_)) => (true, None),
        Ok(Attempt::Refused(_)) => (false, None),
        Err(_) => (false, Some(other_name)),
    };
    Ok(Probe {
        info: TlsInfo {
            version: if used_tls13 { "TLS 1.3" } else { "TLS 1.2" }.into(),
            cipher_suite: main.cipher_suite,
            alpn: main.alpn,
            supports_tls12: !used_tls13 || supports_other,
            supports_tls13: used_tls13 || supports_other,
            trusted: main.trust_error.is_none(),
            trust_error: main.trust_error,
            certificate: main.certificate.and_then(|der| describe(&der, Utc::now())),
            connect_ms: millis(main.connect_time),
            handshake_ms: millis(main.handshake_time),
        },
        untested,
    })
}

pub fn millis(duration: Duration) -> f64 { duration.as_secs_f64() * 1000.0 }

struct Completed {
    version: ProtocolVersion,
    cipher_suite: String,
    alpn: Option<String>,
    certificate: Option<CertificateDer<'static>>,
    trust_error: Option<Message>,
    connect_time: Duration,
    handshake_time: Duration,
}

enum Attempt {
    Completed(Completed),
    /// The server answered and declined.
    Refused(String),
}

/// `Err` means the server was not reached or did not answer in time.
async fn handshake(net: &Net, url: &Url, versions: &[&'static SupportedProtocolVersion]) -> Result<Attempt> {
    let name = server_name(url)?;
    let provider = Arc::new(aws_lc_rs::default_provider());
    let recorder = Arc::new(Recorder::new(provider.clone())?);
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(internal)?
        .dangerous()
        .with_custom_certificate_verifier(recorder.clone())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let connection = net.connect(url).await?;
    let started = Instant::now();
    let connecting = TlsConnector::from(Arc::new(config)).connect(name, connection.stream);
    let mut stream = match tokio::time::timeout(net.timeout(), connecting).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return Ok(Attempt::Refused(error.to_string())),
        Err(_) => {
            return Err(AppError::Network(tr!("{host} did not answer the TLS handshake in time", host = url.host_str().unwrap_or_default())));
        }
    };
    let handshake_time = started.elapsed();
    let session = stream.get_ref().1;
    let completed = Completed {
        version: session.protocol_version().unwrap_or(ProtocolVersion::TLSv1_2),
        cipher_suite: session.negotiated_cipher_suite().map(|s| iana_name(&format!("{:?}", s.suite()))).unwrap_or_default(),
        alpn: session.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned()),
        certificate: session.peer_certificates().and_then(|chain| chain.first()).map(|c| c.clone().into_owned()),
        trust_error: recorder.trust_error(),
        connect_time: connection.connect_time,
        handshake_time,
    };
    // Says goodbye politely. The result does not matter, the connection is dropped either way.
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.shutdown()).await;
    Ok(Attempt::Completed(completed))
}

fn internal(error: rustls::Error) -> AppError { AppError::Network(tr!("TLS could not be set up: {error}", error)) }

fn server_name(url: &Url) -> Result<ServerName<'static>> {
    let invalid = || AppError::Invalid(tr!("This host name cannot be used with TLS"));
    match url.host().ok_or_else(invalid)? {
        Host::Domain(name) => ServerName::try_from(name.to_string()).map_err(|_| invalid()),
        Host::Ipv4(ip) => Ok(ServerName::IpAddress(IpAddr::V4(ip).into())),
        Host::Ipv6(ip) => Ok(ServerName::IpAddress(IpAddr::V6(ip).into())),
    }
}

/// rustls writes `TLS13_AES_128_GCM_SHA256` for the registered name `TLS_AES_128_GCM_SHA256`.
fn iana_name(suite: &str) -> String { suite.replacen("TLS13_", "TLS_", 1) }

/// Asks the platform whether it trusts the certificate, remembers the answer, and lets the
/// handshake finish either way. Handshake signatures are still checked for real, so the server
/// has proved that it holds the key of the certificate shown to the user.
#[derive(Debug)]
struct Recorder {
    platform: rustls_platform_verifier::Verifier,
    verdict: OnceLock<Option<rustls::Error>>,
}

impl Recorder {
    fn new(provider: Arc<CryptoProvider>) -> Result<Self> {
        let platform = rustls_platform_verifier::Verifier::new(provider).map_err(internal)?;
        Ok(Self { platform, verdict: OnceLock::new() })
    }

    /// `None` only when the platform accepted the certificate.
    fn trust_error(&self) -> Option<Message> {
        match self.verdict.get() {
            Some(None) => None,
            Some(Some(error)) => Some(explain(error)),
            None => Some(tr!("The server did not send a certificate")),
        }
    }
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let verdict = self.platform.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now);
        // A verifier is built for one handshake, so nothing was stored before.
        let _ = self.verdict.set(verdict.err());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.platform.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.platform.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { self.platform.supported_verify_schemes() }
}

fn explain(error: &rustls::Error) -> Message {
    use CertificateError as E;
    match error {
        rustls::Error::InvalidCertificate(E::NotValidForName | E::NotValidForNameContext { .. }) => {
            tr!("The host name does not match the names in the certificate")
        }
        rustls::Error::InvalidCertificate(E::UnknownIssuer) => tr!("The issuer of the certificate is unknown, or the intermediate certificate is missing"),
        rustls::Error::InvalidCertificate(E::Expired | E::ExpiredContext { .. }) => tr!("The certificate has expired"),
        rustls::Error::InvalidCertificate(E::NotValidYet | E::NotValidYetContext { .. }) => tr!("The certificate is not valid yet"),
        rustls::Error::InvalidCertificate(E::Revoked) => tr!("The certificate was revoked"),
        rustls::Error::InvalidCertificate(E::Other(other)) => other.to_string().into(),
        other => other.to_string().into(),
    }
}

fn describe(der: &[u8], now: DateTime<Utc>) -> Option<CertificateInfo> {
    let (_, certificate) = X509Certificate::from_der(der).ok()?;
    let validity = certificate.validity();
    let not_after = DateTime::from_timestamp(validity.not_after.timestamp(), 0)?;
    let sans = certificate.subject_alternative_name().ok().flatten();
    Some(CertificateInfo {
        subject: certificate.subject().to_string(),
        issuer: certificate.issuer().to_string(),
        sans: sans.map(|e| e.value.general_names.iter().filter_map(alt_name).collect()).unwrap_or_default(),
        not_before: DateTime::from_timestamp(validity.not_before.timestamp(), 0)?,
        not_after,
        days_until_expiry: (not_after - now).num_seconds().div_euclid(86_400).try_into().unwrap_or(i32::MAX),
        signature_algorithm: algorithm_name(&certificate.signature_algorithm.algorithm.to_id_string()),
        public_key: public_key(&certificate),
    })
}

fn alt_name(name: &GeneralName) -> Option<String> {
    match name {
        GeneralName::DNSName(dns) => Some((*dns).to_string()),
        GeneralName::IPAddress(bytes) => match bytes.len() {
            4 => <[u8; 4]>::try_from(*bytes).ok().map(|b| IpAddr::from(b).to_string()),
            16 => <[u8; 16]>::try_from(*bytes).ok().map(|b| IpAddr::from(b).to_string()),
            _ => None,
        },
        _ => None,
    }
}

fn algorithm_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        other => other,
    }
    .into()
}

fn public_key(certificate: &X509Certificate) -> String {
    match certificate.public_key().parsed() {
        Ok(PublicKey::RSA(key)) => {
            // The modulus can carry a leading zero byte, which is not part of the key size.
            let modulus = key.modulus.iter().skip_while(|byte| **byte == 0).count();
            format!("RSA {} bit", modulus * 8)
        }
        Ok(PublicKey::EC(point)) => format!("EC {} bit", point.key_size()),
        _ => algorithm_name(&certificate.public_key().algorithm.algorithm.to_id_string()),
    }
}

#[cfg(test)]
pub mod testing {
    use std::sync::Mutex;

    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, date_time_ymd};
    use rustls::ServerConfig;
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::AsyncReadExt;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    /// A TLS server with a self-signed certificate. Records what it receives after the handshake.
    pub struct TlsServer {
        pub url: Url,
        pub received: Arc<Mutex<Vec<u8>>>,
    }

    impl TlsServer {
        pub async fn start(versions: &[&'static SupportedProtocolVersion], valid_until: i32) -> Self {
            Self::start_for(usize::MAX, versions, valid_until).await
        }

        /// Stops listening after `connections`.
        pub async fn start_for(connections: usize, versions: &[&'static SupportedProtocolVersion], valid_until: i32) -> Self {
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
            params.not_before = date_time_ymd(2020, 1, 1);
            params.not_after = date_time_ymd(valid_until, 1, 1);
            let certificate = params.self_signed(&key).unwrap().der().clone();
            let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![certificate], PrivateKeyDer::Pkcs8(key.serialize_der().into()))
                .unwrap();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = Url::parse(&format!("https://127.0.0.1:{}/", listener.local_addr().unwrap().port())).unwrap();
            let received = Arc::new(Mutex::new(Vec::new()));
            let sink = received.clone();
            tokio::spawn(async move {
                for _ in 0..connections {
                    let Ok((stream, _)) = listener.accept().await else { return };
                    let (acceptor, sink) = (acceptor.clone(), sink.clone());
                    tokio::spawn(async move {
                        let Ok(mut stream) = acceptor.accept(stream).await else { return };
                        let mut buffer = [0; 1024];
                        while let Ok(read @ 1..) = stream.read(&mut buffer).await {
                            sink.lock().unwrap().extend_from_slice(&buffer[..read]);
                        }
                    });
                }
            });
            Self { url, received }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::TlsServer;
    use super::*;
    use crate::net::testing::fast_net;

    #[tokio::test]
    async fn describes_an_untrusted_certificate_instead_of_failing() {
        let server = TlsServer::start(&[&TLS13, &TLS12], 2099).await;
        let Probe { info, untested } = probe(&fast_net(), &server.url).await.unwrap();
        assert_eq!((info.version.as_str(), info.alpn.as_deref()), ("TLS 1.3", Some("http/1.1")));
        assert!(info.cipher_suite.starts_with("TLS_"), "{}", info.cipher_suite);
        assert!(info.supports_tls12 && info.supports_tls13);
        assert!(!info.trusted);
        assert!(info.trust_error.is_some_and(|e| !e.to_string().is_empty()));
        let certificate = info.certificate.unwrap();
        assert_eq!(certificate.sans, ["localhost", "127.0.0.1"]);
        assert_eq!(certificate.not_after.to_rfc3339(), "2099-01-01T00:00:00+00:00");
        assert!(certificate.days_until_expiry > 20_000);
        assert_eq!((certificate.public_key.as_str(), certificate.signature_algorithm.as_str()), ("EC 256 bit", "ecdsa-with-SHA256"));
        assert_eq!(untested, None);
        assert_eq!(*server.received.lock().unwrap(), b"");
    }

    #[tokio::test]
    async fn reports_which_versions_the_server_accepts() {
        for (offered, version, tls12, tls13) in [(&TLS12, "TLS 1.2", true, false), (&TLS13, "TLS 1.3", false, true)] {
            let server = TlsServer::start(&[offered], 2099).await;
            let info = probe(&fast_net(), &server.url).await.unwrap().info;
            assert_eq!((info.version.as_str(), info.supports_tls12, info.supports_tls13), (version, tls12, tls13));
        }
    }

    #[tokio::test]
    async fn a_version_that_could_not_be_tried_is_not_called_unsupported() {
        let server = TlsServer::start_for(1, &[&TLS13, &TLS12], 2099).await;
        let probe = probe(&fast_net(), &server.url).await.unwrap();
        assert_eq!((probe.info.version.as_str(), probe.untested), ("TLS 1.3", Some("TLS 1.2")));
    }

    #[tokio::test]
    async fn a_server_that_does_not_speak_tls_is_a_network_error() {
        let server = wiremock::MockServer::start().await;
        let url = Url::parse(&server.uri().replace("http:", "https:")).unwrap();
        assert!(matches!(probe(&fast_net(), &url).await, Err(AppError::Network(_))));
        assert!(server.received_requests().await.unwrap().is_empty());
    }
}
