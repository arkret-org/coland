//! PostgreSQL TLS configuration, Rustls connector, and credential redaction.
//!
//! `tokio-postgres` does not parse libpq's `verify-ca`, `verify-full`, `allow`,
//! `sslrootcert`, `sslcert`, or `sslkey` parameters natively, and
//! `diesel_async::AsyncPgConnection::establish` hardcodes `NoTls`. This module
//! parses PostgreSQL connection targets, builds the matching `rustls` client
//! verifier and identity configuration, and exposes helpers for pooled
//! connections, migrations, `LISTEN`/`NOTIFY`, and `CancelToken::cancel_query`.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::{fmt, io};

use diesel::ConnectionResult;
use diesel_async::AsyncPgConnection;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::config::SslMode as TokioSslMode;
use tokio_postgres::tls::{
    ChannelBinding, MakeTlsConnect, NoTls, NoTlsStream, TlsConnect, TlsStream,
};
use tokio_postgres::{Client, Config, Connection, Socket};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream as RustlsClientStream;

/// Effective libpq SSL mode resolved from a PostgreSQL connection string.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PgSslMode {
    Disable,
    Allow,
    #[default]
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

impl PgSslMode {
    pub fn parse(value: &str) -> anyhow::Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "disable" => Ok(Self::Disable),
            "allow" => Ok(Self::Allow),
            "prefer" => Ok(Self::Prefer),
            "require" => Ok(Self::Require),
            "verify-ca" => Ok(Self::VerifyCa),
            "verify-full" => Ok(Self::VerifyFull),
            other => anyhow::bail!("unsupported PostgreSQL sslmode: {other:?}"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::Allow => "allow",
            Self::Prefer => "prefer",
            Self::Require => "require",
            Self::VerifyCa => "verify-ca",
            Self::VerifyFull => "verify-full",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct PgTlsParams {
    pub ssl_mode: PgSslMode,
    pub root_cert_path: Option<PathBuf>,
    pub client_cert_path: Option<PathBuf>,
    pub client_key_path: Option<PathBuf>,
}

/// Parsed PostgreSQL connection target paired with its effective TLS connector.
#[derive(Clone)]
pub struct PgTarget {
    pg_config: Config,
    fallback_tls_config: Option<Config>,
    tls: PgMakeTlsConnect,
    ssl_mode: PgSslMode,
}

impl fmt::Debug for PgTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgTarget")
            .field("ssl_mode", &self.ssl_mode)
            .finish_non_exhaustive()
    }
}

impl PgTarget {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let (sanitized_pg, params) = extract_tls_params(raw)?;
        let pg_config = Config::from_str(&sanitized_pg).map_err(|error| {
            anyhow::anyhow!(
                "invalid PostgreSQL connection string ({}): {error}",
                redact_database_url(raw)
            )
        })?;
        let fallback_tls_config = if params.ssl_mode == PgSslMode::Allow {
            let mut cfg = pg_config.clone();
            cfg.ssl_mode(TokioSslMode::Require);
            Some(cfg)
        } else {
            None
        };
        let tls = PgMakeTlsConnect::from_params(&params)?;
        Ok(Self {
            pg_config,
            fallback_tls_config,
            tls,
            ssl_mode: params.ssl_mode,
        })
    }

    pub fn ssl_mode(&self) -> PgSslMode {
        self.ssl_mode
    }

    pub fn tls_connector(&self) -> PgMakeTlsConnect {
        self.tls.clone()
    }

    pub async fn connect_raw(
        &self,
    ) -> Result<(Client, Connection<Socket, PgTlsStream<Socket>>), tokio_postgres::Error> {
        match self.pg_config.connect(self.tls.clone()).await {
            Ok(connected) => Ok(connected),
            Err(first_err) if self.fallback_tls_config.is_some() => {
                let tls_cfg = self.fallback_tls_config.as_ref().expect("checked is_some");
                tls_cfg
                    .connect(self.tls.clone())
                    .await
                    .map_err(|_| first_err)
            }
            Err(error) => Err(error),
        }
    }

    pub async fn establish_diesel(&self) -> ConnectionResult<AsyncPgConnection> {
        let (client, connection) = self.connect_raw().await.map_err(|error| {
            diesel::ConnectionError::BadConnection(format!("PostgreSQL connection failed: {error}"))
        })?;
        AsyncPgConnection::try_from_client_and_connection(client, connection).await
    }
}

/// Redact credentials from a PostgreSQL URI or key/value string for safe logging.
pub fn redact_database_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
        if let Ok(mut parsed) = url::Url::parse(trimmed) {
            if parsed.password().is_some() {
                let _ = parsed.set_password(Some("REDACTED"));
            }
            let pairs: Vec<(String, String)> = parsed
                .query_pairs()
                .map(|(k, v)| {
                    if k.eq_ignore_ascii_case("password") {
                        (k.into_owned(), "REDACTED".to_owned())
                    } else {
                        (k.into_owned(), v.into_owned())
                    }
                })
                .collect();
            if !pairs.is_empty() {
                parsed.query_pairs_mut().clear().extend_pairs(pairs);
            }
            return parsed.to_string();
        }
        return "<redacted-postgres-uri>".to_owned();
    }
    "<redacted-postgres-conninfo>".to_owned()
}

/// Parse a PostgreSQL URI or key=value connection string, returning a
/// `tokio-postgres`-compatible connection string plus extracted TLS options.
pub fn extract_tls_params(raw: &str) -> anyhow::Result<(String, PgTlsParams)> {
    let trimmed = raw.trim();
    if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
        let mut parsed = url::Url::parse(trimmed)
            .map_err(|error| anyhow::anyhow!("invalid PostgreSQL URI: {error}"))?;
        let mut params = PgTlsParams::default();
        let mut kept_pairs: Vec<(String, String)> = Vec::new();
        for (key, value) in parsed.query_pairs() {
            match key.as_ref() {
                "sslmode" => {
                    params.ssl_mode = PgSslMode::parse(&value)?;
                }
                "sslrootcert" => {
                    if !value.trim().is_empty() {
                        params.root_cert_path = Some(PathBuf::from(value.as_ref()));
                    }
                }
                "sslcert" => {
                    if !value.trim().is_empty() {
                        params.client_cert_path = Some(PathBuf::from(value.as_ref()));
                    }
                }
                "sslkey" => {
                    if !value.trim().is_empty() {
                        params.client_key_path = Some(PathBuf::from(value.as_ref()));
                    }
                }
                _ => kept_pairs.push((key.into_owned(), value.into_owned())),
            }
        }
        let mapped_mode = match params.ssl_mode {
            PgSslMode::Disable | PgSslMode::Allow => "disable",
            PgSslMode::Prefer => "prefer",
            PgSslMode::Require | PgSslMode::VerifyCa | PgSslMode::VerifyFull => "require",
        };
        kept_pairs.push(("sslmode".to_owned(), mapped_mode.to_owned()));
        parsed.query_pairs_mut().clear().extend_pairs(kept_pairs);
        Ok((parsed.to_string(), params))
    } else {
        let tokens = parse_libpq_kv(trimmed)?;
        let mut params = PgTlsParams::default();
        let mut kept = Vec::new();
        for (key, value) in tokens {
            match key.as_str() {
                "sslmode" => {
                    params.ssl_mode = PgSslMode::parse(&value)?;
                }
                "sslrootcert" => {
                    if !value.trim().is_empty() {
                        params.root_cert_path = Some(PathBuf::from(value));
                    }
                }
                "sslcert" => {
                    if !value.trim().is_empty() {
                        params.client_cert_path = Some(PathBuf::from(value));
                    }
                }
                "sslkey" => {
                    if !value.trim().is_empty() {
                        params.client_key_path = Some(PathBuf::from(value));
                    }
                }
                _ => kept.push((key, value)),
            }
        }
        let mapped_mode = match params.ssl_mode {
            PgSslMode::Disable | PgSslMode::Allow => "disable",
            PgSslMode::Prefer => "prefer",
            PgSslMode::Require | PgSslMode::VerifyCa | PgSslMode::VerifyFull => "require",
        };
        kept.push(("sslmode".to_owned(), mapped_mode.to_owned()));
        let rebuilt = kept
            .into_iter()
            .map(|(k, v)| format!("{k}='{}'", escape_libpq_value(&v)))
            .collect::<Vec<_>>()
            .join(" ");
        Ok((rebuilt, params))
    }
}

fn escape_libpq_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch == '\\' || ch == '\'' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn parse_libpq_kv(input: &str) -> anyhow::Result<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        let mut key = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' || c.is_whitespace() {
                break;
            }
            key.push(c);
            chars.next();
        }
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
            } else {
                break;
            }
        }
        anyhow::ensure!(
            chars.next() == Some('='),
            "invalid PostgreSQL connection option near {key:?}"
        );
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
            } else {
                break;
            }
        }
        let mut value = String::new();
        if chars.peek() == Some(&'\'') {
            chars.next();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    let escaped = chars.next().ok_or_else(|| {
                        anyhow::anyhow!("unterminated escape in connection string")
                    })?;
                    value.push(escaped);
                } else if c == '\'' {
                    closed = true;
                    break;
                } else {
                    value.push(c);
                }
            }
            anyhow::ensure!(closed, "unterminated quote in PostgreSQL connection string");
        } else {
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                value.push(c);
                chars.next();
            }
        }
        pairs.push((key, value));
    }
    Ok(pairs)
}

/// `MakeTlsConnect` implementation supporting `NoTls` and `rustls` modes.
#[derive(Clone, Default)]
pub enum PgMakeTlsConnect {
    #[default]
    Disabled,
    Rustls(Arc<ClientConfig>),
}

impl PgMakeTlsConnect {
    pub fn from_params(params: &PgTlsParams) -> anyhow::Result<Self> {
        if params.ssl_mode == PgSslMode::Disable {
            return Ok(Self::Disabled);
        }
        if params.client_cert_path.is_some() != params.client_key_path.is_some() {
            anyhow::bail!("PostgreSQL sslcert and sslkey must be set together");
        }

        let provider = CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()));

        let explicit_ca = params.root_cert_path.as_deref();
        let verify_ca = matches!(params.ssl_mode, PgSslMode::VerifyCa | PgSslMode::VerifyFull)
            || explicit_ca.is_some_and(|p| p != Path::new("system"));
        let verify_hostname = params.ssl_mode == PgSslMode::VerifyFull;

        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|error| {
                anyhow::anyhow!("failed to configure TLS protocol versions: {error}")
            })?;

        let mut config = if !verify_ca {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerifyServerCertVerifier(Arc::clone(
                    &provider,
                ))))
                .with_no_client_auth()
        } else {
            let roots = load_root_store(explicit_ca)?;
            if verify_hostname {
                let verifier = WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::clone(&provider),
                )
                .build()
                .map_err(|error| anyhow::anyhow!("failed to build TLS verifier: {error}"))?;
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth()
            } else {
                let verifier = WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::clone(&provider),
                )
                .build()
                .map_err(|error| anyhow::anyhow!("failed to build TLS verifier: {error}"))?;
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(VerifyCaOnlyVerifier(verifier)))
                    .with_no_client_auth()
            }
        };

        if let (Some(cert_path), Some(key_path)) = (
            params.client_cert_path.as_deref(),
            params.client_key_path.as_deref(),
        ) {
            let certs = load_certificates(cert_path)?;
            let key = load_private_key(key_path)?;
            let builder_with_roots = if !verify_ca {
                ClientConfig::builder_with_provider(Arc::clone(&provider))
                    .with_safe_default_protocol_versions()
                    .map_err(|error| {
                        anyhow::anyhow!("failed to configure TLS protocol versions: {error}")
                    })?
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(NoVerifyServerCertVerifier(
                        provider,
                    )))
                    .with_client_auth_cert(certs, key)
                    .map_err(|error| {
                        anyhow::anyhow!("invalid PostgreSQL client certificate/key: {error}")
                    })?
            } else {
                let roots = load_root_store(explicit_ca)?;
                let verifier = WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::clone(&provider),
                )
                .build()
                .map_err(|error| anyhow::anyhow!("failed to build TLS verifier: {error}"))?;
                let verifier: Arc<dyn ServerCertVerifier> = if verify_hostname {
                    verifier
                } else {
                    Arc::new(VerifyCaOnlyVerifier(verifier))
                };
                ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|error| {
                        anyhow::anyhow!("failed to configure TLS protocol versions: {error}")
                    })?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_client_auth_cert(certs, key)
                    .map_err(|error| {
                        anyhow::anyhow!("invalid PostgreSQL client certificate/key: {error}")
                    })?
            };
            config = builder_with_roots;
        }

        Ok(Self::Rustls(Arc::new(config)))
    }
}

fn load_root_store(explicit_ca: Option<&Path>) -> anyhow::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    match explicit_ca {
        Some(path) if path != Path::new("system") => {
            let certs = load_certificates(path)?;
            let (added, _) = roots.add_parsable_certificates(certs);
            anyhow::ensure!(
                added > 0,
                "PostgreSQL sslrootcert {} contained no valid certificates",
                path.display()
            );
        }
        _ => {
            let native = rustls_native_certs::load_native_certs();
            roots.add_parsable_certificates(native.certs);
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            anyhow::ensure!(
                !roots.is_empty(),
                "no trusted root certificates available for PostgreSQL TLS verification"
            );
        }
    }
    Ok(roots)
}

fn load_certificates(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let bytes = std::fs::read(path).map_err(|error| {
        anyhow::anyhow!(
            "failed to read PostgreSQL certificate file {}: {error}",
            path.display()
        )
    })?;
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(&bytes) {
        let cert = item.map_err(|error| {
            anyhow::anyhow!("invalid PEM certificate in {}: {error}", path.display())
        })?;
        certs.push(cert);
    }
    anyhow::ensure!(
        !certs.is_empty(),
        "PostgreSQL certificate file {} contained no certificates",
        path.display()
    );
    Ok(certs)
}

fn load_private_key(path: &Path) -> anyhow::Result<PrivateKeyDer<'static>> {
    let bytes = std::fs::read(path).map_err(|error| {
        anyhow::anyhow!(
            "failed to read PostgreSQL client key file {}: {error}",
            path.display()
        )
    })?;
    PrivateKeyDer::from_pem_slice(&bytes)
        .map_err(|error| anyhow::anyhow!("invalid PEM private key in {}: {error}", path.display()))
}

#[derive(Debug)]
struct VerifyCaOnlyVerifier(Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for VerifyCaOnlyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        match self
            .0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Ok(verified) => Ok(verified),
            Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::NotValidForName
                | rustls::CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            Err(err) => Err(err),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct NoVerifyServerCertVerifier(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerifyServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub enum PgTlsConnect {
    Disabled,
    Rustls {
        hostname: String,
        connector: TlsConnector,
    },
}

pub enum PgTlsFuture<S> {
    Disabled,
    Connect(Box<tokio_rustls::Connect<S>>),
    InvalidHostname(Option<io::Error>),
}

impl<S> Future for PgTlsFuture<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    type Output = io::Result<PgTlsStream<S>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut *self {
            Self::Disabled => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TLS disabled by configuration",
            ))),
            Self::Connect(inner) => Pin::new(inner.as_mut())
                .poll(cx)
                .map_ok(|stream| PgTlsStream::Rustls(Box::new(stream))),
            Self::InvalidHostname(error) => Poll::Ready(Err(error
                .take()
                .expect("PgTlsFuture polled after completion"))),
        }
    }
}

impl<S> TlsConnect<S> for PgTlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgTlsStream<S>;
    type Error = io::Error;
    type Future = PgTlsFuture<S>;

    fn connect(self, stream: S) -> Self::Future {
        match self {
            Self::Disabled => PgTlsFuture::Disabled,
            Self::Rustls {
                hostname,
                connector,
            } => match ServerName::try_from(hostname) {
                Ok(server_name) => {
                    PgTlsFuture::Connect(Box::new(connector.connect(server_name, stream)))
                }
                Err(error) => PgTlsFuture::InvalidHostname(Some(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    error,
                ))),
            },
        }
    }
}

impl<S> MakeTlsConnect<S> for PgMakeTlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgTlsStream<S>;
    type TlsConnect = PgTlsConnect;
    type Error = io::Error;

    fn make_tls_connect(&mut self, hostname: &str) -> Result<Self::TlsConnect, Self::Error> {
        match self {
            Self::Disabled => {
                let mut no_tls = NoTls;
                let _ = <NoTls as MakeTlsConnect<S>>::make_tls_connect(&mut no_tls, hostname);
                Ok(PgTlsConnect::Disabled)
            }
            Self::Rustls(config) => Ok(PgTlsConnect::Rustls {
                hostname: hostname.to_owned(),
                connector: TlsConnector::from(Arc::clone(config)),
            }),
        }
    }
}

pub enum PgTlsStream<S> {
    Plain(NoTlsStream),
    Rustls(Box<RustlsClientStream<S>>),
}

impl<S> AsyncRead for PgTlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(inner) => Pin::new(inner).poll_read(cx, buf),
            Self::Rustls(inner) => Pin::new(inner).poll_read(cx, buf),
        }
    }
}

impl<S> AsyncWrite for PgTlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(inner) => Pin::new(inner).poll_write(cx, buf),
            Self::Rustls(inner) => Pin::new(inner).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(inner) => Pin::new(inner).poll_flush(cx),
            Self::Rustls(inner) => Pin::new(inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(inner) => Pin::new(inner).poll_shutdown(cx),
            Self::Rustls(inner) => Pin::new(inner).poll_shutdown(cx),
        }
    }
}

impl<S> TlsStream for PgTlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn channel_binding(&self) -> ChannelBinding {
        match self {
            Self::Plain(inner) => inner.channel_binding(),
            Self::Rustls(inner) => {
                let (_, session) = inner.get_ref();
                let Some(certs) = session.peer_certificates() else {
                    return ChannelBinding::none();
                };
                let Some(end_entity) = certs.first() else {
                    return ChannelBinding::none();
                };
                match certificate_signature_digest(end_entity.as_ref()) {
                    Some(ChannelBindingHash::Sha256) => ChannelBinding::tls_server_end_point(
                        Sha256::digest(end_entity.as_ref()).to_vec(),
                    ),
                    Some(ChannelBindingHash::Sha384) => ChannelBinding::tls_server_end_point(
                        Sha384::digest(end_entity.as_ref()).to_vec(),
                    ),
                    Some(ChannelBindingHash::Sha512) => ChannelBinding::tls_server_end_point(
                        Sha512::digest(end_entity.as_ref()).to_vec(),
                    ),
                    None => ChannelBinding::none(),
                }
            }
        }
    }
}

enum ChannelBindingHash {
    Sha256,
    Sha384,
    Sha512,
}

fn certificate_signature_digest(der: &[u8]) -> Option<ChannelBindingHash> {
    let (_, cert_seq) = read_der_tlv(der, 0x30)?;
    let (after_tbs, _) = read_der_tlv(cert_seq, 0x30)?;
    let (_, sig_alg_seq) = read_der_tlv(after_tbs, 0x30)?;
    let (_, oid_bytes) = read_der_tlv(sig_alg_seq, 0x06)?;
    // RFC 5929 §4.1: SHA-1 upgrades to SHA-256; SHA-256/384/512 map directly.
    match oid_bytes {
        // id-sha1 (1.3.14.3.2.26), id-sha256 (2.16.840.1.101.3.4.2.1),
        // sha1WithRSAEncryption (1.2.840.113549.1.1.5),
        // sha256WithRSAEncryption (1.2.840.113549.1.1.11),
        // ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
        [0x2b, 0x0e, 0x03, 0x02, 0x1a]
        | [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
        | [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05]
        | [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]
        | [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02] => Some(ChannelBindingHash::Sha256),
        // id-sha384 (2.16.840.1.101.3.4.2.2),
        // sha384WithRSAEncryption (1.2.840.113549.1.1.12),
        // ecdsa-with-SHA384 (1.2.840.10045.4.3.3)
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]
        | [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c]
        | [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03] => Some(ChannelBindingHash::Sha384),
        // id-sha512 (2.16.840.1.101.3.4.2.3),
        // sha512WithRSAEncryption (1.2.840.113549.1.1.13),
        // ecdsa-with-SHA512 (1.2.840.10045.4.3.4)
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]
        | [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d]
        | [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04] => Some(ChannelBindingHash::Sha512),
        _ => None,
    }
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag != expected_tag {
        return None;
    }
    let (&len_byte, rest) = rest.split_first()?;
    let (len, body) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), rest)
    } else {
        let num_bytes = usize::from(len_byte & 0x7f);
        if num_bytes == 0 || num_bytes > std::mem::size_of::<usize>() || rest.len() < num_bytes {
            return None;
        }
        let (len_bytes, tail) = rest.split_at(num_bytes);
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
        }
        (len, tail)
    };
    if body.len() < len {
        return None;
    }
    let (content, rem) = body.split_at(len);
    Some((rem, content))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_tls_params_handles_verify_full_and_root_cert() {
        let url = "postgres://coland:secret@db.internal:5432/coland?sslmode=verify-full&sslrootcert=/etc/ssl/pg-ca.pem&application_name=coland";
        let (sanitized, params) = extract_tls_params(url).unwrap();
        assert_eq!(params.ssl_mode, PgSslMode::VerifyFull);
        assert_eq!(
            params.root_cert_path.as_deref(),
            Some(Path::new("/etc/ssl/pg-ca.pem"))
        );
        assert!(sanitized.contains("sslmode=require"));
        assert!(!sanitized.contains("sslrootcert"));
        assert!(sanitized.contains("application_name=coland"));
        assert!(Config::from_str(&sanitized).is_ok());
    }

    #[test]
    fn redact_database_url_hides_password() {
        let redacted = redact_database_url(
            "postgres://coland:supersecret@db.internal:5432/coland?sslmode=verify-full&password=leak",
        );
        assert!(!redacted.contains("supersecret"));
        assert!(!redacted.contains("leak"));
        assert!(redacted.contains("REDACTED"));
        assert!(redacted.contains("sslmode=verify-full"));
    }

    #[test]
    fn parse_libpq_kv_supports_quoted_values_and_verify_full() {
        let conninfo = "host='db.internal' port=5432 dbname=coland sslmode=verify-full sslrootcert='/tmp/pg ca.pem'";
        let (sanitized, params) = extract_tls_params(conninfo).unwrap();
        assert_eq!(params.ssl_mode, PgSslMode::VerifyFull);
        assert_eq!(
            params.root_cert_path.as_deref(),
            Some(Path::new("/tmp/pg ca.pem"))
        );
        assert!(Config::from_str(&sanitized).is_ok());
    }
}
