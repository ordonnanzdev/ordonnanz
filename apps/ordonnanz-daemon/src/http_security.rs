//! HTTPS fetcher policy and connection-scoped negotiation over the existing Reqwest connector.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use ordonnanz_transport::rustls_provider::{hybrid_provider, observe_key_exchange};
use rustls::{ClientConfig, NamedGroup};
use tower::{Layer, Service};

#[derive(Clone, Copy, Default)]
pub(crate) struct FetchPolicy {
    pub(crate) allow_private: bool,
    pub(crate) require_hybrid: bool,
}

#[derive(Default)]
struct Observation {
    connections: usize,
    group: Option<NamedGroup>,
}

#[derive(Clone, Default)]
pub(crate) struct FetchTlsObservation(Arc<Mutex<Observation>>);

impl FetchTlsObservation {
    pub(crate) fn report(&self, operation: &str) {
        let group = self.0.lock().ok().and_then(|state| state.group);
        if group != Some(NamedGroup::X25519MLKEM768) {
            eprintln!("ordonnanzd: {operation}: {}", exchange_detail(group));
        }
    }
}

pub(crate) fn exchange_detail(group: Option<NamedGroup>) -> String {
    match group {
        Some(NamedGroup::X25519MLKEM768) => "HTTPS key exchange: hybrid X25519MLKEM768".into(),
        Some(group) => format!("HTTPS key exchange: classical {group:?}"),
        None => "HTTPS key exchange: unknown".into(),
    }
}

pub(crate) async fn configure_fetch_client(
    builder: reqwest::ClientBuilder,
    require_hybrid: bool,
) -> Result<(reqwest::ClientBuilder, FetchTlsObservation), String> {
    let config = tokio::task::spawn_blocking(move || build_config(require_hybrid))
        .await
        .map_err(|_| "cannot load HTTPS configuration".to_string())??;
    Ok(observe_fetch_client(builder, config, require_hybrid))
}

fn observe_fetch_client(
    builder: reqwest::ClientBuilder,
    config: ClientConfig,
    require_hybrid: bool,
) -> (reqwest::ClientBuilder, FetchTlsObservation) {
    let observed = FetchTlsObservation::default();
    // Both fetchers create a client for one request and disable redirects. Record a
    // group only if exactly one connector produced the response's authenticated TLS.
    let builder = builder
        .pool_max_idle_per_host(0)
        .tls_backend_preconfigured(config)
        .connector_layer(ObserveLayer {
            observed: observed.clone(),
            require_hybrid,
        });
    (builder, observed)
}

fn build_config(require_hybrid: bool) -> Result<ClientConfig, String> {
    let provider = hybrid_provider(require_hybrid);
    let versions = if require_hybrid {
        &[&rustls::version::TLS13]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())
        .map_err(|_| "cannot load platform HTTPS certificate trust".to_string())?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|_| "cannot configure HTTPS protocol versions".to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    if require_hybrid {
        config.resumption = rustls::client::Resumption::disabled();
    }
    Ok(config)
}

#[derive(Clone)]
struct ObserveLayer {
    observed: FetchTlsObservation,
    require_hybrid: bool,
}

impl<S> Layer<S> for ObserveLayer {
    type Service = ObserveConnector<S>;

    fn layer(&self, service: S) -> Self::Service {
        ObserveConnector {
            service,
            observed: self.observed.clone(),
            require_hybrid: self.require_hybrid,
        }
    }
}

#[derive(Clone)]
struct ObserveConnector<S> {
    service: S,
    observed: FetchTlsObservation,
    require_hybrid: bool,
}

impl<S, Request> Service<Request> for ObserveConnector<S>
where
    S: Service<Request>,
    S::Future: Send + 'static,
    S::Error: From<std::io::Error>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(context)
    }

    fn call(&mut self, request: Request) -> Self::Future {
        let observed = self.observed.clone();
        let require_hybrid = self.require_hybrid;
        if let Ok(mut state) = observed.0.lock() {
            state.connections = state.connections.saturating_add(1);
            state.group = None;
        }
        let connecting = self.service.call(request);
        Box::pin(async move {
            let (result, group) = observe_key_exchange(connecting).await;
            let connection = result?;
            if require_hybrid && group != Some(NamedGroup::X25519MLKEM768) {
                return Err(
                    std::io::Error::other("HTTPS requires verified hybrid key exchange").into(),
                );
            }
            if let Ok(mut state) = observed.0.lock() {
                if state.connections == 1 {
                    state.group = group;
                }
            }
            Ok(connection)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    #[allow(deprecated)] // Model a peer equipped only with the classical provider.
    async fn fetch_reports_hybrid_and_classical_and_refuses_classical_when_required() {
        let ca = include_bytes!("../../../tests/fixtures/transports/quic/ca.cert.der");
        let cert = include_bytes!("../../../tests/fixtures/transports/quic/localhost.cert.der");
        let key = include_bytes!("../../../tests/fixtures/transports/quic/localhost.key.der");
        let mut classical = rustls::crypto::ring::default_provider();
        classical
            .kx_groups
            .retain(|group| group.name() == NamedGroup::X25519);
        let classical = Arc::new(classical);
        for (require, server_provider, expected_group) in [
            (
                false,
                hybrid_provider(true),
                Some(NamedGroup::X25519MLKEM768),
            ),
            (false, Arc::clone(&classical), Some(NamedGroup::X25519)),
            (true, Arc::clone(&classical), None),
            (
                true,
                hybrid_provider(true),
                Some(NamedGroup::X25519MLKEM768),
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("loopback listener");
            let address = listener.local_addr().expect("assigned address");
            let mut server_config = rustls::ServerConfig::builder_with_provider(server_provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert.to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
                )
                .expect("fixture certificate and key");
            server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
            let server = tokio::spawn(async move {
                let (io, _) = listener.accept().await.expect("accepted TCP connection");
                let Ok(mut io) = acceptor.accept(io).await else {
                    return false;
                };
                let mut method = [0; 4];
                if io.read_exact(&mut method).await.is_err() {
                    return false;
                }
                assert_eq!(&method, b"GET ");
                io.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await
                .expect("HTTP response");
                true
            });
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(CertificateDer::from(ca.to_vec()))
                .expect("trusted fixture CA");
            let mut client_config = ClientConfig::builder_with_provider(hybrid_provider(require))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_root_certificates(roots)
                .with_no_client_auth();
            client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
            let builder = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .resolve("localhost", address);
            let (builder, observed) = observe_fetch_client(builder, client_config, require);
            let response = builder
                .build()
                .expect("reqwest client")
                .get(format!("https://localhost:{}/", address.port()))
                .send()
                .await;
            if expected_group.is_some() {
                assert!(
                    response
                        .expect("authenticated response")
                        .status()
                        .is_success()
                );
            } else {
                assert!(response.is_err());
            }
            assert_eq!(
                observed.0.lock().expect("observation lock").group,
                expected_group
            );
            assert_eq!(
                tokio::time::timeout(std::time::Duration::from_secs(5), server)
                    .await
                    .expect("server finished")
                    .expect("server task"),
                expected_group.is_some(),
            );
        }
    }
}
