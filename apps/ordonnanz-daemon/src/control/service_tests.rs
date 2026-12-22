//! Only catalogue HTTPS HEAD requests share a connection. The owning TUN
//! runtime drives the socket even after a short-lived test worker exits.

use super::*;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;

const IDLE: Duration = Duration::from_secs(20);
// Repeated measurements reset the idle deadline, never the TLS lifetime.
const MAX_AGE: Duration = Duration::from_secs(30);
const LIMIT: usize = 4;

#[derive(Clone, Default)]
pub(crate) struct Pool(Arc<Mutex<Vec<Idle>>>);

#[derive(PartialEq, Eq)]
struct Key {
    host: String,
    generation: u64,
    config: OutboundConfig,
}

struct Idle {
    key: Key,
    connection: Connection,
    expires: tokio::time::Instant,
    _expiry_task: Abort,
}

struct Abort(tokio::task::AbortHandle);
impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Connection {
    renew_at: tokio::time::Instant,
    sender: http1::SendRequest<String>,
    _driver: Abort,
}

impl Connection {
    async fn new(stream: Box<dyn OutboundIo>) -> Result<Self, hyper::Error> {
        let renew_at = tokio::time::Instant::now() + MAX_AGE;
        let (sender, driver) = http1::handshake(TokioIo::new(stream)).await?;
        let task = tokio::spawn(driver);
        Ok(Self {
            renew_at,
            sender,
            _driver: Abort(task.abort_handle()),
        })
    }

    async fn head(&mut self, host: &str) -> Option<u16> {
        let request = hyper::Request::head("/")
            .header("Host", host)
            .header("User-Agent", "ordonnanz-test/0.1")
            .body(String::new())
            .ok()?;
        self.sender.ready().await.ok()?;
        Some(
            self.sender
                .send_request(request)
                .await
                .ok()?
                .status()
                .as_u16(),
        )
    }
}

impl Pool {
    fn take(&self, key: &Key) -> Option<Connection> {
        let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let index = entries.iter().position(|e| e.key == *key)?;
        let entry = entries.remove(index);
        (tokio::time::Instant::now() < entry.expires && !entry.connection.sender.is_closed())
            .then_some(entry.connection)
    }

    fn save(&self, key: Key, connection: Connection) {
        let now = tokio::time::Instant::now();
        if connection.sender.is_closed() || now >= connection.renew_at {
            return;
        }
        let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|e| e.key != key && e.key.generation == key.generation);
        if entries.len() >= LIMIT {
            entries.remove(0);
        }
        let expires = (now + IDLE).min(connection.renew_at);
        let weak = Arc::downgrade(&self.0);
        let expiry = tokio::spawn(async move {
            tokio::time::sleep_until(expires).await;
            if let Some(pool) = weak.upgrade() {
                pool.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .retain(|e| e.expires > tokio::time::Instant::now());
            }
        });
        // Taking or evicting this connection also retires its idle timer.
        entries.push(Idle {
            key,
            connection,
            expires,
            _expiry_task: Abort(expiry.abort_handle()),
        });
    }

    async fn test(&self, key: Key) -> TestOutcome {
        let started = Instant::now();
        if let Some(mut connection) = self.take(&key) {
            // A server can close an idle socket at any time. Retry a read-only
            // request once on a fresh verified socket within the same deadline.
            if let Ok(Some(status)) =
                tokio::time::timeout(Duration::from_secs(2), connection.head(&key.host)).await
            {
                let total = elapsed_ms(started);
                self.save(key, connection);
                return measured(status, None, total);
            }
        }
        let target = Target::new(Host::Domain(key.host.clone()), 443);
        let strict = key.config.post_quantum().require_hybrid_key_exchange
            || key
                .config
                .tls()
                .is_some_and(|t| t.require_hybrid_key_exchange);
        let dial = async {
            let result = connect_outbound(&key.config, target).await;
            (result, elapsed_ms(started))
        };
        let ((result, connect), prepared) = tokio::join!(
            dial,
            ordonnanz_client_core::outbound::prepare_https_policy(strict)
        );
        let stream = match result {
            Ok(stream) => stream,
            Err(error) => return TestOutcome::unknown(profile_dial_detail(&error).into()),
        };
        if prepared.is_err() {
            return TestOutcome::unknown("HTTPS trust configuration unavailable".into());
        }
        let Ok((stream, _)) = ordonnanz_client_core::outbound::fresh_https_stream_with_policy(
            stream, &key.host, strict,
        )
        .await
        else {
            return TestOutcome::unknown("HTTPS handshake or verification failed".into());
        };
        let ready = elapsed_ms(started);
        let Ok(mut connection) = Connection::new(stream).await else {
            return TestOutcome::unknown("Cannot prepare the HTTP connection".into());
        };
        let Some(status) = connection.head(&key.host).await else {
            return TestOutcome::unknown("No valid service response".into());
        };
        let total = elapsed_ms(started);
        self.save(key, connection);
        measured(status, Some((connect, ready)), total)
    }
}

fn measured(status: u16, setup: Option<(u64, u64)>, total: u64) -> TestOutcome {
    let result = TestResultView {
        reused_connection: Some(setup.is_none()),
        connect_ms: setup.map(|(connect, _)| connect),
        tls_ms: setup.map(|(connect, ready)| ready.saturating_sub(connect)),
        response_ms: Some(total.saturating_sub(setup.map_or(0, |(_, ready)| ready))),
        latency_ms: Some(total),
        status_code: Some(status),
        detail: format!("HTTPS HEAD · HTTP {status} in {total} ms"),
        ..Default::default()
    };
    if (200..400).contains(&status) {
        TestOutcome::pass(result)
    } else {
        TestOutcome::fail(result, format!("Service returned HTTP {status}"))
    }
}

pub(super) async fn run(
    handle: tokio::runtime::Handle,
    pool: Pool,
    config: OutboundConfig,
    generation: u64,
    url: &str,
    timeout: Duration,
    cancel: Arc<AtomicBool>,
) -> TestOutcome {
    let Some(host) = url
        .strip_prefix("https://")
        .and_then(|s| s.strip_suffix('/'))
    else {
        return TestOutcome::unknown("Invalid gaming service".into());
    };
    let key = Key {
        host: host.to_owned(),
        config,
        generation,
    };
    let task = handle.spawn(async move { pool.test(key).await });
    let _guard = Abort(task.abort_handle());
    tokio::select! {
        _=wait_for_cancel(cancel)=>TestOutcome::cancelled(),
        result=tokio::time::timeout(timeout,task)=>match result{
            Ok(Ok(outcome))=>outcome,
            Ok(Err(_))=>TestOutcome::unknown("Tunnel connection changed".into()),
            Err(_)=>TestOutcome::unknown("Service test timed out".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn key(host: &str, generation: u64) -> Key {
        Key {
            host: host.to_string(),
            generation,
            config: super::super::tests::test_control_outbound(),
        }
    }

    #[tokio::test]
    async fn gaming_reuses_socket_but_fetches_fresh_headers() {
        let pool = Pool::default();
        let (client, mut peer) = tokio::io::duplex(8192);
        let task = tokio::spawn(async move {
            for code in [200, 204] {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(peer.read_u8().await.unwrap());
                }
                assert!(head.starts_with(b"HEAD / HTTP/1.1"));
                peer.write_all(format!("HTTP/1.1 {code} OK\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
            }
        });
        let mut connection = Connection::new(Box::new(client)).await.unwrap();
        assert_eq!(connection.head("service.example").await, Some(200));
        pool.save(key("service.example", 1), connection);
        assert!(pool.take(&key("other.example", 1)).is_none());
        assert!(pool.take(&key("service.example", 2)).is_none());
        let result = pool.test(key("service.example", 1)).await.result.unwrap();
        assert_eq!(result.status_code, Some(204));
        assert_eq!(result.reused_connection, Some(true));
        assert_eq!((result.tls_ms, result.connect_ms), (None, None));
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn gaming_service_reuse_cannot_extend_tls_lifetime() {
        let pool = Pool::default();
        let (client, mut peer) = tokio::io::duplex(8192);
        let connection = Connection::new(Box::new(client)).await.unwrap();
        let service = || key("service.example", 1);
        pool.save(service(), connection);
        for seconds in [15, 14] {
            tokio::time::advance(Duration::from_secs(seconds)).await;
            let connection = pool.take(&service()).unwrap();
            pool.save(service(), connection);
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(pool.0.lock().unwrap().is_empty());
        assert!(pool.take(&service()).is_none());
        assert_eq!(peer.read(&mut [0u8]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn gaming_service_expiry_during_request_prevents_reinsertion() {
        let (client, _peer) = tokio::io::duplex(8192);
        let pool = Pool::default();
        let connection = Connection::new(Box::new(client)).await.unwrap();
        tokio::time::advance(MAX_AGE).await;
        pool.save(key("service.example", 1), connection);
        assert!(pool.0.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn gaming_service_cache_discards_expired_sockets() {
        let (client, _peer) = tokio::io::duplex(8192);
        let pool = Pool::default();
        pool.save(
            key("service.example", 1),
            Connection::new(Box::new(client)).await.unwrap(),
        );
        tokio::time::advance(IDLE).await;
        assert!(pool.take(&key("service.example", 1)).is_none());
    }

    #[test]
    fn gaming_service_restricts_requests_to_catalogue_roots() {
        for (url, ok) in [
            ("https://store.steampowered.com/", true),
            ("https://store.steampowered.com/private", false),
            ("https://other.example/", false),
        ] {
            let req = TestRequest {
                kind: "gaming_latency".into(),
                url: Some(url.into()),
                ..Default::default()
            };
            assert_eq!(
                validate_test_request(&SettingsDocument::default(), req).is_ok(),
                ok
            );
        }
    }
}
