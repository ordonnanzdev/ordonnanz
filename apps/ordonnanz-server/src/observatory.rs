//! A probe round uses the direct dialers pinned to one routing generation. Replacing the
//! generation drops the round and its in-flight attempts.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ordonnanz_client_core::outbound::secure_https_stream;
use ordonnanz_core::{Host, Target};
use ordonnanz_route::ServerRouter;
use ordonnanz_route::balancer::ProbeHistory;
use ordonnanz_route::server::ServerObservatory;
use ordonnanz_server_core::{DirectDialer, OutboundDialer};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::watch::Receiver;
use tokio::task::JoinSet;

pub(crate) async fn watch(mut changes: Receiver<Arc<ServerRouter>>) {
    loop {
        let current = Arc::clone(&changes.borrow_and_update());
        tokio::select! {
            biased;
            result = changes.changed() => {
                if result.is_err() {
                    return;
                }
            }
            () = observe(current) => {}
        }
    }
}

async fn observe(router: Arc<ServerRouter>) {
    let (Some(settings), Some(outbounds)) = (router.observatory(), router.named_outbounds()) else {
        std::future::pending::<()>().await;
        return;
    };
    let settings = Arc::new(settings.clone());
    let dialers: Vec<_> = settings
        .subjects
        .iter()
        .filter_map(|tag| {
            outbounds
                .get(tag)
                .map(|fixed| (tag.clone(), DirectDialer::with_egress(fixed.clone())))
        })
        .collect();
    let mut history: BTreeMap<String, ProbeHistory> = BTreeMap::new();
    let max_age = settings.max_age();
    let sample_age =
        max_age.saturating_mul(u32::try_from(settings.window.get()).unwrap_or(u32::MAX));
    loop {
        let mut tasks = JoinSet::new();
        let mut next = dialers.iter();
        for dialer in next.by_ref().take(settings.concurrency.get()) {
            start_attempt(&mut tasks, dialer, &settings);
        }
        while let Some(result) = tasks.join_next().await {
            if let Ok((tag, finished, rtt)) = result {
                let mut observation = history.entry(tag.clone()).or_default().record(
                    finished,
                    rtt,
                    settings.window,
                    sample_age,
                );
                if !settings.retain_samples {
                    observation.samples = None;
                }
                router.record_observation(tag, observation);
            }
            if let Some(dialer) = next.next() {
                start_attempt(&mut tasks, dialer, &settings);
            }
        }
        tokio::time::sleep(settings.interval).await;
    }
}

fn start_attempt(
    tasks: &mut JoinSet<(String, Instant, Option<Duration>)>,
    (tag, dialer): &(String, DirectDialer),
    settings: &Arc<ServerObservatory>,
) {
    let tag = tag.clone();
    let dialer = dialer.clone();
    let settings = Arc::clone(settings);
    tasks.spawn(async move {
        let started = Instant::now();
        let success = tokio::time::timeout(settings.timeout, probe(&dialer, &settings))
            .await
            .unwrap_or(false);
        let finished = Instant::now();
        (
            tag,
            finished,
            success.then(|| finished.duration_since(started)),
        )
    });
}

async fn probe(dialer: &DirectDialer, settings: &ServerObservatory) -> bool {
    let host = match settings.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => Host::Ipv4(address),
        Ok(IpAddr::V6(address)) => Host::Ipv6(address),
        Err(_) => Host::Domain(settings.host.clone()),
    };
    let Ok(stream) = dialer
        .dial(Target::new(host, settings.port), Default::default())
        .await
    else {
        return false;
    };
    if settings.https {
        let Ok(stream) = secure_https_stream(Box::new(stream), &settings.host).await else {
            return false;
        };
        return http_probe(stream, settings).await;
    }
    http_probe(stream, settings).await
}

async fn http_probe<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    settings: &ServerObservatory,
) -> bool {
    let request = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        settings.method, settings.path_and_query, settings.authority
    );
    if stream.write_all(request.as_bytes()).await.is_err() || stream.flush().await.is_err() {
        return false;
    }
    let mut response = Vec::new();
    let mut reader = BufReader::new(stream).take(1024);
    if reader.read_until(b'\n', &mut response).await.is_err() || !response.ends_with(b"\r\n") {
        return false;
    }
    let mut parts = response.split(|byte| *byte == b' ');
    if !matches!(parts.next(), Some(b"HTTP/1.0" | b"HTTP/1.1")) {
        return false;
    }
    let Some(status) = parts.next() else {
        return false;
    };
    let status = status.strip_suffix(b"\r\n").unwrap_or(status);
    matches!(status, [b'2' | b'3', b'0'..=b'9', b'0'..=b'9'])
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_control::{RoutingPolicy, server_policy};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn a_burst_probe_uses_the_named_outbound_and_stops_on_reload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
        let address = listener.local_addr().expect("address");
        let source = format!(
            r#"{{
                "observatory": {{"mode": "burst", "subject_selector": ["tested"],
                    "probe": {{"destination": "http://{address}/probe", "interval": "1s"}}}},
                "outbounds": [{{"tag": "tested", "kind": "direct"}}],
                "balancers": [{{"tag": "group", "strategy": "least_load", "members": ["tested"],
                    "fallback": "direct"}}]
            }}"#,
        );
        let policy: RoutingPolicy = serde_json::from_str(&source).expect("policy");
        let first = Arc::new(server_policy::compile(&policy, 1).expect("compiles"));
        assert!(first.select("group").expect("pending fallback").fallback);
        let (sender, receiver) = tokio::sync::watch::channel(Arc::clone(&first));
        let runner = tokio::spawn(watch(receiver));
        let target = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("probe connection");
            let mut reader = BufReader::new(&mut stream);
            let mut request = String::new();
            reader.read_line(&mut request).await.expect("request line");
            assert_eq!(request, "HEAD /probe HTTP/1.1\r\n");
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .expect("responds");
            listener
        });
        let listener = tokio::time::timeout(Duration::from_secs(2), target)
            .await
            .expect("probe started")
            .expect("target");
        tokio::time::timeout(Duration::from_secs(2), async {
            while first.select("group").expect("selection").fallback {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("healthy member selected");
        let second =
            Arc::new(server_policy::compile(&RoutingPolicy::default(), 2).expect("compiles"));
        sender.send(second).expect("publish newer generation");
        assert!(
            tokio::time::timeout(Duration::from_millis(1100), listener.accept())
                .await
                .is_err()
        );
        drop(sender);
        runner.await.expect("watcher exited");
    }
}
