//! Non-blocking diagnostics for the macOS helper tunnel's DNS at startup.
//! Optional public names use tunneled DNS only and never get an HTTP request.

use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ordonnanz_client_core::Runtime;
use ordonnanz_client_core::probes::local_dns_answers;
use ordonnanz_control::daemon::StartupDnsWarning;
use ordonnanz_dns::blocklist::{BlockDecision, BlockQuery};
use ordonnanz_dns::{
    AnswerSource, DnsError, Pipeline, PipelineConfig, Question, RecordType, RouteDisposition,
    Server, Upstream, UpstreamAnswer, server_path_label,
};

const PUBLIC_CANARY: &str = "example.com";
const POLICY_SITES: [&str; 3] = ["google.com", "youtube.com", "pornhub.com"];
const OPTIONAL_LIMIT: Duration = Duration::from_millis(1500);

/// Report a startup DNS observation without affecting transport or leak checks.
pub(crate) async fn inspect_startup_dns(
    runtime: &Runtime,
    dns: &PipelineConfig,
    upstream: Arc<dyn Upstream + Send + Sync>,
    port: u16,
    canary: &str,
    timeout: Duration,
) -> Option<StartupDnsWarning> {
    let name = canary.trim_end_matches('.').to_ascii_lowercase();
    let snapshot = runtime.snapshot();
    let loopback = async {
        if snapshot.dns_route_disposition(&name) == RouteDisposition::Blocked
            || dns.blocklist.as_ref().is_some_and(|policy| {
                matches!(
                    policy.decide(&BlockQuery {
                        name: &name,
                        app: None
                    }),
                    BlockDecision::Block { .. }
                )
            })
            || dns
                .doh
                .as_ref()
                .is_some_and(|policy| policy.decide_name(&name).is_some())
        {
            return None;
        }
        let deadline = timeout.saturating_mul(2) + Duration::from_secs(1);
        let answers = local_dns_answers(port, &name, deadline).await;
        let expect_public =
            name == PUBLIC_CANARY && dns.fake_ip.is_none() && !dns.hosts.contains_key(&name);
        canary_warning(answers.as_deref().unwrap_or_default(), expect_public)
    };
    let optional = async {
        let eligible: Vec<_> = POLICY_SITES
            .into_iter()
            .filter(|name| snapshot.dns_route_disposition(name) == RouteDisposition::Proxy)
            .collect();
        if eligible.is_empty() {
            return None;
        }
        let dns = dns.clone();
        let upstream = TunnelOnlyDns {
            upstream,
            generation: snapshot.generation(),
            queried: Cell::new(false),
        };
        let budget = timeout.min(OPTIONAL_LIMIT);
        let deadline = Instant::now() + budget;
        let probe = tokio::task::spawn_blocking(move || {
            let pipeline = Pipeline::new(dns).ok()?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let mut warning = None;
            for name in eligible {
                if Instant::now() >= deadline {
                    break;
                }
                let question = Question {
                    name: name.to_string(),
                    qtype: RecordType::A,
                };
                upstream.queried.set(false);
                match pipeline.resolve_with_route(
                    &question,
                    &upstream,
                    now,
                    Some(RouteDisposition::Proxy),
                ) {
                    Ok(answer)
                        if matches!(
                            answer.source,
                            AnswerSource::Upstream
                                | AnswerSource::Cache
                                | AnswerSource::CachedStale
                        ) =>
                    {
                        if answer.answers.iter().any(|address| {
                            matches!(address, IpAddr::V4(ip) if unexpected_public_ipv4(*ip))
                        }) {
                            return Some(StartupDnsWarning::UnexpectedAddress);
                        }
                    }
                    Err(DnsError::NoAnswers) if upstream.queried.get() => {
                        warning = Some(StartupDnsWarning::SomeNamesUnresolved);
                    }
                    _ => {}
                }
            }
            warning
        });
        tokio::time::timeout(budget, probe)
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
    };
    let (warning, optional_warning) = tokio::join!(loopback, optional);
    if runtime.generation() != snapshot.generation() {
        return None;
    }
    warning.or(optional_warning)
}

fn canary_warning(answers: &[Ipv4Addr], expect_public: bool) -> Option<StartupDnsWarning> {
    if answers.is_empty() {
        Some(StartupDnsWarning::NoUsableAnswer)
    } else if expect_public && answers.iter().copied().any(unexpected_public_ipv4) {
        Some(StartupDnsWarning::UnexpectedAddress)
    } else {
        None
    }
}

fn unexpected_public_ipv4(address: Ipv4Addr) -> bool {
    address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_broadcast()
        || address.is_multicast()
        || address.is_documentation()
        || matches!(
            address.octets(),
            [0 | 240..=255, ..] | [100, 64..=127, ..] | [198, 18..=19, ..]
        )
}

struct TunnelOnlyDns {
    upstream: Arc<dyn Upstream + Send + Sync>,
    generation: u64,
    queried: Cell<bool>,
}

impl Upstream for TunnelOnlyDns {
    fn query(&self, server: &Server, question: &Question) -> Result<UpstreamAnswer, DnsError> {
        if server_path_label(server, RouteDisposition::Proxy) != "tunnel" {
            return Err(DnsError::Upstream(
                "The DNS check requires a tunneled resolver".into(),
            ));
        }
        self.queried.set(true);
        self.upstream
            .query_at_generation(server, question, self.generation)
    }

    fn bootstrap(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        self.upstream.bootstrap(host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[tokio::test]
    async fn intentionally_blocked_routes_produce_no_dns_warning() {
        let dns = PipelineConfig::default();
        let runtime = Runtime::new(
            ordonnanz_route::Router::compile(&[], "reject").expect("router"),
            Pipeline::new(dns.clone()).expect("pipeline"),
        );
        let upstream = Arc::new(RecordingDns::default());
        assert_eq!(
            inspect_startup_dns(
                &runtime,
                &dns,
                upstream.clone(),
                0,
                PUBLIC_CANARY,
                Duration::from_secs(1),
            )
            .await,
            None
        );
        assert!(upstream.0.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn distinguishes_partial_dns_failure_from_canary_failure_and_suspicious_answers() {
        use ordonnanz_route::Router;
        use ordonnanz_testkit::probe_servers::DnsServer;

        let dns = PipelineConfig {
            servers: vec![Server {
                tag: "remote".into(),
                address: "udp://192.0.2.2:53".into(),
                detour: None,
            }],
            final_server: Some("remote".into()),
            ..PipelineConfig::default()
        };
        let runtime = Runtime::new(
            Router::compile(&[], "proxy").expect("router"),
            Pipeline::new(dns.clone()).expect("pipeline"),
        );
        let upstream = Arc::new(RecordingDns::default());
        for (answers, warning) in [
            (
                vec![Ipv4Addr::new(1, 1, 1, 1)],
                Some(StartupDnsWarning::SomeNamesUnresolved),
            ),
            (Vec::new(), Some(StartupDnsWarning::NoUsableAnswer)),
            (
                vec![Ipv4Addr::LOCALHOST],
                Some(StartupDnsWarning::UnexpectedAddress),
            ),
        ] {
            let resolver = DnsServer::start(answers).expect("loopback resolver");
            let actual = inspect_startup_dns(
                &runtime,
                &dns,
                upstream.clone(),
                resolver.address().port(),
                PUBLIC_CANARY,
                Duration::from_secs(2),
            )
            .await;
            assert_eq!(actual, warning);
        }
        assert_eq!(upstream.0.lock().expect("lock").len(), 9);
    }

    #[test]
    fn distinguishes_no_answer_and_unexpected_public_answers_without_flagging_profile_overrides() {
        assert_eq!(
            canary_warning(&[], true),
            Some(StartupDnsWarning::NoUsableAnswer)
        );
        for address in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.7",
            "100.72.0.1",
            "203.0.113.12",
        ] {
            let address = address.parse().expect("address");
            assert_eq!(
                canary_warning(&[address], true),
                Some(StartupDnsWarning::UnexpectedAddress)
            );
            assert_eq!(canary_warning(&[address], false), None);
        }
        assert_eq!(canary_warning(&[Ipv4Addr::new(1, 1, 1, 1)], true), None);
    }

    #[derive(Default)]
    struct RecordingDns(Mutex<Vec<u64>>);

    impl Upstream for RecordingDns {
        fn query(&self, _: &Server, _: &Question) -> Result<UpstreamAnswer, DnsError> {
            panic!("expected generation-aware query");
        }

        fn query_at_generation(
            &self,
            _: &Server,
            _: &Question,
            generation: u64,
        ) -> Result<UpstreamAnswer, DnsError> {
            self.0.lock().expect("lock").push(generation);
            Ok(UpstreamAnswer {
                addresses: Vec::new(),
                ttl: 30,
                cnames: Vec::new(),
            })
        }

        fn bootstrap(&self, _: &str) -> Result<Vec<IpAddr>, DnsError> {
            panic!("this configuration needs no bootstrap");
        }
    }

    #[test]
    fn optional_probes_refuse_local_resolvers_and_keep_the_routing_generation() {
        let recording = Arc::new(RecordingDns::default());
        let upstream = TunnelOnlyDns {
            upstream: recording.clone(),
            generation: 7,
            queried: Cell::new(false),
        };
        let question = Question {
            name: "fixture.example".into(),
            qtype: RecordType::A,
        };
        for (address, detour) in [
            ("local", None),
            ("udp://192.0.2.1:53", Some("direct".into())),
        ] {
            let server = Server {
                tag: "local".into(),
                address: address.into(),
                detour,
            };
            assert!(upstream.query(&server, &question).is_err());
        }
        assert!(recording.0.lock().expect("lock").is_empty());
        let server = Server {
            tag: "remote".into(),
            address: "udp://192.0.2.2:53".into(),
            detour: None,
        };
        upstream.query(&server, &question).expect("tunneled query");
        assert_eq!(*recording.0.lock().expect("lock"), [7]);
    }
}
