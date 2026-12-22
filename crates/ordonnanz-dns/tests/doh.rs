//! DoH/DoT bypass policy fixture and DNS pipeline integration tests (`B-07`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use ordonnanz_dns::{
    DnsError, DohPolicy, FlowDecision, Pipeline, PipelineConfig, Question, RecordType, Server,
    Upstream, UpstreamAnswer,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct FixtureFile {
    cases: Vec<Case>,
}

#[derive(Debug, Deserialize)]
struct Case {
    name: String,
    name_query: Option<String>,
    flow: Option<FlowSpec>,
    policy: DohPolicy,
    expect: Expect,
}

#[derive(Debug, Deserialize)]
struct FlowSpec {
    address: IpAddr,
    port: u16,
}

#[derive(Debug, Deserialize)]
struct Expect {
    blocked: bool,
    kind: Option<String>,
    category: Option<String>,
    matched: Option<String>,
}

struct NoUpstream;

impl Upstream for NoUpstream {
    fn query(&self, _server: &Server, _question: &Question) -> Result<UpstreamAnswer, DnsError> {
        Ok(UpstreamAnswer {
            addresses: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))],
            ttl: 60,
            cnames: Vec::new(),
        })
    }

    fn bootstrap(&self, _host: &str) -> Result<Vec<IpAddr>, DnsError> {
        Ok(Vec::new())
    }
}

#[test]
fn doh_bypass_fixture_cases_match_the_policy() {
    let path = format!(
        "{}/../../tests/fixtures/dns/doh-bypass.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    let fixture: FixtureFile = serde_json::from_str(&raw).expect("fixture parses");
    assert!(!fixture.cases.is_empty());

    for case in fixture.cases {
        if let Some(query) = case.name_query {
            match case.policy.decide_name(&query) {
                Some(block) => {
                    assert!(case.expect.blocked, "case {}: unexpected block", case.name);
                    assert_eq!(
                        Some(block.kind.as_str().to_string()),
                        case.expect.kind,
                        "case {}",
                        case.name
                    );
                    assert_eq!(
                        Some(block.category),
                        case.expect.category,
                        "case {}",
                        case.name
                    );
                    assert_eq!(
                        Some(block.matched),
                        case.expect.matched,
                        "case {}",
                        case.name
                    );
                }
                None => assert!(!case.expect.blocked, "case {}: expected a block", case.name),
            }
        } else if let Some(flow) = case.flow {
            match case.policy.decide_flow(flow.address, flow.port) {
                FlowDecision::Block(block) => {
                    assert!(case.expect.blocked, "case {}: unexpected block", case.name);
                    assert_eq!(
                        Some(block.category),
                        case.expect.category,
                        "case {}",
                        case.name
                    );
                }
                FlowDecision::Allow => assert!(
                    !case.expect.blocked,
                    "case {}: expected a flow block",
                    case.name
                ),
            }
        } else {
            panic!("case {} has neither name_query nor flow", case.name);
        }
    }
}

#[test]
fn pipeline_refuses_doh_bootstrap_before_hosts_and_upstream() {
    let mut pipeline = Pipeline::new(PipelineConfig {
        servers: vec![Server {
            tag: "remote".to_string(),
            address: "udp://198.51.100.54:53".to_string(),
            detour: None,
        }],
        final_server: Some("remote".to_string()),
        hosts: HashMap::from([(
            "dns.google".to_string(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))],
        )]),
        doh: Some(DohPolicy::default()),
        ..PipelineConfig::default()
    })
    .expect("pipeline");

    let error = pipeline
        .resolve(
            &Question {
                name: "dns.google".to_string(),
                qtype: RecordType::A,
            },
            &NoUpstream,
            100,
        )
        .expect_err("bootstrap name is refused");
    assert!(matches!(
        error,
        DnsError::Blocked { kind, category, matched, .. }
            if kind == "refused" && category == "doh_bypass" && matched == "dns.google"
    ));

    let ddr = pipeline
        .resolve(
            &Question {
                name: "_dns.resolver.arpa".to_string(),
                qtype: RecordType::A,
            },
            &NoUpstream,
            100,
        )
        .expect_err("DDR probe is refused");
    assert!(matches!(
        ddr,
        DnsError::Blocked { kind, category, .. }
            if kind == "refused" && category == "doh_bypass"
    ));

    let allowed = pipeline
        .resolve(
            &Question {
                name: "example.com".to_string(),
                qtype: RecordType::A,
            },
            &NoUpstream,
            100,
        )
        .expect("ordinary name resolves");
    assert_eq!(
        allowed.answers,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))]
    );
}
