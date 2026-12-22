//! The DNS resolver fixtures: each case runs the real pipeline with a scripted upstream.

use std::collections::HashMap;
use std::net::IpAddr;

use ordonnanz_dns::{
    AnswerSource, DnsError, FakeIpPool, Pipeline, PipelineConfig, PipelineOptions, Question, Rule,
    Server, Upstream, UpstreamAnswer,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct FixtureFile {
    cases: Vec<Case>,
}

#[derive(Debug, Deserialize)]
struct Case {
    name: String,
    question: Question,
    servers: Vec<Server>,
    rules: Vec<Rule>,
    final_server: Option<String>,
    #[serde(rename = "final")]
    final_field: Option<String>,
    #[serde(default)]
    hosts: HashMap<String, Vec<IpAddr>>,
    #[serde(default)]
    fake_ip: Option<FakeIpSpec>,
    #[serde(default)]
    reject_private: bool,
    #[serde(default)]
    upstream: HashMap<String, HashMap<String, ScriptedAnswer>>,
    expect: Expect,
}

#[derive(Debug, Deserialize)]
struct FakeIpSpec {
    base: std::net::Ipv4Addr,
    size: u32,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ScriptedAnswer {
    Answer {
        addresses: Vec<IpAddr>,
        ttl: u32,
        #[serde(default)]
        cnames: Vec<String>,
    },
    Failure {
        error: String,
    },
}

#[derive(Debug, Deserialize)]
struct Expect {
    #[serde(default)]
    answers: Vec<IpAddr>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    reverse: HashMap<IpAddr, String>,
}

struct ScriptedUpstream {
    answers: HashMap<String, HashMap<String, ScriptedAnswer>>,
    bootstrap: HashMap<String, Vec<IpAddr>>,
    queried: std::cell::Cell<usize>,
    bootstrapped: std::cell::Cell<usize>,
}

impl ScriptedUpstream {
    fn from_case(case: &Case) -> Self {
        Self {
            answers: case
                .upstream
                .iter()
                .map(|(server, answers)| {
                    (
                        server.clone(),
                        answers
                            .iter()
                            .map(|(name, answer)| (name.to_ascii_lowercase(), clone_answer(answer)))
                            .collect(),
                    )
                })
                .collect(),
            bootstrap: HashMap::from([(
                "dns.example".to_string(),
                vec![IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 53))],
            )]),
            queried: std::cell::Cell::new(0),
            bootstrapped: std::cell::Cell::new(0),
        }
    }
}

fn clone_answer(answer: &ScriptedAnswer) -> ScriptedAnswer {
    match answer {
        ScriptedAnswer::Answer {
            addresses,
            ttl,
            cnames,
        } => ScriptedAnswer::Answer {
            addresses: addresses.clone(),
            ttl: *ttl,
            cnames: cnames.clone(),
        },
        ScriptedAnswer::Failure { error } => ScriptedAnswer::Failure {
            error: error.clone(),
        },
    }
}

impl Upstream for ScriptedUpstream {
    fn query(&self, server: &Server, question: &Question) -> Result<UpstreamAnswer, DnsError> {
        self.queried.set(self.queried.get() + 1);
        let name = question.name.trim_end_matches('.').to_ascii_lowercase();
        match self
            .answers
            .get(&server.tag)
            .and_then(|answers| answers.get(&name))
        {
            Some(ScriptedAnswer::Answer {
                addresses,
                ttl,
                cnames,
            }) => Ok(UpstreamAnswer {
                addresses: addresses.clone(),
                ttl: *ttl,
                cnames: cnames.clone(),
            }),
            Some(ScriptedAnswer::Failure { error }) => Err(DnsError::Upstream(error.clone())),
            None => Err(DnsError::Upstream("no scripted answer".to_string())),
        }
    }

    fn bootstrap(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        self.bootstrapped.set(self.bootstrapped.get() + 1);
        self.bootstrap
            .get(host)
            .cloned()
            .ok_or_else(|| DnsError::Upstream("no bootstrap entry".to_string()))
    }
}

fn source_name(source: AnswerSource) -> &'static str {
    match source {
        AnswerSource::Hosts => "hosts",
        AnswerSource::FakeIp => "fake_ip",
        AnswerSource::Cache => "cache",
        AnswerSource::CachedStale => "cached_stale",
        AnswerSource::Upstream => "upstream",
    }
}

#[test]
fn every_resolver_fixture_case_passes() {
    let path = format!(
        "{}/../../tests/fixtures/dns/cases.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    let fixture: FixtureFile = serde_json::from_str(&raw).expect("fixture parses");
    assert!(!fixture.cases.is_empty());

    for case in fixture.cases {
        let upstream = ScriptedUpstream::from_case(&case);
        let fake_ip = case
            .fake_ip
            .as_ref()
            .map(|spec| FakeIpPool::new(spec.base, spec.size).expect("pool"));
        let config = PipelineConfig {
            servers: case.servers.clone(),
            rules: case.rules.clone(),
            final_server: case.final_server.clone().or(case.final_field.clone()),
            hosts: case.hosts.clone(),
            fake_ip,
            blocklist: None,
            doh: None,
            options: PipelineOptions {
                reject_private: case.reject_private,
                ..PipelineOptions::default()
            },
        };
        let mut pipeline =
            Pipeline::new(config).unwrap_or_else(|error| panic!("case {}: {error}", case.name));
        let result = pipeline.resolve(&case.question, &upstream, 100);

        match &case.expect.error {
            Some(expected) => {
                let error = match result {
                    Ok(resolution) => panic!(
                        "case {}: expected {expected}, got {resolution:?}",
                        case.name
                    ),
                    Err(error) => error,
                };
                let actual = match error {
                    DnsError::NoAnswers => "no_answers",
                    DnsError::InvalidName(_) => "invalid_name",
                    other => panic!("case {}: unexpected error {other}", case.name),
                };
                assert_eq!(actual, expected, "case {}", case.name);
            }
            None => {
                let resolution = result
                    .unwrap_or_else(|error| panic!("case {}: unexpected error {error}", case.name));
                assert_eq!(
                    resolution.answers, case.expect.answers,
                    "case {}",
                    case.name
                );
                assert_eq!(
                    source_name(resolution.source),
                    case.expect.source.as_deref().unwrap_or(""),
                    "case {}",
                    case.name
                );
                assert_eq!(resolution.server, case.expect.server, "case {}", case.name);
                for (ip, domain) in &case.expect.reverse {
                    assert_eq!(
                        pipeline.reverse_lookup(*ip).as_deref(),
                        Some(domain.as_str()),
                        "case {} reverse",
                        case.name
                    );
                }
            }
        }
    }
}
