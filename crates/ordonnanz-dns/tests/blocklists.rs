//! Blocklist fixtures: compile the mixed source to native, and run the decision ladder.

use std::collections::BTreeSet;

use ordonnanz_dns::blocklist::{AppException, BlockCategory, BlockKind};
use ordonnanz_dns::{
    BlockDecision, BlockPolicy, BlockQuery, DnsError, FakeIpPool, NativeBlocklist, Pipeline,
    PipelineConfig, PipelineOptions, Question, RecordType, Server, Upstream, compile,
};
use serde::Deserialize;

fn fixture(name: &str) -> String {
    let path = format!(
        "{}/../../tests/fixtures/blocklists/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {path}: {error}"))
}

fn set(values: &[String]) -> BTreeSet<String> {
    values.iter().cloned().collect()
}

#[test]
fn the_mixed_source_compiles_to_the_native_fixture() {
    let report = compile(&fixture("mixed.txt"));
    let rendered = report.list.render_native();
    assert_eq!(rendered, fixture("mixed.native"));
    let parsed = NativeBlocklist::parse_native(&rendered).expect("native parses");
    assert_eq!(parsed, report.list);

    assert_eq!(report.accepted, 9);
    let reasons: Vec<&str> = report
        .skipped
        .iter()
        .map(|entry| entry.reason.as_str())
        .collect();
    assert_eq!(
        reasons,
        vec![
            "invalid domain",
            "hosts line has no hostname",
            "adblock modifiers are not supported",
            "unsupported filter syntax",
            "unsupported filter syntax",
            "unexpected tokens",
        ]
    );
    assert_eq!(report.skipped[0].line, 13, "bad..domain line number");
    assert!(report.list.exact.contains("tracker.example"));
    assert!(report.list.exact.contains("ads.example.com"));
    assert!(report.list.suffix.contains("ads.example"));
    assert!(report.list.allow_suffix.contains("allowed.example"));
}

#[test]
fn suffixes_subsumed_by_a_broader_suffix_and_exact_entries_are_dropped() {
    let report = compile(
        "||example.com^\n||sub.example.com^\n0.0.0.0 exact.example.com\n0.0.0.0 kept.example.org\n",
    );
    assert_eq!(
        report.list.suffix,
        BTreeSet::from(["example.com".to_string()])
    );
    assert_eq!(
        report.list.exact,
        BTreeSet::from(["kept.example.org".to_string()])
    );
    assert_eq!(report.accepted, 4);
}

#[derive(Debug, Deserialize)]
struct ListSpec {
    #[serde(default)]
    exact: Vec<String>,
    #[serde(default)]
    suffix: Vec<String>,
    #[serde(default)]
    allow_exact: Vec<String>,
    #[serde(default)]
    allow_suffix: Vec<String>,
}

impl ListSpec {
    fn build(&self) -> NativeBlocklist {
        NativeBlocklist {
            exact: set(&self.exact),
            suffix: set(&self.suffix),
            allow_exact: set(&self.allow_exact),
            allow_suffix: set(&self.allow_suffix),
        }
    }
}

#[derive(Debug, Deserialize)]
struct AppSpec {
    app: String,
    #[serde(default)]
    exact: Vec<String>,
    #[serde(default)]
    suffix: Vec<String>,
    #[serde(default)]
    allow_exact: Vec<String>,
    #[serde(default)]
    allow_suffix: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CategorySpec {
    name: String,
    #[serde(default)]
    exact: Vec<String>,
    #[serde(default)]
    suffix: Vec<String>,
    #[serde(default)]
    allow_exact: Vec<String>,
    #[serde(default)]
    allow_suffix: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CaseSpec {
    name: String,
    #[serde(default)]
    app: Option<String>,
    decision: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    matched: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DecisionFixture {
    action: String,
    #[serde(default)]
    hard_deny: Option<ListSpec>,
    allow: ListSpec,
    #[serde(default)]
    app_exceptions: Vec<AppSpec>,
    #[serde(default)]
    categories: Vec<CategorySpec>,
    cases: Vec<CaseSpec>,
}

#[test]
fn the_decision_ladder_matches_the_fixture() {
    let fixture: DecisionFixture =
        serde_json::from_str(&fixture("decisions.json")).expect("decisions parse");
    assert_eq!(fixture.action, "nxdomain");
    let policy = BlockPolicy {
        hard_deny: fixture.hard_deny.as_ref().map(ListSpec::build),
        allow: fixture.allow.build(),
        app_exceptions: fixture
            .app_exceptions
            .iter()
            .map(|app| AppException {
                app: app.app.clone(),
                list: NativeBlocklist {
                    exact: set(&app.exact),
                    suffix: set(&app.suffix),
                    allow_exact: set(&app.allow_exact),
                    allow_suffix: set(&app.allow_suffix),
                },
            })
            .collect(),
        categories: fixture
            .categories
            .iter()
            .map(|category| BlockCategory {
                name: category.name.clone(),
                list: NativeBlocklist {
                    exact: set(&category.exact),
                    suffix: set(&category.suffix),
                    allow_exact: set(&category.allow_exact),
                    allow_suffix: set(&category.allow_suffix),
                },
            })
            .collect(),
        action: BlockKind::Nxdomain,
    };

    for case in &fixture.cases {
        let decision = policy.decide(&BlockQuery {
            name: &case.name,
            app: case.app.as_deref(),
        });
        match case.decision.as_str() {
            "allow" => assert_eq!(
                decision,
                BlockDecision::Allow,
                "case {} app {:?}",
                case.name,
                case.app
            ),
            "block" => match decision {
                BlockDecision::Block {
                    kind,
                    category,
                    matched,
                } => {
                    assert_eq!(
                        Some(kind.as_str()),
                        case.kind.as_deref(),
                        "case {}",
                        case.name
                    );
                    assert_eq!(Some(category), case.category, "case {}", case.name);
                    assert_eq!(Some(matched), case.matched, "case {}", case.name);
                }
                other => panic!("case {}: expected block, got {other:?}", case.name),
            },
            other => panic!("unknown expected decision {other}"),
        }
    }
}

#[test]
fn the_refused_and_null_ip_shapes_are_configurable() {
    let list = NativeBlocklist {
        suffix: BTreeSet::from(["ads.example".to_string()]),
        ..NativeBlocklist::default()
    };
    let mut policy = BlockPolicy {
        categories: vec![BlockCategory {
            name: "ads".to_string(),
            list,
        }],
        ..BlockPolicy::default()
    };
    policy.action = BlockKind::Refused;
    assert_eq!(
        policy.decide(&BlockQuery {
            name: "ads.example",
            app: None,
        }),
        BlockDecision::Block {
            kind: BlockKind::Refused,
            category: "ads".to_string(),
            matched: "ads.example".to_string(),
        }
    );
    policy.action = BlockKind::NullIp;
    assert!(matches!(
        policy.decide(&BlockQuery {
            name: "sub.ads.example",
            app: None,
        }),
        BlockDecision::Block {
            kind: BlockKind::NullIp,
            ..
        }
    ));
}

struct NoUpstream;
impl Upstream for NoUpstream {
    fn query(
        &self,
        _server: &Server,
        _question: &Question,
    ) -> Result<ordonnanz_dns::UpstreamAnswer, DnsError> {
        Err(DnsError::Upstream("unused".to_string()))
    }
    fn bootstrap(&self, _host: &str) -> Result<Vec<std::net::IpAddr>, DnsError> {
        Err(DnsError::Upstream("unused".to_string()))
    }
}

#[test]
fn the_pipeline_blocks_before_fakeip_and_upstream() {
    let list = NativeBlocklist {
        suffix: BTreeSet::from(["ads.example".to_string()]),
        ..NativeBlocklist::default()
    };
    let policy = BlockPolicy {
        categories: vec![BlockCategory {
            name: "ads".to_string(),
            list,
        }],
        ..BlockPolicy::default()
    };
    let mut pipeline = Pipeline::new(PipelineConfig {
        servers: vec![Server {
            tag: "remote".to_string(),
            address: "198.51.100.53:53".to_string(),
            detour: None,
        }],
        final_server: Some("remote".to_string()),
        fake_ip: Some(FakeIpPool::new(std::net::Ipv4Addr::new(198, 18, 0, 0), 8).expect("pool")),
        blocklist: Some(policy),
        options: PipelineOptions::default(),
        ..PipelineConfig::default()
    })
    .expect("compiles");
    let blocked = pipeline.resolve(
        &Question {
            name: "ads.example".to_string(),
            qtype: RecordType::A,
        },
        &NoUpstream,
        1,
    );
    assert_eq!(
        blocked,
        Err(DnsError::Blocked {
            name: "ads.example".to_string(),
            kind: "nxdomain".to_string(),
            category: "ads".to_string(),
            matched: "ads.example".to_string(),
        })
    );
    let allowed = pipeline
        .resolve(
            &Question {
                name: "good.example".to_string(),
                qtype: RecordType::A,
            },
            &NoUpstream,
            1,
        )
        .expect("fakeip answers");
    assert_eq!(allowed.source, ordonnanz_dns::AnswerSource::FakeIp);
}

struct CnameUpstream {
    queries: std::sync::atomic::AtomicUsize,
}

impl Upstream for CnameUpstream {
    fn query(
        &self,
        _server: &Server,
        _question: &Question,
    ) -> Result<ordonnanz_dns::UpstreamAnswer, DnsError> {
        self.queries
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(ordonnanz_dns::UpstreamAnswer {
            addresses: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                203, 0, 113, 20,
            ))],
            ttl: 60,
            cnames: vec![
                "metrics.partner.example.".to_string(),
                "Tracker.Example.".to_string(),
            ],
        })
    }

    fn bootstrap(&self, _host: &str) -> Result<Vec<std::net::IpAddr>, DnsError> {
        Err(DnsError::Upstream("unused".to_string()))
    }
}

#[allow(clippy::expect_used)]
fn cname_pipeline(fake_ip: bool, blocklist: Option<BlockPolicy>) -> Pipeline {
    Pipeline::new(PipelineConfig {
        servers: vec![Server {
            tag: "remote".to_string(),
            address: "198.51.100.53:53".to_string(),
            detour: None,
        }],
        final_server: Some("remote".to_string()),
        fake_ip: if fake_ip {
            Some(FakeIpPool::new(std::net::Ipv4Addr::new(198, 18, 0, 0), 8).expect("pool"))
        } else {
            None
        },
        blocklist,
        options: PipelineOptions::default(),
        ..PipelineConfig::default()
    })
    .expect("pipeline")
}

#[test]
fn a_cname_chain_target_is_blocked_and_attributed_after_an_upstream_answer() {
    let list = NativeBlocklist {
        suffix: BTreeSet::from(["tracker.example".to_string()]),
        ..NativeBlocklist::default()
    };
    let policy = BlockPolicy {
        categories: vec![BlockCategory {
            name: "trackers".to_string(),
            list,
        }],
        ..BlockPolicy::default()
    };
    let upstream = CnameUpstream {
        queries: std::sync::atomic::AtomicUsize::new(0),
    };
    let mut pipeline = cname_pipeline(false, Some(policy));
    let question = Question {
        name: "metrics.example.com".to_string(),
        qtype: RecordType::A,
    };
    let error = pipeline
        .resolve(&question, &upstream, 100)
        .expect_err("cname target is blocked");
    match error {
        DnsError::BlockedCname {
            name,
            target,
            kind,
            category,
            matched,
        } => {
            assert_eq!(name, "metrics.example.com");
            assert_eq!(target, "tracker.example");
            assert_eq!(kind, "nxdomain");
            assert_eq!(category, "trackers");
            assert_eq!(matched, "tracker.example");
        }
        other => panic!("unexpected error: {other}"),
    }
    assert_eq!(
        upstream.queries.load(std::sync::atomic::Ordering::Relaxed),
        1
    );

    // Without a matching category the chain is allowed and cached normally.
    let mut allowed = cname_pipeline(false, None);
    let upstream = CnameUpstream {
        queries: std::sync::atomic::AtomicUsize::new(0),
    };
    let first = allowed.resolve(&question, &upstream, 100).expect("allowed");
    assert_eq!(
        first.answers,
        vec!["203.0.113.20".parse::<std::net::IpAddr>().expect("ip")]
    );
    let second = allowed.resolve(&question, &upstream, 101).expect("cached");
    assert_eq!(second.source, ordonnanz_dns::AnswerSource::Cache);
    assert_eq!(
        upstream.queries.load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

#[test]
fn fakeip_answers_without_cname_chain_inspection() {
    let list = NativeBlocklist {
        suffix: BTreeSet::from(["tracker.example".to_string()]),
        ..NativeBlocklist::default()
    };
    let policy = BlockPolicy {
        categories: vec![BlockCategory {
            name: "trackers".to_string(),
            list,
        }],
        ..BlockPolicy::default()
    };
    let upstream = CnameUpstream {
        queries: std::sync::atomic::AtomicUsize::new(0),
    };
    let mut pipeline = cname_pipeline(true, Some(policy));
    let resolution = pipeline
        .resolve(
            &Question {
                name: "metrics.example.com".to_string(),
                qtype: RecordType::A,
            },
            &upstream,
            100,
        )
        .expect("fakeip answers before upstream");
    assert_eq!(resolution.source, ordonnanz_dns::AnswerSource::FakeIp);
    assert_eq!(
        upstream.queries.load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}
