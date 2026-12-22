//! Read-only projection of one routing snapshot. Reporting never starts a probe or selects
//! a group member, and only tags and aggregate observations leave the runtime.

use std::collections::BTreeMap;
use std::time::Duration;

use ordonnanz_client_core::{
    RuntimeSnapshot, observatory::ProbeHealth, snapshot::BalancerActivity,
};
use ordonnanz_control::{
    BalancerGroupView, BalancerHealth, BalancerOutboundView, BalancerSelectionView,
    BalancerStatusResponse, BalancerStrategyView,
};
use ordonnanz_route::balancer::Strategy;

pub(crate) fn selection_view(selection: BalancerActivity) -> BalancerSelectionView {
    match selection {
        BalancerActivity::Member(outbound) => BalancerSelectionView::Member { outbound },
        BalancerActivity::Fallback(outbound) => BalancerSelectionView::Fallback { outbound },
        BalancerActivity::Unavailable => BalancerSelectionView::Unavailable,
    }
}

pub(crate) fn read(snapshot: Option<&RuntimeSnapshot>) -> BalancerStatusResponse {
    let Some(snapshot) = snapshot else {
        return BalancerStatusResponse::default();
    };
    let mut health: BTreeMap<_, _> = snapshot
        .observatory()
        .into_iter()
        .flat_map(|observer| observer.readings())
        .map(|reading| {
            let tag = reading.tag;
            let health = match reading.health {
                ProbeHealth::Pending => BalancerHealth::Pending,
                ProbeHealth::Stale => BalancerHealth::Stale,
                ProbeHealth::Healthy => BalancerHealth::Healthy,
                ProbeHealth::Unreachable => BalancerHealth::Unreachable,
            };
            (
                tag.clone(),
                BalancerOutboundView {
                    tag,
                    health,
                    age_ms: reading.age.map(millis),
                    latency_ms: reading.rtt.map(millis),
                    samples: reading.samples.map(|window| window.total),
                    failures: reading.samples.map(|window| window.failed),
                },
            )
        })
        .collect();
    let mut activity = snapshot.balancer_activity();
    let groups = snapshot
        .balancers()
        .map(|(tag, group)| {
            let members: Vec<_> = group.members().map(str::to_string).collect();
            let fallback = group.fallback().map(str::to_string);
            for outbound in members.iter().chain(fallback.iter()) {
                health
                    .entry(outbound.clone())
                    .or_insert_with(|| BalancerOutboundView {
                        tag: outbound.clone(),
                        health: BalancerHealth::Unmonitored,
                        age_ms: None,
                        latency_ms: None,
                        samples: None,
                        failures: None,
                    });
            }
            let strategy = match group.strategy() {
                Strategy::Random => BalancerStrategyView::Random,
                Strategy::RoundRobin => BalancerStrategyView::RoundRobin,
                Strategy::LeastPing => BalancerStrategyView::LeastPing,
                Strategy::LeastLoad(_) => BalancerStrategyView::LeastLoad,
                Strategy::Failover => BalancerStrategyView::Failover,
            };
            BalancerGroupView {
                tag: tag.to_string(),
                strategy,
                members,
                fallback,
                last_selection: activity.remove(tag).map(selection_view),
            }
        })
        .collect();
    BalancerStatusResponse {
        generation: Some(snapshot.generation()),
        groups,
        outbounds: health.into_values().collect(),
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_client_core::Runtime;
    use ordonnanz_dns::{Pipeline, PipelineConfig};
    use ordonnanz_route::{
        Router,
        balancer::{Balancer, Membership, Outcome},
    };

    #[test]
    fn idle_reports_no_active_generation() {
        assert_eq!(read(None), BalancerStatusResponse::default());
    }

    #[test]
    fn reads_keep_unmonitored_members_and_do_not_advance_the_cursor() {
        let tags = vec!["a".to_string(), "b".to_string(), "backup".to_string()];
        let group = Balancer::compile(
            &tags,
            Membership::Members(&tags[..2]),
            Strategy::RoundRobin,
            Some("backup".to_string()),
        )
        .expect("group");
        let runtime = Runtime::with_balancers(
            Router::compile(&[], "pool").expect("router"),
            Pipeline::new(PipelineConfig::default()).expect("DNS"),
            BTreeMap::new(),
            BTreeMap::from([("pool".to_string(), group)]),
        );
        let snapshot = runtime.snapshot();
        assert_eq!(snapshot.select_balancer("pool"), Some(Outcome::Member("a")));

        let status = read(Some(&snapshot));
        assert_eq!(status.generation, Some(snapshot.generation()));
        assert_eq!(status.groups[0].fallback.as_deref(), Some("backup"));
        assert_eq!(status.groups[0].members, ["a", "b"]);
        assert_eq!(status.outbounds.len(), 3);
        assert!(
            status
                .outbounds
                .iter()
                .all(|outbound| outbound.health == BalancerHealth::Unmonitored)
        );
        assert_eq!(snapshot.select_balancer("pool"), Some(Outcome::Member("b")));
        assert!(read(Some(&snapshot)).groups[0].last_selection.is_none());
        assert_eq!(snapshot.choose_balancer("pool"), Some(Outcome::Member("a")));
        assert_eq!(
            read(Some(&snapshot)).groups[0].last_selection,
            Some(BalancerSelectionView::Member {
                outbound: "a".to_string()
            }),
        );
    }

    #[test]
    fn reports_a_backup_chosen_when_there_are_no_eligible_members() {
        let tags = vec!["a".to_string(), "backup".to_string()];
        let group = Balancer::compile(
            &tags,
            Membership::Members(&tags[..1]),
            Strategy::LeastPing,
            Some("backup".to_string()),
        )
        .expect("group");
        let runtime = Runtime::with_balancers(
            Router::compile(&[], "pool").expect("router"),
            Pipeline::new(PipelineConfig::default()).expect("DNS"),
            BTreeMap::new(),
            BTreeMap::from([("pool".to_string(), group)]),
        );
        let snapshot = runtime.snapshot();
        assert_eq!(
            snapshot.choose_balancer("pool"),
            Some(Outcome::Fallback("backup"))
        );
        assert_eq!(
            read(Some(&snapshot)).groups[0].last_selection,
            Some(BalancerSelectionView::Fallback {
                outbound: "backup".to_string()
            }),
        );
    }
}
