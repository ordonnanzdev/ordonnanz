//! G-05 QoS and DSCP: game-flow DSCP marking and queue-discipline command plan.

use serde::{Deserialize, Serialize};

use crate::profile::{Dscp, MarkScope, QosConfig, QueueKind};

/// Planned host-side QoS actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QosPlan {
    /// Numeric DSCP value (`0` when marking is disabled).
    pub dscp_value: u8,
    /// Marking scope.
    pub mark_scope: MarkScope,
    /// Queue discipline.
    pub queue: QueueKind,
    /// nftables ruleset marking game flows (empty when DSCP is `none`).
    pub nft_script: String,
    /// `tc qdisc` command arguments (empty for `none`).
    pub qdisc_commands: Vec<Vec<String>>,
    /// Human-readable queue advice.
    pub advice: String,
}

fn valid_interface(interface: &str) -> Result<(), String> {
    if interface.is_empty()
        || interface.len() > 32
        || !interface.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.' | ':')
        })
    {
        return Err(format!("invalid interface name `{interface}`"));
    }
    Ok(())
}

/// Build the nftables DSCP marking script and `tc qdisc` command plan.
///
/// # Errors
///
/// Returns an error for an invalid interface name, empty port list when marking is
/// enabled, or a port outside `1..=65535`.
pub fn plan_qos(interface: &str, config: &QosConfig, ports: &[u16]) -> Result<QosPlan, String> {
    valid_interface(interface)?;
    if config.dscp != Dscp::None && ports.is_empty() {
        return Err("DSCP marking needs at least one game port".to_string());
    }
    if ports.contains(&0) {
        return Err("game port must be in 1..=65535".to_string());
    }
    let dscp = config.dscp;
    let dscp_value = dscp.value();
    let nft_script = if dscp == Dscp::None {
        String::new()
    } else {
        let port_list = ports
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "table inet ordonnanz_qos\ndelete table inet ordonnanz_qos\ntable inet ordonnanz_qos {{\n  # mark_scope={} interface={interface}\n  chain output {{\n    type filter hook output priority mangle; policy accept;\n    meta mark 4242 ip dscp set {}\n    udp dport {{ {port_list} }} ip dscp set {}\n    tcp dport {{ {port_list} }} ip dscp set {}\n  }}\n}}\n",
            match config.mark_scope {
                MarkScope::Wan => "wan",
                MarkScope::Lan => "lan",
                MarkScope::Both => "both",
            },
            dscp.as_str(),
            dscp.as_str(),
            dscp.as_str(),
        )
    };
    let (qdisc_commands, advice) = match config.queue {
        QueueKind::FqCodel => (
            vec![vec![
                "tc".to_string(),
                "qdisc".to_string(),
                "replace".to_string(),
                "dev".to_string(),
                interface.to_string(),
                "root".to_string(),
                "handle".to_string(),
                "1:".to_string(),
                "fq_codel".to_string(),
            ]],
            "fq_codel keeps the host queue short; run the loaded test first to confirm the host is the bottleneck".to_string(),
        ),
        QueueKind::Cake => (
            vec![vec![
                "tc".to_string(),
                "qdisc".to_string(),
                "replace".to_string(),
                "dev".to_string(),
                interface.to_string(),
                "root".to_string(),
                "handle".to_string(),
                "1:".to_string(),
                "cake".to_string(),
                "diffserv4".to_string(),
            ]],
            "CAKE shapes and prioritises DSCP classes locally when the host is the bottleneck".to_string(),
        ),
        QueueKind::None => (
            Vec::new(),
            "queue management disabled; loaded latency may rise behind bulk transfers".to_string(),
        ),
    };
    Ok(QosPlan {
        dscp_value,
        mark_scope: config.mark_scope,
        queue: config.queue,
        nft_script,
        qdisc_commands,
        advice,
    })
}
