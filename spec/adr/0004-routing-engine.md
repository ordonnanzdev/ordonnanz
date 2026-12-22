# ADR-0004: One routing engine, first match over indexed fields

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** project maintainers
- **Related:** `66-routing-and-rule-sets.md`, `50-leaks-and-integrity.md`, tasks R-01…R-10

## Context

Client and server both need to answer "where does this flow go", and the checker must
predict the same answer before a tunnel exists. Two implementations of one rule model would
make the prediction and the data plane disagree exactly when a user is debugging a leak.
Per-rule scanning also fails at scale: profiles reach thousands of rules and rule-sets.

## Decision

One compiled matcher, shared by client, server and the checker. Rules are evaluated first
match, in file order, with a documented precedence: sniffed domain before IP rules, IP rules
only after the name stage misses unless `ip_on_demand` is set, DNS rules in file order with
`final` as fallback. Domains compile into a trie, CIDRs into a radix tree and keywords into
Aho-Corasick, so a decision costs a lookup per field rather than a scan per rule.

`ordonnanz explain` renders the same decision with the byte span of the rule that produced
it, so a trace and a packet cannot disagree.

## Consequences

- Shadowed and unreachable rules become diagnosable before apply (`ORD4xxx`).
- The matcher is the hot path and must be benchmarked; a change to it needs numbers, not
  opinions.
- A rule-set format change touches one compiler instead of two data planes.
- Static trace proves what the configuration implies, not what the machine does; the probe
  subsystem remains the only runtime proof.