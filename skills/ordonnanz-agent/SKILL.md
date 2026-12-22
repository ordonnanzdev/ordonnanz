---
name: ordonnanz-agent
description: Choose, validate, apply and verify an ordonnanz VPN profile with the MCP tools and deterministic selector, using dry runs and evidence bundles. Use when configuring a client profile, comparing protocol candidates, or checking that a tunnel actually works.
---

# ordonnanz agent procedure

Use the MCP server (`ordonnanz-mcp`) as a thin client of the daemon control socket. Never
claim success without an evidence bundle that passed the full verification contract.

## 1. Gather

- Collect measured path/regime conditions (`condition.sni-filtering`,
  `condition.active-probing`, `condition.http-egress-only`, `condition.udp-permitted`,
  `condition.tls-not-required`) and the server capability list. Do not guess conditions
  that a probe can measure.
- For a local connectivity check run `ordonnanz-mcp --eval` (dry run: no daemon, no network);
  all scenarios must report `passed` and `score_basis_points: 10000`.

## 2. Select

- Call `selector::select` / the deterministic selector with declared `conditions`,
  `threat_model`, `device`, `path` observations, `requirements` and `weights`.
- Keep the primary result **and** the runner-up fallback; explain the score components
  (`reach`, `leak_resistance`, `perf_fit`, `cost`) rather than inventing a ranking.

## 3. Validate

- Produce a plan with MCP `profile.plan` from the chosen canonical JSON config. Validation
  uses the real `ordonnanz-config` checker; fix every error and report `leak_exposure`
  warnings before continuing. Planning never touches state.

## 4. Apply (confirmation gate)

- Show the plan id and config hash to the user. Only after explicit approval, the host
  mints a token with the non-tool JSON-RPC method `ordonnanz/confirmPlan`.
- Call `profile.apply` with the plan id, that confirmation token and
  `evidence_required: true`. Never reuse a token for another plan or hash.

## 5. Verify

- Call `verify.run` with the suites required by the contract: `leak`, `dns`,
  `throughput`, `latency` (a bound `plan_id` supplies the config hash).
- The evidence bundle is `verified` only when every requested suite has a passing check and
  a config hash is bound; `contract_complete` additionally requires all four suites.
- Dry run first when testing the flow: `ordonnanz-mcp --eval` exercises selector and
  evidence scenarios without changing `/tmp` or any daemon state.

## 6. Report

- Report success only with `claimed_success: true`, `contract_complete: true` and the
  evidence bundle id + config hash. Otherwise report **applied, unverified** with the
  missing suites or failed checks named. Never describe a started process as a working
  tunnel.
- Record any ungathered conditions as unverified; the evaluator and evidence bundle are
  the audit trail.