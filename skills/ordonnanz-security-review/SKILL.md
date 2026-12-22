---
name: ordonnanz-security-review
description: Review an Ordonnanz change or delivery candidate for security. Use for architecture and trust-boundary reviews and before every push, PR, tag, release, deployment or external artifact upload.
---

# Ordonnanz security review

## Purpose

Decide whether the exact proposed change is safe to deliver. A review can end with
a blocked decision. It grants no authority to send code or publish findings.

## When to use

Run before every external delivery, including private updates, documentation, agent
instructions, workflow changes, generated output and retries with a changed candidate.
For a requested audit, state the scope and report gaps even if no delivery is planned.

## Preconditions

Work from the workspace root with the relevant components initialized. Read the
trusted versions of AGENTS.md, SECURITY.md, docs/security-review.md, the applicable
ADRs and acceptance tests. Use prior audits as background. Record the action, target,
base and candidate commit IDs for each repository. For local edits, identify the
index and working tree separately. Keep evidence in a restricted location.

## Workflow

1. **Inventory each repository.** Inspect `git status --short --branch`,
   `git diff` and `git diff --cached`. Check untracked files, changed modes,
   generated outputs and workflows across all affected workspace components.
2. **Review the whole outgoing history.** In each repository compare the fetched
   destination with the candidate. Use `git log --format=%H BASE..HEAD`,
   `git diff --stat BASE HEAD`, `git diff --check BASE HEAD` and inspect the actual
   patch and intervening commits privately. Replace BASE with the verified revision.
   For a first push review all reachable commits, the initial tree and every artifact.
   A clean final diff can still contain sensitive data in older commits.
3. **Trace the code before running it.** Draw the path from each changed entry point
   through parsing, authentication, authorization, validation and side effects to
   storage, logs and responses. Check callers and downstream consumers in other
   components. Record what runs with elevated privileges, what can leave the device
   and how denial, cancellation, crash and rollback behave. Apply the
   [boundary checklist](boundaries.md) to all affected paths. For documentation
   follow the commands, generated copies, links and publishing workflows.
4. **Check content and provenance.** Review tracked files, the staged tree, outgoing
   commits, trailers, tags, lockfiles, binaries, archives, screenshots, source maps,
   build paths, diagnostic bundles and release notes. Inspect nested archives safely
   in isolation. Check for credentials, real profiles, local state, unintended
   attribution, unapproved external code and missing license notices. Keep required
   third-party attribution. Never print matching values or upload source to a scanner.
5. **Run local secret checks.** For each repository run `gitleaks git --redact=100
   --log-opts="BASE..HEAD" .` using the actual base, or `gitleaks git --redact=100
   --log-opts="HEAD" .` for initial history. Also run `gitleaks dir --redact=100 DIR`
   on a clean export of the candidate and each unpacked delivery directory. Review
   scanner configuration and exclusions against the trusted base. Triage each match
   privately, retaining only rule, location, reason and disposition. A fixture needs
   proof of synthetic origin. Missing tools, partial scans and scanner errors are gaps.
6. **Verify behavior.** Run the [check matrix](checks.md) for the intended action.
   Check a valid case, a denial and a failure path for each changed security control.
   Verify persistent effects through an independent read. Use synthetic data,
   isolated services and disposable credentials. Never probe production to prove a fix.
7. **Bind the decision to the result.** Recheck the staged tree, actual commit IDs,
   source tree and final asset digests after formatting, generation, signing or
   merging. Repeat impacted checks. Return the decision below to the calling workflow.

## Rules

Block delivery for unexpected destinations, unreviewed content, missing required
evidence, failed gates, exposed secrets, unexplained scanner matches, authorization
or leak-control regressions, unresolved critical or high findings, or unverifiable
artifact provenance. Record other risks with impact, owner and mitigation. Escalate
uncertain impact for review before proceeding. Never weaken tests, hide findings,
disable hooks or mark an unavailable platform as passed.

If a credential might have escaped, stop distribution, restrict access to evidence,
notify the maintainer privately and arrange revocation and rotation through the
authorized owner. Check prior commits, artifacts, caches and logs. Removing the latest
copy alone leaves older copies. Coordinate any history repair separately.

## Common mistakes

- A root diff only shows component pointers. Check the code behind them.
- A successful build can still package credentials or an unintended binary.
- A test run on a dirty checkout can exercise a different tree than the one shipped.

## Validation

Return a concise private review record with these fields. Use `PASS` only for the
specified action and verified scope. Use `BLOCKED` when a required check is incomplete.

| Field | Evidence |
| --- | --- |
| Scope | Action, target, repository, base, candidate, changed paths and asset hashes |
| Structure | Entry points, trust boundaries, privileges, effects and failure behavior |
| Findings | Severity, location, impact, remedy, disposition and regression test |
| Checks | Exact sanitized commands, environment, outcomes, skipped items and reasons |
| Decision | PASS or BLOCKED, remaining risks, responsible reviewer and next safe action |
