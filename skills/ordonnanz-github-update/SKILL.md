---
name: ordonnanz-github-update
description: Update the Ordonnanz workspace and component repositories, push reviewed changes or prepare pull requests.
---

# Ordonnanz GitHub updates

## Purpose

Deliver reviewed component revisions in dependency order and leave a workspace
that another authorized maintainer can clone with exactly those revisions.

## When to use

Use for a requested GitHub update, workspace branch, pull request or merge. For a local review, stop before remote changes. Route tags,
assets and deployments to [release](../ordonnanz-release/SKILL.md).

## Preconditions

Confirm the authorized repositories, branch or PR, and intended action. Distinguish
commit, push, opening a PR, merging and changing visibility. Verify the authorized visibility before sending changes. Use the workspace root, a verified organization checkout and a trusted
version of [security review](../ordonnanz-security-review/SKILL.md).

## Workflow

1. **Inventory.** Review `git status --short --branch`, `git diff` and
   `git diff --cached` privately. Preserve unrelated changes.
2. **Verify the destination for each write.** Verify effective author and committer
   are `Ordonnanz <ordonnanzdev@proton.me>`, including environment overrides. Check
   `git var GIT_AUTHOR_IDENT` and `git var GIT_COMMITTER_IDENT` privately.
   Verify `gh api --hostname github.com user --jq .login` returns `ordonnanzdevaccount`.
   Confirm the actual Git credential helper uses this account. Check every expanded
   fetch and push URL, including rewrites, against the intended HTTPS repository
   under `github.com/ordonnanzdev`. Reject embedded credentials or extra destinations.
   Use `gh api --hostname github.com repos/ordonnanzdev/REPO --jq
   '[.full_name,.visibility,.archived,.permissions.push]'` with the actual repository.
   Require the expected name, authorized visibility, active state and write access.
   Keep credentials, raw configuration and unrestricted logs out of reports.
3. **Establish the base.** Fetch only the verified origin. Inspect the remote
   default branch, protection rules, upstream and divergence. Prepare a topic
   branch from the intended base in a clean checkout. Preserve pending changes
   and resolve unexpected divergence before continuing.
4. **Prepare the workspace change.** Review affected components and callers.
   Stage explicit paths, including any required tests, docs and generated
   output. Review the index, working tree, content and commit metadata. Run
   the security review and applicable checks before sending anything.
5. **Deliver the reviewed revision.** Verify the exact remote branch SHA after
   pushing. Deliver component commits before referencing their SHAs in the workspace.
   Open a PR only within scope, specify base and head, and wait for
   required checks and authorized integration. After squash or rebase, fetch
   and review the actual merged revision.
6. **Verify from a clean checkout.** Check out the reviewed SHA in a new directory.
   Initialize the three pinned submodules. Run `cargo metadata --locked --offline --format-version 1` with cached
   dependencies and the relevant smoke tests. Report access errors separately
   from code defects.

### Command pattern for one repository

Replace uppercase placeholders before execution. Run only authorized steps. Check
each exit status and compare the full object IDs before the next write.

```bash
git fetch origin
git status --short --branch
git add -- PATH_TO_REVIEWED_FILE
git diff --cached --check
git diff --cached --stat
# Stop for staged content and identity review before committing.
git commit -m "REVIEWED_SUMMARY"
git rev-parse HEAD
# Stop for the outgoing history review and authorization before pushing.
git push --set-upstream origin HEAD:refs/heads/TOPIC
git ls-remote --exit-code origin refs/heads/TOPIC
```

Between staging and committing inspect the full staged patch privately. Between
commit and push recheck outgoing history and the security decision. For a PR use
`gh pr create --repo ordonnanzdev/REPO --base BASE --head TOPIC --title TITLE --body-file NOTES`
with reviewed notes, then `gh pr checks NUMBER --repo ordonnanzdev/REPO`. Never merge
on a failed, pending or missing required check.

## Rules

- Never use blanket staging, force pushes, hook bypasses, or a credential copied
  into a URL, file or command argument.
- After a timeout, read the remote ref and any existing PR before retrying. Stop
  on unexpected changes.
- CI checkout uses the scoped repository token with contents read access.

## Common mistakes

A green check for one component covers only that component. Use the workspace
checks for changes that affect integration.

## Validation

Report repository, branch, full local and remote SHA, verified visibility, PR and CI
state, and clean-checkout result. Distinguish local, pushed, merged and deployed
states. Report pending checks and unrelated dirty paths left untouched.
