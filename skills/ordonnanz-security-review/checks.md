# Evidence by action

Run from a trusted checkout at the workspace root. Use a clean isolated checkout of
the proposed workspace revision for final verification. Review scripts
and build hooks before executing them. Use a separate target directory outside any
checkout containing untrusted build output. Keep raw logs private.

## Every update

- Complete the structure, history, secret and artifact review in SKILL.md. Run
  `git diff --cached --check` for every staged change. Check the actual outgoing
  commits again after commit creation. Verify that each edited component has a
  running acceptance test or an appropriate documentation-only validation below.
- For a Rust change run `cargo xtask test --locked -p PACKAGE` with the actual
  package and test affected callers. For changes across crates include each affected
  package. For changes to the workspace graph run Cargo metadata with the lockfile.
- For agent guidance validate skill frontmatter, relative links, discovery and an
  isolated rehearsal including a blocked case. For changes to canonical site input
  run `npm --prefix website run build` and inspect generated copies. A documentation
  check does not establish that unrelated runtime tests passed.

## Additional checks by affected surface

| Surface | Commands and observations |
| --- | --- |
| MCP | `cargo xtask test --locked -p ordonnanz-agent -p ordonnanz-mcp` and `cargo run --locked -p ordonnanz-mcp -- --eval`. Inspect actual stdio and loopback HTTP results. Evaluation uses scripted observations. |
| Control and contracts | `cargo xtask test --locked -p ordonnanz-control -p ordonnanz-config`. Regenerate affected contracts with `cargo xtask schema`, `cargo xtask openapi`, `npm --prefix ui/panel run api:types`, `cargo xtask tokens` or `cargo xtask bindings` as applicable. Review every resulting repository diff and rerun drift checks. |
| Front ends | `npm --prefix ui/panel test`, `npm --prefix ui/panel run test:e2e`, `npm --prefix ui/desktop run test:all`, `npm --prefix website run typecheck` and `npm --prefix website run build` for affected surfaces. Exercise relevant native, device and editor hosts. |
| Supply chain | Inspect lockfile changes, registries, scripts and transitive risk. Run `cargo deny check` and authorized `npm --prefix DIR audit --json` for each affected lockfile. npm audit sends dependency metadata to the registry. Check advisory freshness and scan failures. Include development dependencies used to build release output. |
| Linux and tunnels | Execute `tests/e2e/docker-linux.sh` on a trusted isolated runner with Docker, TUN and required capabilities. The container is privileged and mounts the checkout. Run the ignored privileged tests inside an appropriate Linux environment with `cargo xtask test --locked -p ordonnanz-platform -- --include-ignored`. Record actual tests run. |
| Packaging and protocols | Run `cargo xtask package --check` and `cargo xtask conformance`. Manifest checks establish availability only. Record platform installation, rollback, live reference and device tests separately. |

## Integration and release

Before marking workspace integration ready, require `cargo xtask check --strict`,
the Linux suites and applicable surface checks on the integrated revision. Private
review branches may supply CI evidence when the local runner lacks required hosts.
First pass the pre-push review and relevant local checks. Mark pending integration
checks explicitly and keep the change out of the release path until they pass.
For release readiness follow [release checks](../ordonnanz-release/SKILL.md),
including all fourteen criteria in the roadmap. Preserve exact command results and
the tested commit graph. Recheck after a merge, generated change or asset replacement.
