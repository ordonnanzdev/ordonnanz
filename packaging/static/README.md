# Static archive layout

`cargo xtask package --format static` writes a deterministic
`ordonnanz-<version>-<arch>.tar.gz` (fixed mtime/uid/gid, sorted entries) using the same
file layout as the system packages:

- `usr/bin/ordonnanz`, `usr/bin/ordonnanzd`, `usr/bin/ordonnanz-server`,
  `usr/bin/ordonnanz-mcp`
- `usr/libexec/ordonnanz-helper`
- `usr/lib/systemd/user/ordonnanzd.service`,
  `usr/lib/systemd/system/ordonnanz-helper.service`
- `etc/init.d/ordonnanzd`, `etc/init.d/ordonnanz-helper`
- `usr/share/polkit-1/actions/org.ordonnanz.Helper1.policy`
- `usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules`
- `usr/share/doc/ordonnanz/artifacts.json`

Install by extracting at `/` (or a temporary root for unprivileged inspection); uninstall
by removing the listed files. The archive is intended for musl/static builds and systems
without a distribution package manager.
