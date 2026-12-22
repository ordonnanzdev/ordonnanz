# OpenWrt platform package

OpenWrt integration ships as a feed package plus a netifd protocol handler:

- `ordonnanz.sh` installs to `/lib/netifd/proto/ordonnanz.sh` and implements
  `proto_ordonnanz_init_config`, `proto_ordonnanz_setup` and
  `proto_ordonnanz_teardown`, starting the helper/daemon under procd and activating the
  configured profile over the control socket.
- `ordonnanz.init` is a procd `/etc/init.d/ordonnanz` service with respawn supervision.
- `ordonnanz.config` is the sample UCI configuration (`/etc/config/ordonnanz`).
- `Makefile` is the OpenWrt package definition for the 25.12+ feed (musl, apk).

Constraints: builds are musl-only (no glibc-only dependencies and no dlopen of
glibc-linked objects), packages are produced per target architecture/feed, and UCI
options `peerdns`, `defaultroute` and `metric` are inherited from netifd; DNS stays
with the system resolver and the script never rewrites `/etc/resolv.conf`. OpenWrt
25.12 replaced opkg with apk, so upgrades must use Attended Sysupgrade rather than a blind
`apk upgrade`.

For a local cross-compile smoke check of the platform crate:

```bash
cargo check -p ordonnanz-platform --target x86_64-unknown-linux-musl
```

The feed build invokes `cargo build --release --locked --offline --target <musl-triple>`
with the OpenWrt SDK toolchain and installs the binaries, procd init script, netifd proto
handler and artifact metadata; LuCI is a separate package.
