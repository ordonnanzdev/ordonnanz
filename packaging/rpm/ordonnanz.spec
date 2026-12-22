# The Cargo release profile builds without debug information.
%global debug_package %{nil}

Name:           ordonnanz
Version:        @VERSION@
Release:        1%{?dist}
Summary:        Native Rust VPN client and server core
License:        AGPL-3.0-or-later
URL:            https://github.com/ordonnanzdev/ordonnanz
Source0:        %{name}-%{version}.tar.gz
BuildRequires:  cargo rust gcc
Requires:       (iproute2 or iproute)
Requires:       nftables
Recommends:     polkit ca-certificates openresolv
Requires(pre):  (shadow-utils or shadow)
Requires(post): systemd
Requires(preun): systemd

%description
ordonnanz provides a native Rust VPN client and server core, a persistent
control daemon, a privileged TUN helper, a CLI and an MCP configuration
interface.

%prep
%autosetup

%build
cargo build --release --locked -p ordonnanz-cli -p ordonnanz-daemon -p ordonnanz-helper -p ordonnanz-server -p ordonnanz-mcp

%install
install -D -m 0755 target/release/ordonnanz %{buildroot}/usr/bin/ordonnanz
install -D -m 0755 target/release/ordonnanzd %{buildroot}/usr/bin/ordonnanzd
install -D -m 0755 target/release/ordonnanz-server %{buildroot}/usr/bin/ordonnanz-server
install -D -m 0755 target/release/ordonnanz-mcp %{buildroot}/usr/bin/ordonnanz-mcp
install -D -m 0755 target/release/ordonnanz-helper %{buildroot}/usr/libexec/ordonnanz-helper
install -D -m 0644 packaging/systemd/user/ordonnanzd.service %{buildroot}/usr/lib/systemd/user/ordonnanzd.service
install -D -m 0644 packaging/systemd/system/ordonnanz-helper.service %{buildroot}/usr/lib/systemd/system/ordonnanz-helper.service
install -D -m 0644 packaging/polkit/org.ordonnanz.Helper1.policy %{buildroot}/usr/share/polkit-1/actions/org.ordonnanz.Helper1.policy
install -D -m 0644 packaging/polkit/50-ordonnanz-helper.rules %{buildroot}/usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules
install -D -m 0644 packaging/artifacts.json %{buildroot}/usr/share/doc/ordonnanz/artifacts.json

%pre
getent group ordonnanz-helper >/dev/null 2>&1 || groupadd --system ordonnanz-helper
getent passwd ordonnanz-helper >/dev/null 2>&1 || useradd --system --gid ordonnanz-helper --no-create-home --shell /sbin/nologin ordonnanz-helper
getent group ordonnanz >/dev/null 2>&1 || groupadd --system ordonnanz
getent passwd ordonnanz >/dev/null 2>&1 || useradd --system --gid ordonnanz --no-create-home --shell /sbin/nologin ordonnanz

%post
install -d -m 0755 -o root -g root /etc/ordonnanz
install -d -m 0750 -o ordonnanz -g ordonnanz /etc/ordonnanz/profiles
install -d -m 0700 -o ordonnanz -g ordonnanz /var/lib/ordonnanz
install -d -m 0700 -o ordonnanz-helper -g ordonnanz-helper /var/lib/ordonnanz-helper
%systemd_post ordonnanz-helper.service
if [ "$1" -eq 1 ]; then
    systemctl try-restart ordonnanz-helper.service >/dev/null 2>&1 || :
fi

%preun
%systemd_preun ordonnanz-helper.service

%postun
%systemd_postun ordonnanz-helper.service

%files
/usr/bin/ordonnanz
/usr/bin/ordonnanzd
/usr/bin/ordonnanz-server
/usr/bin/ordonnanz-mcp
/usr/libexec/ordonnanz-helper
/usr/lib/systemd/user/ordonnanzd.service
/usr/lib/systemd/system/ordonnanz-helper.service
/usr/share/polkit-1/actions/org.ordonnanz.Helper1.policy
/usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules
/usr/share/doc/ordonnanz/artifacts.json
