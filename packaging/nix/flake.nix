{
  description = "ordonnanz native Rust VPN client and server core";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.flake-utils.url = "github:numtide/flake-utils";

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
      in {
        packages.default = pkgs.rustPlatform.buildRustPackage {
          pname = "ordonnanz";
          version = "@VERSION@";
          src = ../..;
          cargoLock.lockFile = ../../Cargo.lock;
          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = [ pkgs.sqlite ];
          cargoBuildFlags = [
            "-p" "ordonnanz-cli"
            "-p" "ordonnanz-daemon"
            "-p" "ordonnanz-helper"
            "-p" "ordonnanz-server"
            "-p" "ordonnanz-mcp"
          ];
          installPhase = `
            mkdir -p $out/bin $out/libexec $out/lib/systemd/user $out/lib/systemd/system
            mkdir -p $out/etc/init.d $out/share/polkit-1/actions $out/share/polkit-1/rules.d $out/share/doc/ordonnanz
            install -m755 target/release/ordonnanz $out/bin/ordonnanz
            install -m755 target/release/ordonnanzd $out/bin/ordonnanzd
            install -m755 target/release/ordonnanz-server $out/bin/ordonnanz-server
            install -m755 target/release/ordonnanz-mcp $out/bin/ordonnanz-mcp
            install -m755 target/release/ordonnanz-helper $out/libexec/ordonnanz-helper
            install -m644 packaging/systemd/user/ordonnanzd.service $out/lib/systemd/user/ordonnanzd.service
            install -m644 packaging/systemd/system/ordonnanz-helper.service $out/lib/systemd/system/ordonnanz-helper.service
            install -m755 packaging/openrc/ordonnanzd $out/etc/init.d/ordonnanzd
            install -m755 packaging/openrc/ordonnanz-helper $out/etc/init.d/ordonnanz-helper
            install -m644 packaging/polkit/org.ordonnanz.Helper1.policy $out/share/polkit-1/actions/org.ordonnanz.Helper1.policy
            install -m644 packaging/polkit/50-ordonnanz-helper.rules $out/share/polkit-1/rules.d/50-ordonnanz-helper.rules
            install -m644 packaging/artifacts.json $out/share/doc/ordonnanz/artifacts.json
          `;
          meta = with pkgs.lib; {
            description = "Native Rust VPN client and server core";
            license = licenses.agpl3Plus;
            platforms = platforms.all;
          };
        };
      });
}
