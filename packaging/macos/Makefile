# Run from the workspace root with a locally built, signed application.
APP ?= target/release/bundle/macos/ordonnanz.app
.PHONY: pkg
pkg:
	@set -eu; \
	out=target/release/bundle; \
	stage=$$(mktemp -d); \
	trap 'rm -rf "$$stage"' EXIT; \
	app="$$stage/root/Applications/ordonnanz.app"; \
	helper="$$stage/root/Library/PrivilegedHelperTools/org.ordonnanz.tun-helper"; \
	mkdir -p "$$stage/root/Applications" "$$stage/root/Library/PrivilegedHelperTools" "$$stage/scripts"; \
	ditto --noextattr --noacl --norsrc "$(APP)" "$$app"; \
	install -m 755 packaging/macos/scripts/postinstall "$$stage/scripts/postinstall"; \
	for name in ordonnanz-desktop ordonnanz ordonnanzd ordonnanz-helper ordonnanz-server ordonnanz-mcp; do \
	    bin="$$app/Contents/MacOS/$$name"; \
	    test -f "$$bin" && test ! -L "$$bin" && test -x "$$bin" || exit 1; \
	    chmod 755 "$$bin"; \
	done; \
	install -m 755 "$$app/Contents/MacOS/ordonnanz-helper" "$$helper"; \
	xattr -cr "$$stage/root" "$$stage/scripts"; \
	codesign --verify --deep --strict "$$app"; \
	test "$$(plutil -extract CFBundleIdentifier raw "$$app/Contents/Info.plist")" = org.ordonnanz.desktop; \
	version=$$(plutil -extract CFBundleShortVersionString raw "$$app/Contents/Info.plist"); \
	case "$$version" in ''|*[!0-9.]*) exit 1;; esac; \
	pkgbuild --root "$$stage/root" --install-location / --ownership recommended \
	    --identifier org.ordonnanz.desktop.pkg --version "$$version" \
	    --component-plist packaging/macos/components.plist --scripts "$$stage/scripts" \
	    "$$stage/installer.pkg" >/dev/null; \
	pkgutil --payload-files "$$stage/installer.pkg" > "$$stage/files"; \
	if grep -Eq '/\._|/\.DS_Store' "$$stage/files"; then echo 'Unexpected metadata in payload'; exit 1; fi; \
	pkgutil --expand-full "$$stage/installer.pkg" "$$stage/check"; \
	codesign --verify --deep --strict "$$stage/check/Payload/Applications/ordonnanz.app"; \
	cmp "$$helper" "$$stage/check/Payload/Library/PrivilegedHelperTools/org.ordonnanz.tun-helper"; \
	cmp packaging/macos/scripts/postinstall "$$stage/check/Scripts/postinstall"; \
	mv "$$stage/installer.pkg" "$$out/ordonnanz-$$version.pkg"; \
	echo "Unsigned local installer at $$out/ordonnanz-$$version.pkg"
