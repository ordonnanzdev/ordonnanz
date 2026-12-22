# Run from the workspace root with a locally built, signed application.
OUT ?= target/release/bundle
APP ?= target/release/bundle/macos/ordonnanz.app
.DEFAULT_GOAL := pkg
.PHONY: pkg sign-local
# Local builds only. Sign inside out so the extension keeps its own sandbox.
sign-local:
	@set -eu; \
	app="$(APP)"; \
	codesign --force --sign - --entitlements apps/ordonnanz-desktop/macos/Widgets/OrdonnanzWidgets.entitlements \
	    "$$app/Contents/PlugIns/OrdonnanzWidgets.appex"; \
	codesign --force --sign - "$$app"; \
	codesign --verify --deep --strict "$$app"

pkg:
	@set -eu; \
	out="$(OUT)"; mkdir -p "$$out"; \
	stage=$$(mktemp -d); \
	trap 'rm -rf "$$stage"' EXIT; \
	verify_widget() { \
	    widget="$$1/Contents/PlugIns/OrdonnanzWidgets.appex"; \
	    test "$$(plutil -extract CFBundleIdentifier raw "$$widget/Contents/Info.plist")" = org.ordonnanz.desktop.widgets; \
	    codesign --verify --strict "$$widget"; \
	    codesign -d --entitlements - --xml "$$widget" > "$$stage/widget.plist" 2>/dev/null; \
	    if [ "$$(/usr/libexec/PlistBuddy -c 'Print :com.apple.security.app-sandbox' "$$stage/widget.plist" 2>/dev/null)" != true ]; then \
	        echo 'Missing WidgetKit sandbox entitlement' >&2; exit 1; \
	    fi; \
	}; \
	app="$$stage/root/Applications/ordonnanz.app"; \
	helper="$$stage/root/Library/PrivilegedHelperTools/org.ordonnanz.tun-helper"; \
	mkdir -p "$$stage/root/Applications" "$$stage/root/Library/PrivilegedHelperTools" "$$stage/scripts"; \
	ditto --noextattr --noacl --norsrc "$(APP)" "$$app"; \
	for script in preinstall archive-previous postinstall; do \
	    install -m 755 "packaging/macos/scripts/$$script" "$$stage/scripts/$$script"; \
	done; \
	for name in ordonnanz-desktop ordonnanz ordonnanzd ordonnanz-helper ordonnanz-server ordonnanz-mcp; do \
	    bin="$$app/Contents/MacOS/$$name"; \
	    test -f "$$bin" && test ! -L "$$bin" && test -x "$$bin" || exit 1; \
	    chmod 755 "$$bin"; \
	done; \
	install -m 755 "$$app/Contents/MacOS/ordonnanz-helper" "$$helper"; \
	xattr -cr "$$stage/root" "$$stage/scripts"; \
	codesign --verify --deep --strict "$$app"; \
	verify_widget "$$app"; \
	test "$$(plutil -extract CFBundleIdentifier raw "$$app/Contents/Info.plist")" = org.ordonnanz.desktop; \
	version=$$(plutil -extract CFBundleShortVersionString raw "$$app/Contents/Info.plist"); \
	case "$$version" in ''|*[!0-9.]*) exit 1;; esac; \
	pkgbuild --root "$$stage/root" --install-location / --ownership recommended \
	    --identifier org.ordonnanz.desktop.pkg --version "$$version" \
	    --component-plist packaging/macos/components.plist --scripts "$$stage/scripts" \
	    "$$stage/desktop.pkg" >/dev/null; \
	pkgutil --payload-files "$$stage/desktop.pkg" > "$$stage/files"; \
	if grep -Eq '/\._|/\.DS_Store' "$$stage/files"; then echo 'Unexpected metadata in payload'; exit 1; fi; \
	arch=$$(lipo -archs "$$app/Contents/MacOS/ordonnanz-desktop"); \
	case "$$arch" in arm64|x86_64) ;; "arm64 x86_64"|"x86_64 arm64") arch=x86_64,arm64;; *) exit 1;; esac; \
	sed -e "s/@VERSION@/$$version/g" -e "s/@ARCH@/$$arch/g" packaging/macos/distribution.xml > "$$stage/Distribution"; \
	productbuild --distribution "$$stage/Distribution" --resources packaging/macos/resources \
	    --package-path "$$stage" "$$stage/installer.pkg" >/dev/null; \
	pkgutil --expand-full "$$stage/installer.pkg" "$$stage/check"; \
	for page in welcome conclusion; do \
	    cmp "packaging/macos/resources/$$page.html" "$$stage/check/Resources/$$page.html"; \
	done; \
	component="$$stage/check/desktop.pkg"; \
	codesign --verify --deep --strict "$$component/Payload/Applications/ordonnanz.app"; \
	verify_widget "$$component/Payload/Applications/ordonnanz.app"; \
	cmp "$$helper" "$$component/Payload/Library/PrivilegedHelperTools/org.ordonnanz.tun-helper"; \
	for script in preinstall archive-previous postinstall; do \
	    cmp "packaging/macos/scripts/$$script" "$$component/Scripts/$$script"; \
	done; \
	mv "$$stage/installer.pkg" "$$out/ordonnanz-$$version.pkg"; \
	echo "Unsigned local installer at $$out/ordonnanz-$$version.pkg"
