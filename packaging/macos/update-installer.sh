#!/bin/bash
# Prepare, open, and finish a local unsigned Ordonnanz macOS update.
#
# Usage: bash ./update-installer.sh [--prepare-only] [PKG]
# The PKG defaults to the only matching installer beside this script.
set -euo pipefail

if [[ $(/usr/bin/uname -s) != Darwin ]]; then
    printf 'This script runs on macOS only.\n' >&2
    exit 1
fi

script_dir=$(cd -P -- "$(/usr/bin/dirname -- "${BASH_SOURCE[0]}")" && pwd)
app_dir=${ORDONNANZ_APP:-/Applications/ordonnanz.app}
desktop_bin="$app_dir/Contents/MacOS/ordonnanz-desktop"
daemon_bin="$app_dir/Contents/MacOS/ordonnanzd"
cli_bin="$app_dir/Contents/MacOS/ordonnanz"
prepare_only=0
package=""
live_update_dir=""
live_update_cli=""
live_update_transaction=""
live_update_started=0

usage() {
    printf 'Usage: %s [--prepare-only] [PKG]\n' "${BASH_SOURCE[0]}" >&2
    printf 'Verifies the package beside this script, clears download quarantine, keeps an active\n' >&2
    printf 'supported TUN connection up with Live Update when possible, opens the PKG in Installer,\n' >&2
    printf 'and reopens the updated app afterward.\n' >&2
    printf 'Use --prepare-only to stop after the checksum and quarantine checks.\n' >&2
}

parse_arguments() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)
                usage
                exit 0
                ;;
            --prepare-only)
                prepare_only=1
                shift
                ;;
            --)
                shift
                while [[ $# -gt 0 ]]; do
                    if [[ -n "$package" ]]; then
                        usage
                        exit 2
                    fi
                    package=$1
                    shift
                done
                ;;
            -*)
                printf 'Unknown option: %s\n' "$1" >&2
                usage
                exit 2
                ;;
            *)
                if [[ -n "$package" ]]; then
                    usage
                    exit 2
                fi
                package=$1
                shift
                ;;
        esac
    done

    if [[ -z "$package" ]]; then
        shopt -s nullglob
        packages=()
        for candidate in "$script_dir"/ordonnanz-*.pkg; do
            if [[ -f "$candidate" && ! -L "$candidate" ]]; then
                packages+=("$candidate")
            fi
        done
        if [[ ${#packages[@]} -eq 0 ]]; then
            printf 'No Ordonnanz macOS PKG found beside this script. Put the downloaded PKG in the same folder and try again.\n' >&2
            exit 1
        fi
        if [[ ${#packages[@]} -eq 1 ]]; then
            package=${packages[0]}
        else
            host_arch=$(/usr/bin/uname -m)
            matches=()
            for candidate in "${packages[@]}"; do
                name=${candidate##*/}
                case "$host_arch:$name" in
                    arm64:*arm64*) matches+=("$candidate") ;;
                    x86_64:*x64*|x86_64:*x86_64*) matches+=("$candidate") ;;
                esac
            done
            if [[ ${#matches[@]} -eq 1 ]]; then
                package=${matches[0]}
            else
                printf 'Multiple Ordonnanz PKGs found beside this script. Pass the one to install:\n' >&2
                for candidate in "${packages[@]}"; do
                    printf '  %s\n' "${candidate##*/}" >&2
                done
                exit 2
            fi
        fi
    fi

    if [[ ! -f "$package" || -L "$package" || ! -r "$package" ]]; then
        printf 'Cannot read the PKG: %s\n' "$package" >&2
        exit 1
    fi
    package=$(cd -P -- "$(/usr/bin/dirname -- "$package")" && pwd)/$(/usr/bin/basename -- "$package")
}

verify_checksum() {
    local package=$1
    local sum_file sum_name expected actual
    sum_file="$(/usr/bin/dirname -- "$package")/SHA256SUMS.txt"
    sum_name=${package##*/}
    if [[ ! -f "$sum_file" ]]; then
        printf 'No SHA256SUMS.txt beside the package; skipping checksum verification.\n' >&2
        return 0
    fi
    expected=$(/usr/bin/awk -v file="$sum_name" \
        '$2 == file || $2 == "*" file { print tolower($1); exit }' "$sum_file")
    if [[ -z "$expected" ]]; then
        printf 'SHA256SUMS.txt does not list %s.\n' "$sum_name" >&2
        return 1
    fi
    actual=$(/usr/bin/shasum -a 256 "$package" | /usr/bin/awk '{ print tolower($1) }')
    if [[ "$actual" != "$expected" ]]; then
        printf 'Checksum mismatch for %s.\nExpected: %s\nActual:   %s\n' \
            "$sum_name" "$expected" "$actual" >&2
        return 1
    fi
    printf 'Verified SHA-256 for %s.\n' "$sum_name"
}

prepare_quarantine() {
    local package=$1 sum_name attributes
    sum_name=${package##*/}
    if ! attributes=$(/usr/bin/xattr "$package" 2>/dev/null); then
        printf 'Could not read the macOS attributes for %s. Check that you can access the PKG.\n' "$sum_name" >&2
        return 1
    fi
    if /usr/bin/grep -Fxq com.apple.quarantine <<< "$attributes"; then
        if ! /usr/bin/xattr -d com.apple.quarantine "$package" 2>/dev/null; then
            printf 'Could not remove the macOS quarantine flag from %s. Check that you can modify the PKG.\n' "$sum_name" >&2
            return 1
        fi
        printf 'Removed the macOS quarantine flag from %s.\n' "$sum_name"
    else
        printf 'No macOS quarantine flag on %s.\n' "$sum_name"
    fi
}

hash_file() {
    if [[ -f "$1" ]]; then
        /usr/bin/shasum -a 256 "$1" 2>/dev/null | /usr/bin/awk '{ print $1 }'
    fi
}

receipt_time() {
    /usr/bin/pkgutil --pkg-info org.ordonnanz.desktop.pkg 2>/dev/null \
        | /usr/bin/awk '/^install-time: / { print $2; exit }' || true
}

running_pids() {
    local executable=$1 exclude=${2:-}
    /bin/ps -axo pid=,command= | /usr/bin/awk -v executable="$executable" -v exclude="$exclude" '
        {
            command = substr($0, index($0, $2))
            if (command != executable && substr(command, 1, length(executable) + 1) != executable " ") {
                next
            }
            if (exclude != "" && index(command, exclude) > 0) {
                next
            }
            print $1
        }'
}

agent_running() {
    /bin/ps -axo pid=,command= | /usr/bin/awk -v executable="$desktop_bin" -v flag="--native-surfaces-agent" '
        {
            command = substr($0, index($0, $2))
            if (command != executable && substr(command, 1, length(executable) + 1) != executable " ") {
                next
            }
            if (index(command, flag) > 0) {
                found = 1
                exit
            }
        }
        END { exit found ? 0 : 1 }'
}

connection_state() {
    "$cli_bin" status 2>/dev/null | /usr/bin/awk '/^state: / { print $2; exit }'
}

cleanup_live_update() {
    if [[ -n "$live_update_dir" && -d "$live_update_dir" ]]; then
        /bin/rm -rf "$live_update_dir"
    fi
}

copy_cli_for_update() {
    if [[ ! -x "$cli_bin" ]]; then
        return 1
    fi
    live_update_dir=$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/ordonnanz-update.XXXXXX") || return 1
    /bin/cp "$cli_bin" "$live_update_dir/ordonnanz" || return 1
    /bin/chmod 700 "$live_update_dir/ordonnanz" || return 1
    live_update_cli="$live_update_dir/ordonnanz"
}

live_update_supported() {
    local help
    [[ -x "$live_update_cli" ]] || return 1
    help=$("$live_update_cli" --help 2>/dev/null) || return 1
    /usr/bin/grep -Eq '^[[:space:]]+live-update([[:space:]]|$)' <<< "$help"
}

new_live_transaction() {
    local value
    value=$(/usr/bin/uuidgen 2>/dev/null) || return 1
    value=$(printf '%s' "$value" | /usr/bin/tr -d '-' | /usr/bin/tr '[:upper:]' '[:lower:]')
    if [[ ! "$value" =~ ^[0-9a-f]{32}$ ]]; then
        return 1
    fi
    printf '%s\n' "$value"
}

run_live_step() {
    local action=$1
    "$live_update_cli" live-update "$live_update_transaction" "$action" >/dev/null 2>&1
}

abort_live_handoff() {
    if [[ "$live_update_started" -eq 1 && -n "$live_update_cli" && -n "$live_update_transaction" ]]; then
        "$live_update_cli" live-update "$live_update_transaction" abort >/dev/null 2>&1 || true
    fi
    live_update_started=0
}

prepare_live_update() {
    local state
    state=$(connection_state || true)
    [[ "$state" == "active" ]] || return 1
    # A running GUI desktop keeps the core alive only when the surfaces agent owns
    # the background worker during app quit.
    if [[ -n "$(running_pids "$desktop_bin" "--native-surfaces-agent")" ]] && ! agent_running; then
        return 1
    fi
    copy_cli_for_update || return 1
    live_update_supported || return 1
    live_update_transaction=$(new_live_transaction) || return 1
    if ! run_live_step prepare; then
        # The daemon may have switched before the CLI lost its reply.
        "$live_update_cli" live-update "$live_update_transaction" abort >/dev/null 2>&1 || true
        live_update_started=0
        return 1
    fi
    live_update_started=1
    return 0
}

installed_bundle_version() {
    local version
    version=$(/usr/bin/plutil -extract CFBundleShortVersionString raw "$app_dir/Contents/Info.plist" 2>/dev/null) || return 1
    version=${version//$'\n'/}
    if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        return 1
    fi
    printf '%s\n' "$version"
}

promote_live_update() {
    local version
    if ! version=$(installed_bundle_version); then
        abort_live_handoff
        return 1
    fi
    if run_live_step "$version"; then
        live_update_started=0
        return 0
    fi
    abort_live_handoff
    return 1
}

open_installer_wait() {
    /usr/bin/open -W "$1"
}

close_running_desktop() {
    local deadline
    if [[ -z "$(running_pids "$desktop_bin" "--native-surfaces-agent")" ]]; then
        return 0
    fi
    if ! /usr/bin/osascript -e 'tell application id "org.ordonnanz.desktop" to quit' >/dev/null 2>&1; then
        if ! /usr/bin/osascript -e 'tell application "ordonnanz" to quit' >/dev/null 2>&1; then
            return 1
        fi
    fi
    deadline=$((SECONDS + 25))
    while [[ -n "$(running_pids "$desktop_bin" "--native-surfaces-agent")" ]]; do
        if (( SECONDS >= deadline )); then
            return 1
        fi
        /bin/sleep 0.2
    done
    return 0
}

quit_running_app() {
    local status deadline
    if [[ -z "$(running_pids "$desktop_bin" "--native-surfaces-agent")" ]]; then
        return 0
    fi
    was_connected=0
    if [[ -x "$cli_bin" ]]; then
        status=$("$cli_bin" status 2>/dev/null || true)
        if /usr/bin/grep -Eq '^state: (active|starting)' <<< "$status"; then
            was_connected=1
        fi
    fi
    printf 'Closing Ordonnanz so the update replaces the running desktop and core.\n'
    if [[ $was_connected -eq 1 ]]; then
        printf 'The active connection will return when the app reopens if Reconnect automatically is on.\n'
    fi
    printf 'If macOS asks for permission to control Ordonnanz, allow it.\n'
    if ! close_running_desktop; then
        printf 'Could not ask Ordonnanz to quit. Quit it from the menu bar and run this script again.\n' >&2
        return 1
    fi
    deadline=$((SECONDS + 10))
    while [[ -n "$(running_pids "$daemon_bin")" ]]; do
        if (( SECONDS >= deadline )); then
            printf 'The previous core stayed running in the background. The new app will offer to update it if needed.\n'
            break
        fi
        /bin/sleep 0.2
    done
    return 0
}

open_app() {
    if [[ ! -d "$app_dir" ]]; then
        printf 'Ordonnanz is not installed at %s.\n' "$app_dir" >&2
        return 1
    fi
    /usr/bin/open "$app_dir"
}

restart_after_live_update() {
    local deadline
    if [[ -z "$(running_pids "$desktop_bin" "--native-surfaces-agent")" ]]; then
        open_app || return 1
        return 0
    fi
    if ! agent_running || ! close_running_desktop; then
        printf 'The core is updated and the connection stays up. Quit and reopen Ordonnanz to show the new app interface.\n'
        return 0
    fi
    deadline=$((SECONDS + 3))
    while [[ -z "$(running_pids "$daemon_bin")" ]] && (( SECONDS < deadline )); do
        /bin/sleep 0.1
    done
    if [[ -n "$(running_pids "$daemon_bin")" ]]; then
        printf 'The core stayed running while the desktop window closed.\n'
    else
        printf 'The app closed its core with the desktop window. Reopening the updated app.\n' >&2
    fi
    open_app || return 1
    return 0
}

main() {
    local before_desktop before_daemon before_receipt
    local after_desktop after_daemon after_receipt
    local live_mode=0

    parse_arguments "$@"
    verify_checksum "$package"
    prepare_quarantine "$package"
    if [[ $prepare_only -eq 1 ]]; then
        printf 'The installer is ready to open.\n'
        return 0
    fi
    trap cleanup_live_update EXIT

    was_connected=0
    before_desktop=$(hash_file "$desktop_bin")
    before_daemon=$(hash_file "$daemon_bin")
    before_receipt=$(receipt_time)

    if prepare_live_update; then
        live_mode=1
        printf 'Prepared Live Update. The active connection stays up while Installer runs.\n'
    else
        abort_live_handoff
        printf 'Live Update is unavailable for this session; closing Ordonnanz for a standard update.\n'
        if ! quit_running_app; then
            return 1
        fi
    fi

    printf 'Opening %s in Installer. Complete the installation, then close Installer.\n' "${package##*/}"
    printf 'This script will reopen ordonnanz automatically after Installer closes.\n'
    if ! open_installer_wait "$package"; then
        if [[ $live_mode -eq 1 ]]; then
            abort_live_handoff
            printf 'Installer did not complete normally. The running app and connection were left unchanged.\n' >&2
        else
            printf 'Installer did not complete normally. Reopening the existing Ordonnanz app.\n' >&2
            open_app || true
        fi
        return 1
    fi

    after_desktop=$(hash_file "$desktop_bin")
    after_daemon=$(hash_file "$daemon_bin")
    after_receipt=$(receipt_time)
    if [[ "$after_desktop" == "$before_desktop" \
        && "$after_daemon" == "$before_daemon" \
        && "$after_receipt" == "$before_receipt" ]]; then
        if [[ $live_mode -eq 1 ]]; then
            abort_live_handoff
            printf 'Installation was cancelled or did not replace Ordonnanz. The running app and connection were left unchanged.\n' >&2
        else
            printf 'Installation was cancelled or did not replace Ordonnanz. Reopening the existing app.\n' >&2
            open_app || true
        fi
        return 1
    fi

    if [[ $live_mode -eq 1 ]]; then
        if promote_live_update; then
            printf 'Ordonnanz was updated with Live Update. Reopening the new app interface.\n'
            if ! restart_after_live_update; then
                return 1
            fi
            if [[ "$(connection_state || true)" == "active" ]]; then
                printf 'The active connection stayed up during the update.\n'
            fi
            return 0
        fi
        printf 'Installation completed, but Live Update could not promote the new worker. Reopening the updated app.\n' >&2
        restart_after_live_update || true
        return 1
    fi

    printf 'Ordonnanz was updated. Reopening the new version.\n'
    if ! open_app; then
        return 1
    fi
    if [[ $was_connected -eq 1 ]]; then
        printf 'If Reconnect automatically is off, reconnect your profile in Connection.\n'
    fi
    return 0
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
