#!/usr/bin/env bash
set +x
set +a
set -euo pipefail
unset token
export LC_ALL=C
shopt -u nocasematch

die() { printf '%s\n' "$1" >&2; exit 1; }
valid_onion() { [[ $1 =~ ^[a-z2-7]{56}\.onion$ ]]; }
base64url() { base64 | tr '/+' '_-' | tr -d '=\r\n'; }
valid_token() {
    [[ -n $token && $token != *[!A-Za-z0-9_-]* ]] && (( ${#token} % 4 != 1 ))
}

read_container() { docker compose --profile lnd exec -T "$@"; }
render_qr() { uvx --from 'qrcode==8.2' qr --ascii; }

pair() {
    local name=$1 host token
    [[ $name =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*\.macaroon$ ]] ||
        die 'Choose a .macaroon filename in the signet wallet directory.'
    if [[ $name == admin.macaroon ]]; then
        printf '%s\n' 'Warning: admin.macaroon grants full control of the unlocked signet wallet.' >&2
    fi

    host=$(read_container tor cat /var/lib/tor/zeus-lnd/hostname) ||
        die 'Could not read the Zeus onion hostname. Check the Tor overlay.'
    valid_onion "$host" || die 'Invalid v3 onion hostname.'

    # Read a regular file within the wallet directory. An alias for the admin
    # file (including on a case-insensitive bind mount) must not bypass the warning.
    # shellcheck disable=SC2016 # The container shell expands its own $1.
    token=$(read_container lnd sh -ec '
        cd /root/.lnd/data/chain/bitcoin/signet
        [ -f "$1" ] && [ ! -L "$1" ] || exit 1
        if [ "$1" != admin.macaroon ] && [ "$1" -ef admin.macaroon ]; then exit 1; fi
        exec cat "$1"
    ' sh "$name" | base64url) || die 'Could not read the selected signet macaroon.'
    valid_token || die 'Empty or invalid signet credential.'

    # Bash builtin and a pipe: the credential never enters a process argument.
    builtin printf 'lndconnect://%s:8080?macaroon=%s' "$host" "$token" | render_qr
}

self_test() {
    local host_fixture token reason
    host_fixture=$(printf '%056d' 0 | tr 0 a).onion
    valid_onion "$host_fixture"
    for bad in example.com "A${host_fixture:1}" "${host_fixture:1}" "0${host_fixture:1}"; do
        if valid_onion "$bad"; then die 'FAIL onion validation'; fi
    done
    token=$(printf '\373\377' | base64url)
    [[ $token == -_8 ]] || die 'FAIL base64url conversion'
    valid_token || die 'FAIL valid token rejected'
    for token in '' a 'ab=' 'a/b' '+x' 'a b' $'ab\nc'; do
        if valid_token; then die 'FAIL token validation'; fi
    done

    # Exercise the production pipe with synthetic bytes and an in-memory sink.
    read_container() {
        if [[ $1 == tor ]]; then printf '%s\n' "$host_fixture"; return; fi
        [[ $1 == lnd && ${!#} == readonly.macaroon ]] || return 1
        case $fixture in
            success) printf '\373\377' ;;
            empty) return 0 ;;
            partial) printf '\373'; return 1 ;;
        esac
    }
    render_qr() { [[ $(cat) == "lndconnect://$host_fixture:8080?macaroon=-_8" ]]; }
    local fixture=success
    pair readonly.macaroon
    for fixture in empty partial; do
        # A renderer reporting success must never mask a failed/empty read.
        if (render_qr() { cat >/dev/null; }; pair readonly.macaroon) 2>/dev/null; then
            die 'FAIL credential read handling'
        fi
    done
    if reason=$(main 2>&1 >/dev/null); then die 'FAIL redirected stdout accepted'; fi
    [[ $reason == 'Use a private terminal to display the pairing QR.' ]] ||
        die 'FAIL redirected stdout refusal'
    printf '%s\n' 'PASS QR encoding, input validation, failed reads and terminal refusal'
}

main() {
    local name=readonly.macaroon
    if [[ $# == 1 && $1 == --self-test ]]; then self_test; return; fi
    if [[ $# == 2 && $1 == --macaroon ]]; then
        name=$2
    elif (( $# )); then
        die 'Usage: scripts/zeus-qr.sh [--macaroon NAME | --self-test]'
    fi
    [[ -t 1 ]] || die 'Use a private terminal to display the pairing QR.'
    pair "$name"
}
main "$@"
