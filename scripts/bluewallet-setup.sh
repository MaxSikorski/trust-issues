#!/usr/bin/env bash
set +x
set +a
set -euo pipefail
umask 077
export LC_ALL=C
shopt -u nocasematch
# Do not inherit export attributes for variables that ever hold a credential.
unset db_password jwt_secret admin_token value login password
script_dir=$(cd "$(dirname "$0")" && pwd -P)

die() { printf '%s\n' "$1" >&2; exit 1; }
usage() { die 'Usage: bluewallet-setup.sh init | macaroon | account [--onion] | invoice <sats> | --self-test'; }
inside() { docker compose exec -T "$@"; }
render_qr() { uvx --from 'qrcode==8.2' qr --ascii; }
private_terminal() { [[ -t 1 ]]; }
private_file() {
    [[ -f $1 && ! -L $1 && -O $1 && -n $(find "$1" -prune -perm 0600 -links 1 -print) ]] ||
        die "Expected a private, owner-only (0600) regular file: $1"
}

random_hex() {
    local value
    value=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n') || die 'Random generation failed.'
    [[ $value =~ ^[a-f0-9]{64}$ ]] || die 'Short random read.'
    builtin printf '%s' "$value"
}

init_wallet() {
    local db_password jwt_secret admin_token
    # An existing ledger or credential must never be paired with fresh secrets.
    [[ -z $(find "$wallet" -mindepth 1 -maxdepth 1 ! -name .setup-lock -print) ]] ||
        die 'Refusing to initialize a nonempty lndhub folder.'
    db_password=$(random_hex)
    jwt_secret=$(random_hex)
    admin_token=$(random_hex)
    builtin printf '%s\n' "$db_password" > "$work/db_password"
    {
        builtin printf 'DATABASE_URI=postgresql://lndhub:%s@postgres:5432/lndhub?sslmode=disable\n' "$db_password"
        builtin printf 'JWT_SECRET=%s\nADMIN_TOKEN=%s\n' "$jwt_secret" "$admin_token"
        printf '%s\n' LN_CLIENT_TYPE=lnd LND_ADDRESS=lnd:10009 PORT=3000 \
            LND_MACAROON_FILE=/run/hub/lndhub.macaroon LND_CERT_FILE=/run/hub/tls.cert \
            ALLOW_ACCOUNT_CREATION=true
    } > "$work/hub.env"
    mkdir "$wallet/pgdata"
    mv "$work/db_password" "$work/hub.env" "$wallet/"
}

has_lnd_san() {
    awk '/X509v3 Subject Alternative Name:/ {
        if (getline && $0 ~ /(^|[ ,\t])DNS:lnd([,[:space:]]|$)/) found=1
    } END {exit !found}'
}

require_signet() {
    inside lnd lncli --network=signet getinfo |
        jq -e '.chains == [{"chain":"bitcoin","network":"signet"}]' >/dev/null ||
        die 'Expected an unlocked Bitcoin signet LND. Check the wallet and Compose files.'
}

copy_macaroon() {
    local chain_dir=/root/.lnd/data/chain/bitcoin/signet dest
    require_signet
    inside lnd cat /root/.lnd/tls.cert > "$work/tls.cert"
    local -a ssl=(openssl)
    if ! command -v openssl >/dev/null; then
        local service
        for service in lnd postgres tor; do
            if inside "$service" sh -c 'command -v openssl' >/dev/null 2>&1; then
                ssl=(inside "$service" openssl)
                break
            fi
        done
        [[ ${ssl[0]} == inside ]] || die 'Make openssl available on the host and rerun macaroon to verify DNS:lnd.'
    fi
    "${ssl[@]}" x509 -noout -text < "$work/tls.cert" > "$work/cert.txt"
    has_lnd_san < "$work/cert.txt" || die 'Missing DNS:lnd in the certificate. Start LND with the BlueWallet overlay and rerun macaroon.'

    # Stage the bake in the same filesystem so an interrupted write never leaves
    # a partial credential at the reusable filename.
    # shellcheck disable=SC2016
    inside lnd sh -ec '
        umask 077
        cd "$1"
        name=lndhub.macaroon
        [ ! -L "$name" ]
        if [ ! -e "$name" ]; then
            stage=$(mktemp -d .hub-bake.XXXXXX)
            trap '\''rm -rf "$stage"'\'' EXIT
            lncli --network=signet bakemacaroon --save_to="$stage/$name" \
                info:read invoices:read invoices:write offchain:read offchain:write >/dev/null
            ln "$stage/$name" "$name"
        fi
        [ -f "$name" ] && [ -s "$name" ] || exit 1
        lncli --network=signet printmacaroon --macaroon_file="$name"
    ' sh "$chain_dir" | jq -e '.permissions | sort == ["info:read","invoices:read","invoices:write","offchain:read","offchain:write"]' >/dev/null ||
        die 'Could not verify the five hub macaroon permissions.'
    inside lnd cat "$chain_dir/lndhub.macaroon" > "$work/lndhub.macaroon"
    [[ -s $work/lndhub.macaroon ]] || die 'Empty macaroon.'
    for dest in tls.cert lndhub.macaroon; do
        if [[ -e $wallet/$dest || -L $wallet/$dest ]]; then private_file "$wallet/$dest"; fi
    done
    mv "$work/tls.cert" "$work/lndhub.macaroon" "$wallet/"
}

endpoint() {
    if [[ ${1:-} != --onion ]]; then printf http://localhost:3000; return; fi
    local host
    host=$(inside tor cat /var/lib/tor/bluewallet/hostname) || die 'Could not read the BlueWallet onion hostname.'
    [[ $host =~ ^[a-z2-7]{56}\.onion$ ]] || die 'Invalid v3 onion hostname.'
    printf 'http://%s' "$host"
}

require_loopback() {
    [[ $(docker compose port lndhub 3000) == 127.0.0.1:3000 ]] ||
        die 'Docker has no active 127.0.0.1:3000 publication for lndhub. No credentials sent.'
}

# The status code is the only curl output. Bodies (including errors) stay private.
post() {
    local route=$1 body=$2 response=$3
    shift 3
    curl --disable --noproxy '*' --proto '=http' --silent --show-error --max-time 15 \
        --header 'Content-Type: application/json' --data-binary "@$body" "$@" \
        --output "$response" --write-out '%{http_code}' "http://127.0.0.1:3000/$route"
}

valid_account() {
    jq -es 'def credential: type == "string" and test("^[a-zA-Z0-9_-]+\\z");
        length == 1 and (.[0] | (.login | credential) and (.password | credential))' "$1" >/dev/null 2>&1
}

auth() {
    local status
    status=$(post 'auth?type=auth' "$1" "$work/auth.json") || die 'Could not reach the local hub.'
    [[ $status != 401 ]] || return 1
    [[ $status == 200 ]] || die 'Local hub authentication failed.'
    jq -ers 'select(length == 1) | .[0].access_token | strings |
        select(test("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\z")) |
        "Authorization: Bearer " + .' "$work/auth.json" > "$work/access.header" 2>/dev/null ||
        die 'Invalid hub access token.'
}

provision() {
    local pending="$wallet/account.pending" status login password
    if [[ -e $pending || -L $pending ]]; then
        private_file "$pending"
        valid_account "$pending" || die 'Invalid pending account record.'
        # The previous POST may have succeeded even if its reply was lost.
        if auth "$pending"; then mv "$pending" "$wallet/account.json"; return; fi
    else
        login=$(random_hex)
        password=$(random_hex)
        builtin printf '{"login":"%s","password":"%s"}\n' "$login" "$password" > "$work/pending"
        mv "$work/pending" "$pending"
    fi
    sed -nE 's/^ADMIN_TOKEN=([0-9a-f]{64})$/Authorization: Bearer \1/p' "$wallet/hub.env" > "$work/admin.header"
    [[ $(wc -l < "$work/admin.header") -eq 1 ]] || die 'Invalid admin token in hub.env.'
    status=$(post create "$pending" "$work/created.json" --header "@$work/admin.header") ||
        die 'Create reply lost. Rerun account to recover using the saved credentials.'
    if [[ $status != 200 ]] || ! valid_account "$work/created.json" ||
        ! jq -e --slurpfile expected "$pending" '. == $expected[0]' "$work/created.json" >/dev/null; then
        die 'Unexpected create response. The pending account is saved for retry.'
    fi
    mv "$work/created.json" "$wallet/account.json"
    rm "$pending"
}

account() {
    local url
    url=$(endpoint "${1:-}") || exit 1
    if [[ ! -e $wallet/account.json && ! -L $wallet/account.json ]]; then
        require_signet
        require_loopback
        provision
    fi
    private_file "$wallet/account.json"
    valid_account "$wallet/account.json" || die 'Invalid saved hub account.'
    if grep -qx 'ALLOW_ACCOUNT_CREATION=true' "$wallet/hub.env"; then
        sed 's/^ALLOW_ACCOUNT_CREATION=true$/ALLOW_ACCOUNT_CREATION=false/' "$wallet/hub.env" > "$work/hub.env"
        mv "$work/hub.env" "$wallet/hub.env"
    fi
    grep -qx 'ALLOW_ACCOUNT_CREATION=false' "$wallet/hub.env" || die 'Check ALLOW_ACCOUNT_CREATION in hub.env.'
    printf '%s\n' 'Apply the registration lock: docker compose up -d --no-deps --force-recreate lndhub' >&2
    jq -jer --arg url "$url" '"lndhub://\(.login):\(.password)@\($url)"' "$wallet/account.json" | render_qr
}

invoice() {
    local sats=$1 status request
    private_file "$wallet/account.json"
    valid_account "$wallet/account.json" || die 'Invalid saved hub account.'
    require_signet
    require_loopback
    auth "$wallet/account.json" || die 'The hub rejected the saved account.'
    printf '{"amt":%s,"memo":"bluewallet-signet-check"}\n' "$sats" > "$work/invoice.json"
    status=$(post addinvoice "$work/invoice.json" "$work/issued.json" --header "@$work/access.header") ||
        die 'Invoice reply lost. Check account history before requesting another invoice.'
    [[ $status == 200 ]] || die 'Hub refused the invoice request.'
    request=$(jq -ers 'select(length == 1) | .[0].payment_request | strings |
        select(test("^lntbs[0-9]+[munp]?1[023456789acdefghjklmnpqrstuvwxyz]+\\z"))' "$work/issued.json" 2>/dev/null) ||
        die 'Expected a signet lntbs payment request.'
    printf '%s\n' "$request"
    printf 'docker compose exec cln lightning-cli --network=signet pay %s\n' "$request" >&2
}

# The self-test deliberately confines its TI_WALLETS override to a subshell.
# shellcheck disable=SC2031
main() (
    local action=${1:-} wallet root work
    case $action in
        --self-test) [[ $# == 1 ]] || usage
            # shellcheck source=tests/bluewallet-setup.sh
            source "$script_dir/../tests/bluewallet-setup.sh"
            self_test; exit ;;
        init|macaroon) [[ $# == 1 ]] || usage ;;
        account)
            [[ $# == 1 || ( $# == 2 && $2 == --onion ) ]] || usage
            private_terminal || die 'Use a private terminal to display the account QR.' ;;
        invoice) [[ $# == 2 && $2 =~ ^[1-9][0-9]{0,15}$ ]] || usage
            (( $2 <= 2100000000000000 )) || usage ;;
        *) usage ;;
    esac
    [[ ${TI_WALLETS:-} == /* ]] || die 'Set TI_WALLETS to your existing absolute wallet folder.'
    root=$(cd "$TI_WALLETS" && pwd -P) || die 'Wallet folder not found.'
    if [[ $root/ == "${script_dir%/*}/"* ]] ||
        git -C "$root" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        die 'Keep TI_WALLETS outside the repository.'
    fi
    wallet="$root/lndhub"
    if [[ $action == init && ! -e $wallet ]]; then mkdir "$wallet"; fi
    [[ ! -L $wallet && -d $wallet && -O $wallet && -n $(find "$wallet" -prune -perm 0700 -print) ]] ||
        die 'Expected an owner-only (0700) lndhub folder. Run init first.'
    work="$wallet/.setup-lock"
    mkdir "$work" 2>/dev/null || die 'Setup is locked. If a previous run was killed, clear lndhub/.setup-lock after checking it has exited.'
    trap 'rm -rf "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    if [[ $action != init ]]; then private_file "$wallet/hub.env"; fi
    case $action in
        init) init_wallet ;;
        macaroon) copy_macaroon ;;
        account) account "${2:-}" ;;
        invoice) invoice "$2" ;;
    esac
)
main "$@"
