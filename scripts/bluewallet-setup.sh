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
usage() { die 'Usage: bluewallet-setup.sh init | macaroon [--replace] | account [--onion] | invoice <sats> | --self-test'; }
inside() { docker compose exec -T "$@"; }
render_qr() { uvx --from 'qrcode==8.2' qr --ascii; }
private_terminal() { [[ -t 0 && -t 1 ]]; }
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
    inside lnd lncli --network=signet getinfo > "$work/getinfo.json" || die 'Could not read signet LND getinfo.'
    jq -e '.chains == [{"chain":"bitcoin","network":"signet"}]' "$work/getinfo.json" >/dev/null ||
        die 'Expected an unlocked Bitcoin signet LND. Check the wallet and Compose files.'
}

copy_macaroon() {
    local chain_dir=/root/.lnd/data/chain/bitcoin/signet dest id replace=${1:-}
    for dest in tls.cert lndhub.macaroon macaroon-root-id; do
        if [[ -e $wallet/$dest || -L $wallet/$dest ]]; then private_file "$wallet/$dest"; fi
    done
    if [[ -e $wallet/lndhub.macaroon && ! -e $wallet/macaroon-root-id && $replace != --replace ]]; then
        die 'Existing hub macaroon has no dedicated root ID record and may use root 0. Run macaroon --replace.'
    fi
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

    # Share the signet directory lock with Zeus. Stream the ID and the exact
    # bytes it identifies while still holding the lock, including on a rescan.
    inside -w "$chain_dir" lnd bash -se -o pipefail -- "$replace" > "$work/bake" <<'BAKE' || die 'Hub macaroon setup failed.'
umask 077
exec 9< .
flock -n 9 || { echo 'Another signet macaroon bake is running.' >&2; exit 1; }
name=lndhub.macaroon
[[ ! -L $name && ( ! -e $name || -f $name ) ]] || exit 1
cli=(lncli --network=signet)
inspect() {
    "${cli[@]}" printmacaroon --macaroon_file="$1" | jq -er '
        select((.permissions | sort) == ["info:read","invoices:read","invoices:write","offchain:read","offchain:write"])
        | .root_key_id | strings | select(test("^(0|[1-9][0-9]*)\\z"))'
}
ids=$("${cli[@]}" listmacaroonids | jq -ce '
    .root_key_ids | select(type == "array" and all(.[]; type == "string" and test("^(0|[1-9][0-9]*)\\z")))')
previous=''
if [[ -e $name ]]; then
    previous=$(inspect "$name") || { echo 'Could not verify hub macaroon permissions or root ID.' >&2; exit 1; }
    if [[ $previous == 0 && $1 != --replace ]]; then
        echo 'Existing hub macaroon uses root 0. Run macaroon --replace.' >&2
        exit 1
    fi
fi
if [[ $1 != --replace && -n $previous ]] && jq -e --arg id "$previous" 'index($id) != null' <<< "$ids" >/dev/null; then
    # An ID can be reassigned after revocation. Check the credential itself.
    "${cli[@]}" --macaroonpath="$PWD/$name" getinfo >/dev/null ||
        { echo 'Existing hub macaroon failed authentication. Run macaroon --replace.' >&2; exit 1; }
    id=$previous
else
    id=$(jq -er --arg previous "$previous" '. + [$previous] | INDEX(.[]; .) as $used
        | first(range(1; length + 2) | select($used[tostring] == null))' <<< "$ids")
    staged=$(mktemp .hub-bake.XXXXXX)
    trap 'rm -f "$staged"' EXIT
    "${cli[@]}" bakemacaroon --root_key_id="$id" --save_to="$staged" \
        info:read invoices:read invoices:write offchain:read offchain:write >/dev/null
    [[ -s $staged && $(inspect "$staged") == "$id" ]] || exit 1
    mv -f "$staged" "$name"
fi
printf '%s\n' "$id"
cat "$name"
BAKE
    {
        IFS= read -r id && [[ $id =~ ^[1-9][0-9]*$ ]] || die 'Missing dedicated root ID.'
        cat > "$work/lndhub.macaroon"
    } < "$work/bake"
    [[ -s $work/lndhub.macaroon ]] || die 'Empty macaroon.'
    printf '%s\n' "$id" > "$work/macaroon-root-id"
    mv "$work/tls.cert" "$wallet/tls.cert"
    # A crash between renames must not leave an old revocation ID beside a new key.
    if [[ -f $wallet/macaroon-root-id ]] && ! cmp -s "$work/macaroon-root-id" "$wallet/macaroon-root-id"; then
        rm "$wallet/macaroon-root-id"
    fi
    mv "$work/lndhub.macaroon" "$wallet/lndhub.macaroon"
    mv "$work/macaroon-root-id" "$wallet/macaroon-root-id"
    printf '%s  lndhub.macaroon\n' "$id"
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
hub_request() {
    local method=$1 route=$2 body=$3 response=$4
    shift 4
    curl --disable --noproxy '*' --proto '=http' --silent --show-error --max-time 15 \
        --request "$method" --header 'Content-Type: application/json' --data-binary "@$body" "$@" \
        --output "$response" --write-out '%{http_code}' "http://127.0.0.1:3000/$route"
}

valid_account() {
    jq -es 'def credential: type == "string" and test("^[a-zA-Z0-9_-]+\\z");
        length == 1 and (.[0] | (.login | credential) and (.password | credential))' "$1" >/dev/null 2>&1
}

auth() {
    local status
    status=$(hub_request POST 'auth?type=auth' "$1" "$work/auth.json") || die 'Could not reach the local hub.'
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
    status=$(hub_request POST create "$pending" "$work/created.json" --header "@$work/admin.header") ||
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
    local recreate='docker compose up -d --no-deps --force-recreate lndhub'
    if grep -Eq '^(ALLOW_ACCOUNT_CREATION=true$|ADMIN_TOKEN=)' "$wallet/hub.env"; then
        sed -e '/^ADMIN_TOKEN=/d' -e 's/^ALLOW_ACCOUNT_CREATION=true$/ALLOW_ACCOUNT_CREATION=false/' \
            "$wallet/hub.env" > "$work/hub.env"
        grep -qx 'ALLOW_ACCOUNT_CREATION=false' "$work/hub.env" || die 'Check ALLOW_ACCOUNT_CREATION in hub.env.'
        cat > "$work/registration.txt" <<'NOTE'
To re-enable provisioning, add a fresh random ADMIN_TOKEN to the private hub.env,
set ALLOW_ACCOUNT_CREATION=true and force-recreate lndhub. After provisioning,
run bluewallet-setup.sh account and force-recreate lndhub again to lock it.
NOTE
        mv "$work/registration.txt" "$wallet/registration.txt"
        mv "$work/hub.env" "$wallet/hub.env"
        printf 'Apply the registration lock: %s\n' "$recreate" >&2
    fi
    grep -qx 'ALLOW_ACCOUNT_CREATION=false' "$wallet/hub.env" || die 'Check ALLOW_ACCOUNT_CREATION in hub.env.'
    if [[ ${1:-} == --onion ]]; then
        require_loopback
        auth "$wallet/account.json" || die 'The running hub rejected the saved account. Check the hub and its ledger.'
        # Invalid JSON cannot provision a user, even if registration is wide open.
        # Echo can run the secured group's JWT middleware on unmatched routes.
        printf '{' > "$work/probe"
        local route method status
        for route in create v2/users v2/admin/users; do
            method=POST
            if [[ $route == v2/admin/users ]]; then method=PUT; fi
            status=$(hub_request "$method" "$route" "$work/probe" "$work/probe-response" \
                --header "@$work/access.header" --retry 1 --retry-delay 1) ||
                die "Could not reach /$route. Run $recreate and retry account --onion."
            [[ $status == 404 ]] ||
                die "Expected HTTP 404 for $method /$route. Run $recreate and retry account --onion."
        done
    fi
    display_account_qr "$url"
}

display_account_qr() (
    printf '%s\n' 'Warning: scrollback can retain this credential. Clear terminal and multiplexer history after scanning.'
    trap 'printf "\033[3J\033[H\033[2J"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    jq -jer --arg url "$1" '"lndhub://\(.login):\(.password)@\($url)"' "$wallet/account.json" | render_qr ||
        die 'Could not render the pairing QR.'
    printf '%s' 'Press Enter after scanning to clear the QR and scrollback. '
    IFS= read -r || die 'Terminal input closed before Enter.'
)

invoice() {
    local sats=$1 status request
    private_file "$wallet/account.json"
    valid_account "$wallet/account.json" || die 'Invalid saved hub account.'
    require_signet
    require_loopback
    auth "$wallet/account.json" || die 'The hub rejected the saved account.'
    printf '{"amt":%s,"memo":"bluewallet-signet-check"}\n' "$sats" > "$work/invoice.json"
    status=$(hub_request POST addinvoice "$work/invoice.json" "$work/issued.json" --header "@$work/access.header") ||
        die 'Invoice reply lost. Check account history before requesting another invoice.'
    [[ $status == 200 ]] || die 'Hub refused the invoice request.'
    request=$(jq -ers 'select(length == 1) | .[0].payment_request | strings |
        select(test("^lntbs[0-9]+[munp]?1[023456789acdefghjklmnpqrstuvwxyz]+\\z"))' "$work/issued.json" 2>/dev/null) ||
        die 'Expected a signet lntbs payment request.'
    inside lnd lncli --network=signet decodepayreq "$request" |
        jq -es --arg sats "$sats" --slurpfile info "$work/getinfo.json" '
            $info[0].identity_pubkey as $node |
            length == 1 and ($node | strings | test("^0[23][0-9a-f]{64}\\z")) and
            (.[0] | .destination == $node and .num_satoshis == $sats and .num_msat == ($sats + "000"))' >/dev/null ||
        die 'Invoice decode failed or the amount or destination differs from the request.'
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
        init) [[ $# == 1 ]] || usage ;;
        macaroon) [[ $# == 1 || ( $# == 2 && $2 == --replace ) ]] || usage ;;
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
        macaroon) copy_macaroon "${2:-}" ;;
        account) account "${2:-}" ;;
        invoice) invoice "$2" ;;
    esac
)
main "$@"
