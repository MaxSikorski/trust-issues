# Sourced only by scripts/bluewallet-setup.sh --self-test.
# shellcheck shell=bash
# Fake commands are reached through the production helper.
# shellcheck disable=SC2329

self_test() (
    local fixture wallet_root fixture_host mode=normal network=signet port=127.0.0.1:3000
    local node_id open_route=create probe_status=401
    node_id=$(printf '02%064d' 1)
    fixture=$(mktemp -d /tmp/ti-bluewallet-test.XXXXXX)
    fixture=$(cd "$fixture" && pwd -P)
    trap 'rm -rf "$fixture"' EXIT
    trap 'exit 1' HUP INT TERM
    export TI_WALLETS="$fixture"
    wallet_root="$fixture/lndhub"
    fixture_host=$(printf '%056d' 0 | tr 0 a).onion

    # These stand-ins also check that the tool receives only the expected argv.
    docker() {
        case "$*" in
            'compose port lndhub 3000') printf '%s\n' "$port" ;;
            'compose exec -T lnd lncli --network=signet getinfo')
                printf '{"chains":[{"chain":"bitcoin","network":"%s"}],"identity_pubkey":"%s"}' "$network" "$node_id" ;;
            'compose exec -T lnd lncli --network=signet decodepayreq lntbs100n1qqqq')
                local sats=10 msat=10000 dest=$node_id
                case $mode in
                    decode_failure) return 1 ;;
                    wrong_amount) sats=11; msat=11000 ;;
                    fractional) msat=10001 ;;
                    wrong_dest) dest=$(printf '03%064d' 2) ;;
                esac
                printf '{"num_satoshis":"%s","num_msat":"%s","destination":"%s"}' "$sats" "$msat" "$dest" ;;
            'compose exec -T tor cat /var/lib/tor/bluewallet/hostname') printf '%s\n' "$fixture_host" ;;
            'compose exec -T lnd cat /root/.lnd/tls.cert') cat "$fixture/cert" ;;
            'compose exec -T -w /root/.lnd/data/chain/bitcoin/signet lnd bash -se -o pipefail -- '*)
                shift 6
                (cd "$fixture/chain" && PATH="$fixture/bin:$PATH" "$@") ;;
            *) die 'FAIL unexpected Docker command' ;;
        esac
    }
    uvx() {
        [[ $# == 4 && $* == '--from qrcode==8.2 qr --ascii' ]] || die 'FAIL QR arguments'
        cat > "$fixture/qr-input"
        printf 'fixture QR\n'
    }
    curl() {
        [[ $1 == --disable && $2 == --noproxy && $3 == '*' && $4 == --proto && $5 == '=http' &&
            $6 == --silent && $7 == --show-error && $8 == --max-time && $9 == 15 ]] || die 'FAIL curl transport'
        shift 9
        [[ $1 == --request ]] || die 'FAIL request method'
        local method=$2
        shift 2
        [[ $1 == --header && $2 == 'Content-Type: application/json' && $3 == --data-binary && $4 == @"$wallet_root/"* ]] ||
            die 'FAIL curl body arguments'
        local body=${4#@} header='' response
        shift 4
        if [[ $1 == --header ]]; then
            [[ $2 == @"$wallet_root/.setup-lock/"* ]] || die 'FAIL curl header argument'
            header=${2#@}
            private_file "$header"
            shift 2
        fi
        if [[ $body == "$wallet_root/.setup-lock/probe" ]]; then
            [[ $1 == --retry && $2 == 1 && $3 == --retry-delay && $4 == 1 ]] || die 'FAIL probe retry'
            shift 4
        fi
        [[ $# == 5 && $1 == --output && $2 == "$wallet_root/.setup-lock/"* && $3 == --write-out &&
            $4 == '%{http_code}' ]] || die 'FAIL curl output arguments'
        response=$2
        if [[ $body == "$wallet_root/.setup-lock/probe" ]]; then
            local route=${5#http://127.0.0.1:3000/}
            case "$method $route" in
                'POST create'|'POST v2/users'|'PUT v2/admin/users') ;;
                *) die 'FAIL probe route' ;;
            esac
            [[ $(cat "$header") == 'Authorization: Bearer example.access.token' &&
                $(cat "$body") == '{' ]] || die 'FAIL lock probe'
            if [[ $route == "$open_route" ]]; then
                [[ $probe_status != offline ]] || return 28
                printf '%s' "$probe_status"
            else
                printf 404
            fi
            return
        fi
        [[ $method == POST ]] || die 'FAIL hub POST'
        case "$5" in
            http://127.0.0.1:3000/create)
                sed -n 's/^ADMIN_TOKEN=/Authorization: Bearer /p' "$wallet_root/hub.env" | cmp -s - "$header" ||
                    die 'FAIL admin bearer'
                [[ ! -e $fixture/server-account ]] || die 'FAIL duplicate create'
                cp "$body" "$fixture/server-account"
                case $mode in
                    lost) return 28 ;;
                    bad_json) printf 'invalid' > "$response" ;;
                    *) cp "$body" "$response" ;;
                esac
                printf 200 ;;
            'http://127.0.0.1:3000/auth?type=auth')
                if ! cmp -s "$body" "$fixture/server-account"; then printf 401; return; fi
                if [[ $mode == bad_token ]]; then
                    printf '%s' '{"access_token":"test\r\nX-Header: injected"}' > "$response"
                else
                    printf '{"access_token":"example.access.token"}' > "$response"
                fi
                printf 200 ;;
            http://127.0.0.1:3000/addinvoice)
                [[ $(cat "$header") == 'Authorization: Bearer example.access.token' ]] || die 'FAIL access header'
                jq -e '.amt == 10 and .memo == "bluewallet-signet-check"' "$body" >/dev/null || die 'FAIL sats'
                if [[ $mode == wrong_invoice ]]; then
                    printf '{"payment_request":"lnbc100n1qqqq"}' > "$response"
                else
                    printf '{"payment_request":"lntbs100n1qqqq"}' > "$response"
                fi
                printf 200 ;;
            *) die 'FAIL unexpected URL' ;;
        esac
    }

    refused() {
        if main "$@" > "$fixture/out" 2> "$fixture/err"; then die 'FAIL accepted invalid input'; fi
        [[ ! -s $fixture/out && -s $fixture/err ]] || die 'FAIL refusal output'
    }
    refused
    refused init extra
    refused macaroon --rotate
    refused macaroon --replace extra
    refused account --mac
    refused account --onion extra
    refused invoice
    local invalid
    for invalid in 0 -1 01 1.5 2100000000000001; do refused invoice "$invalid"; done
    refused account
    grep -qx 'Use a private terminal to display the account QR.' "$fixture/err"
    [[ ! -e $wallet_root ]]
    printf '%s\n' 'PASS arguments and credential refusal before I/O'

    main init > "$fixture/out"
    [[ ! -s $fixture/out ]]
    [[ $(find "$wallet_root" "$wallet_root/pgdata" -prune -perm 0700 -print | wc -l) -eq 2 ]]
    private_file "$wallet_root/hub.env"
    private_file "$wallet_root/db_password"
    awk -F= '/^(ADMIN_TOKEN|JWT_SECRET)=/ {if ($2 !~ /^[0-9a-f]+$/ || length($2)!=64 || seen[$2]++) exit 1; n++}
        END {if (n!=2) exit 1}' "$wallet_root/hub.env"
    awk 'NR != 1 || length!=64 || /[^0-9a-f]/ {exit 1}' "$wallet_root/db_password"
    sed -nE 's|^DATABASE_URI=postgresql://lndhub:([0-9a-f]+)@postgres:5432/lndhub\?sslmode=disable$|\1|p' "$wallet_root/hub.env" |
        cmp -s - "$wallet_root/db_password"
    cp "$wallet_root/hub.env" "$fixture/original"
    refused init
    cmp -s "$fixture/original" "$wallet_root/hub.env"
    mkdir "$wallet_root/.setup-lock"
    refused macaroon
    rmdir "$wallet_root/.setup-lock"
    chmod 0644 "$wallet_root/hub.env"
    refused macaroon
    chmod 0600 "$wallet_root/hub.env"
    printf '%s\n' 'PASS private initialization, hex secrets, overwrite and lock refusals'

    printf 'X509v3 Subject Alternative Name:\n    DNS:localhost, DNS:lnd, IP Address:127.0.0.1\n' | has_lnd_san
    if printf 'Subject: CN=DNS:lnd\nX509v3 Subject Alternative Name:\n    DNS:lnd.invalid\n' | has_lnd_san; then
        die 'FAIL certificate SAN'
    fi
    private_terminal() { return 0; }
    fixture_host=example.com
    refused account --onion
    fixture_host=$(printf '%056d' 0 | tr 0 a).onion
    network=testnet
    refused account
    network=signet
    port=''
    refused account
    port=127.0.0.1:3000
    [[ ! -e $wallet_root/account.pending && ! -e $fixture/server-account ]]
    printf '%s\n' 'PASS certificate name, onion, signet and loopback guards'

    mkdir "$fixture/bin" "$fixture/chain"
    cat > "$fixture/bin/lncli" <<'MOCK'
#!/bin/sh
set -eu
[ "$1" = --network=signet ]
case "$2" in
    listmacaroonids) cat ids ;;
    bakemacaroon)
        [ "$(umask)" = 0077 ] || exit 1
        id=${3#--root_key_id=}
        dest=${4#--save_to=}
        shift 4
        [ "$*" = 'info:read invoices:read invoices:write offchain:read offchain:write' ]
        jq -e --arg id "$id" '($id | test("^[1-9][0-9]*$")) and (.root_key_ids | index($id) == null)' ids >/dev/null
        printf '%s\n\000\373\377' "$id" > "$dest"
        [ ! -e fail-bake ] || exit 1
        jq --arg id "$id" '.root_key_ids += [$id]' ids > next && mv next ids ;;
    printmacaroon)
        id=$(head -1 "${3#--macaroon_file=}")
        jq --arg id "$id" '. + {root_key_id:$id}' permissions ;;
    --macaroonpath=*) [ "$3" = getinfo ] && [ ! -e revoked ] ;;
    *) exit 1 ;;
esac
MOCK
    cat > "$fixture/bin/flock" <<'MOCK'
#!/bin/sh
[ "$*" = '-n 9' ] && [ -d /dev/fd/9 ] && [ ! -e busy ]
MOCK
    chmod 0700 "$fixture/bin/"*
    printf '{"root_key_ids":["1","0","18446744073709551615","3"]}' > "$fixture/chain/ids"
    printf '{"permissions":["invoices:write","info:read","invoices:read","offchain:read","offchain:write"]}' > "$fixture/chain/permissions"
    printf 'X509v3 Subject Alternative Name:\n    DNS:lnd\n' > "$fixture/cert"
    openssl() { [[ $* == 'x509 -noout -text' ]] && cat; }
    touch "$fixture/chain/busy"
    refused macaroon
    rm "$fixture/chain/busy"
    main macaroon > "$fixture/out"
    grep -qx '2  lndhub.macaroon' "$fixture/out"
    [[ $(wc -l < "$fixture/out") -eq 1 ]]
    main macaroon > "$fixture/out"
    private_file "$wallet_root/tls.cert"
    private_file "$wallet_root/lndhub.macaroon"
    private_file "$wallet_root/macaroon-root-id"
    grep -qx 2 "$wallet_root/macaroon-root-id"
    printf '2\n\000\373\377' | cmp -s - "$wallet_root/lndhub.macaroon"
    cmp -s "$fixture/cert" "$wallet_root/tls.cert"
    touch "$fixture/chain/revoked"
    refused macaroon
    rm "$fixture/chain/revoked"
    touch "$fixture/chain/fail-bake"
    refused macaroon --replace
    grep -qx 2 "$wallet_root/macaroon-root-id"
    cmp -s "$fixture/chain/lndhub.macaroon" "$wallet_root/lndhub.macaroon"
    rm "$fixture/chain/fail-bake"
    printf '0\nlegacy' > "$fixture/chain/lndhub.macaroon"
    refused macaroon
    grep -q 'root 0.*macaroon --replace' "$fixture/err"
    rm "$wallet_root/macaroon-root-id"
    refused macaroon
    grep -q 'root 0.*macaroon --replace' "$fixture/err"
    touch "$fixture/chain/fail-bake"
    refused macaroon --replace
    grep -qx 0 "$fixture/chain/lndhub.macaroon"
    printf '2\n\000\373\377' | cmp -s - "$wallet_root/lndhub.macaroon"
    rm "$fixture/chain/fail-bake"
    main macaroon --replace > "$fixture/out"
    grep -qx '4  lndhub.macaroon' "$fixture/out"
    grep -qx 4 "$wallet_root/macaroon-root-id"
    cmp -s "$fixture/chain/lndhub.macaroon" "$wallet_root/lndhub.macaroon"
    printf '{"root_key_ids":["0","1","2","3"]}' > "$fixture/chain/ids"
    main macaroon > "$fixture/out"
    grep -qx 5 "$wallet_root/macaroon-root-id"
    printf '{"root_key_ids":[5]}' > "$fixture/chain/ids"
    refused macaroon --replace
    printf '{"root_key_ids":["5"]}' > "$fixture/chain/ids"
    printf '{"permissions":["onchain:write"]}' > "$fixture/chain/permissions"
    refused macaroon
    printf 'X509v3 Subject Alternative Name:\n    DNS:localhost\n' > "$fixture/cert"
    refused macaroon
    grep -qx '    DNS:lnd' "$wallet_root/tls.cert"
    printf '%s\n' 'PASS dedicated root ID, private receipt, binary copy, legacy replacement, revocation and failed bake'

    local scenario
    for scenario in normal lost bad_json; do
        mode=$scenario
        if [[ $mode != normal ]]; then
            refused account
            private_file "$wallet_root/account.pending"
            [[ ! -e $wallet_root/account.json ]]
        fi
        main account > "$fixture/out" 2> "$fixture/err" <<< ''
        local clear=$'\033[3J\033[H\033[2J'
        [[ $(cat "$fixture/out") == 'Warning: scrollback'*$'\nfixture QR\nPress Enter'*"$clear" ]]
        private_file "$wallet_root/hub.env"
        private_file "$wallet_root/registration.txt"
        grep -q 'fresh random ADMIN_TOKEN' "$wallet_root/registration.txt"
        if grep -q '^ADMIN_TOKEN=' "$wallet_root/hub.env"; then die 'FAIL retained admin token'; fi
        sed -e '/^ADMIN_TOKEN=/d' -e 's/ALLOW_ACCOUNT_CREATION=true/ALLOW_ACCOUNT_CREATION=false/' "$fixture/original" |
            cmp -s - "$wallet_root/hub.env"
        private_file "$wallet_root/account.json"
        jq -jr '"lndhub://\(.login):\(.password)@http://localhost:3000"' "$fixture/server-account" |
            cmp -s - "$fixture/qr-input"
        grep -qx ALLOW_ACCOUNT_CREATION=false "$wallet_root/hub.env"
        rm "$fixture/qr-input"
        for open_route in create v2/users v2/admin/users; do
            refused account --onion
            grep -q 'force-recreate lndhub' "$fixture/err"
            [[ ! -e $fixture/qr-input ]]
        done
        open_route=''
        main account --onion > "$fixture/out" 2> "$fixture/err" <<< ''
        [[ $(cat "$fixture/out") == 'Warning: scrollback'*$'\nfixture QR\nPress Enter'*"$clear" ]]
        jq -jr --arg host "$fixture_host" '"lndhub://\(.login):\(.password)@http://\($host)"' "$fixture/server-account" |
            cmp -s - "$fixture/qr-input"
        if [[ $scenario != bad_json ]]; then
            rm "$fixture/server-account" "$wallet_root/account.json"
            cp "$fixture/original" "$wallet_root/hub.env"
        fi
    done
    # Upgrade an already-locked deployment that still has the old admin token.
    sed 's/ALLOW_ACCOUNT_CREATION=true/ALLOW_ACCOUNT_CREATION=false/' "$fixture/original" > "$wallet_root/hub.env"
    open_route=v2/admin/users
    refused account --onion
    grep -q 'force-recreate lndhub' "$fixture/err"
    if grep -q '^ADMIN_TOKEN=' "$wallet_root/hub.env"; then die 'FAIL legacy admin token'; fi
    open_route=create
    for probe_status in 200 400 500 offline; do
        refused account --onion
        grep -q 'retry account --onion' "$fixture/err"
    done
    open_route=''
    port=''
    refused account --onion
    port=127.0.0.1:3000
    if main account </dev/null > "$fixture/out" 2> "$fixture/err"; then die 'FAIL accepted closed input'; fi
    [[ $(cat "$fixture/out") == *"$clear" ]]
    printf '%s\n' 'PASS registration and admin route checks, upgrade, QR warning, Enter and clear'
    printf '%s\n' 'PASS private create, lost/malformed reply recovery and both QR payloads'
    printf '%s' '{"login":"test@another.host","password":"example"}' > "$wallet_root/account.json"
    refused account
    cp "$fixture/server-account" "$wallet_root/account.json"
    mode=bad_token
    refused invoice 10
    refused account --onion
    for mode in wrong_invoice decode_failure wrong_amount wrong_dest fractional; do
        refused invoice 10
        if grep -q 'lightning-cli.*pay' "$fixture/err"; then die 'FAIL unsafe payment command'; fi
    done
    mode=normal
    main invoice 10 > "$fixture/out" 2> "$fixture/err"
    grep -qx lntbs100n1qqqq "$fixture/out"
    grep -qx 'docker compose exec cln lightning-cli --network=signet pay lntbs100n1qqqq' "$fixture/err"
    [[ $(wc -l < "$fixture/out") -eq 1 && $(wc -l < "$fixture/err") -eq 1 ]]
    printf '%s\n' 'PASS authenticated signet invoice, CLN command and network, decode, amount and destination refusals'
)
