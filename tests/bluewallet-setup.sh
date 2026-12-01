# Sourced only by scripts/bluewallet-setup.sh --self-test.
# shellcheck shell=bash
# Fake commands are reached through the production helper.
# shellcheck disable=SC2329

self_test() (
    local fixture wallet_root fixture_host mode=normal network=signet port=127.0.0.1:3000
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
                printf '{"chains":[{"chain":"bitcoin","network":"%s"}]}' "$network" ;;
            'compose exec -T tor cat /var/lib/tor/bluewallet/hostname') printf '%s\n' "$fixture_host" ;;
            'compose exec -T lnd cat /root/.lnd/tls.cert') cat "$fixture/cert" ;;
            'compose exec -T lnd cat /root/.lnd/data/chain/bitcoin/signet/lndhub.macaroon')
                cat "$fixture/chain/lndhub.macaroon" ;;
            'compose exec -T lnd sh -ec '*)
                [[ ${9} == /root/.lnd/data/chain/bitcoin/signet ]] || die 'FAIL LND wallet directory'
                PATH="$fixture/bin:$PATH" sh -ec "$7" sh "$fixture/chain" ;;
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
        [[ $# == 5 && $1 == --output && $2 == "$wallet_root/.setup-lock/"* && $3 == --write-out &&
            $4 == '%{http_code}' ]] || die 'FAIL curl output arguments'
        response=$2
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
    bakemacaroon)
        [ ! -e baked ] && [ "$(umask)" = 0077 ] || exit 1
        dest=${3#--save_to=}
        shift 3
        [ "$*" = 'info:read invoices:read invoices:write offchain:read offchain:write' ]
        printf '\000\373\377' > "$dest"
        touch baked ;;
    printmacaroon)
        [ "$3" = --macaroon_file=lndhub.macaroon ]
        cat permissions ;;
    *) exit 1 ;;
esac
MOCK
    chmod 0700 "$fixture/bin/lncli"
    printf '{"permissions":["invoices:write","info:read","invoices:read","offchain:read","offchain:write"]}' > "$fixture/chain/permissions"
    printf 'X509v3 Subject Alternative Name:\n    DNS:lnd\n' > "$fixture/cert"
    openssl() { [[ $* == 'x509 -noout -text' ]] && cat; }
    main macaroon
    main macaroon
    private_file "$wallet_root/tls.cert"
    private_file "$wallet_root/lndhub.macaroon"
    printf '\000\373\377' | cmp -s - "$wallet_root/lndhub.macaroon"
    cmp -s "$fixture/cert" "$wallet_root/tls.cert"
    printf '{"permissions":["onchain:write"]}' > "$fixture/chain/permissions"
    refused macaroon
    printf 'X509v3 Subject Alternative Name:\n    DNS:localhost\n' > "$fixture/cert"
    refused macaroon
    grep -qx '    DNS:lnd' "$wallet_root/tls.cert"
    printf '%s\n' 'PASS least-privilege bake, reuse, binary copy and failed refresh'

    local scenario
    for scenario in normal lost bad_json; do
        mode=$scenario
        if [[ $mode != normal ]]; then
            refused account
            private_file "$wallet_root/account.pending"
            [[ ! -e $wallet_root/account.json ]]
        fi
        main account > "$fixture/out" 2> "$fixture/err"
        [[ $(cat "$fixture/out") == 'fixture QR' ]]
        private_file "$wallet_root/account.json"
        jq -jr '"lndhub://\(.login):\(.password)@http://localhost:3000"' "$fixture/server-account" |
            cmp -s - "$fixture/qr-input"
        grep -qx ALLOW_ACCOUNT_CREATION=false "$wallet_root/hub.env"
        main account --onion > "$fixture/out" 2> "$fixture/err"
        jq -jr --arg host "$fixture_host" '"lndhub://\(.login):\(.password)@http://\($host)"' "$fixture/server-account" |
            cmp -s - "$fixture/qr-input"
        if [[ $scenario != bad_json ]]; then
            rm "$fixture/server-account" "$wallet_root/account.json"
            cp "$fixture/original" "$wallet_root/hub.env"
        fi
    done
    printf '%s\n' 'PASS private create, lost/malformed reply recovery and both QR payloads'
    printf '%s' '{"login":"test@another.host","password":"example"}' > "$wallet_root/account.json"
    refused account
    cp "$fixture/server-account" "$wallet_root/account.json"
    mode=bad_token
    refused invoice 10
    mode=wrong_invoice
    refused invoice 10
    mode=normal
    main invoice 10 > "$fixture/out" 2> "$fixture/err"
    grep -qx lntbs100n1qqqq "$fixture/out"
    grep -qx 'docker compose exec cln lightning-cli --network=signet pay lntbs100n1qqqq' "$fixture/err"
    [[ $(wc -l < "$fixture/out") -eq 1 && $(wc -l < "$fixture/err") -eq 1 ]]
    printf '%s\n' 'PASS authenticated signet invoice, separate CLN command and wrong-network refusal'
)
