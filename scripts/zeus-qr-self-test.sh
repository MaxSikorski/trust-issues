# Sourced only by zeus-qr.sh --self-test. Use synthetic inputs throughout.
# The test overrides functions called from the sourced production script.
# shellcheck shell=bash disable=SC2329
self_test() (
    local tmp fixture_host scenario=ok result
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    mkdir "$tmp/wallet" "$tmp/bin"
    export PATH="$tmp/bin:$PATH"
    export scenario
    fixture_host=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaam2dqd.onion
    result=$tmp/result

    cat >"$tmp/bin/lncli" <<'LNCLI'
#!/usr/bin/env bash
set -eu
[[ $1 == --network=signet ]] || exit 1
shift
echo "$1" >> calls
case $1 in
    getinfo)
        network=signet
        if [[ $scenario == wrong-chain ]]; then network=mainnet; fi
        printf '{"chains":[{"chain":"bitcoin","network":"%s"}]}' "$network"
        [[ $scenario != locked ]] ;;
    listmacaroonids)
        cat ids.json
        [[ $scenario != list-failure ]] ;;
    bakemacaroon)
        [[ $2 =~ ^--root_key_id=[1-9][0-9]*$ && $3 == --save_to=* ]] || exit 1
        id=${2#--root_key_id=}
        printf '\373\377' > "${3#--save_to=}"
        shift 3
        printf '%s\n' "$@" > grants
        echo 'synthetic lncli output must stay private'
        [[ $scenario != bake-failure ]] || exit 1
        jq --arg id "$id" '.root_key_ids += [$id]' ids.json > next.json
        mv next.json ids.json ;;
    printmacaroon)
        [[ $2 == --macaroon_file=* && $scenario != corrupt ]] || exit 1
        echo 'synthetic decoder output must stay private' ;;
    *) exit 1 ;;
esac
LNCLI
    chmod 700 "$tmp/bin/lncli"
    if ! command -v flock >/dev/null; then
        # macOS has the flock syscall but does not ship the Linux CLI.
        cat >"$tmp/bin/flock" <<'FLOCK'
#!/usr/bin/env bash
[[ $1 == -n ]] || exit 1
exec uv run --no-project python -I -c '
import fcntl, sys
try:
    fcntl.flock(int(sys.argv[1]), fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(1)
' "$2"
FLOCK
        chmod 700 "$tmp/bin/flock"
    fi
    cd "$tmp/wallet" || exit 1
    printf '{"root_key_ids":["7","0","18446744073709551615","2","1"]}\n' > ids.json
    printf '\373\377' > readonly.macaroon
    ln readonly.macaroon shared-alias.macaroon
    printf '\373\377' > admin.macaroon

    # Run the actual container shell bodies against the fixture directory.
    read_container() (
        if [[ $1 == tor ]]; then
            [[ "$*" == 'tor cat /var/lib/tor/zeus-lnd/hostname' ]] || exit 1
            echo tor >> calls
            printf '%s\n' "$fixture_host"
            exit
        fi
        if [[ $1 == -w ]]; then
            [[ $2 == /root/.lnd/data/chain/bitcoin/signet ]] || exit 1
            shift 2
        fi
        [[ $1 == lnd ]] || exit 1
        shift
        if [[ $1 == sh && $scenario == partial ]]; then printf '\373'; exit 1; fi
        "$@"
    )
    render_qr() {
        echo render >> calls
        [[ $(cat) == "lndconnect://$fixture_host:8080?macaroon=-_8" ]] || return 1
        echo 'QR fixture'
    }
    refuse() {
        local expected=$1
        shift
        : > calls
        if (main "$@") >"$result" 2>&1 </dev/null; then die 'FAIL unexpected pairing success'; fi
        grep -Fq "$expected" "$result" || die "FAIL missing refusal for $scenario $*: $expected"
        if grep -qx render calls; then die 'FAIL refusal reached renderer'; fi
    }

    refuse 'Usage:'
    refuse 'Usage:' bake
    refuse 'Usage:' bake spend
    refuse 'Usage:' bake view phone.macaroon extra
    refuse 'Usage:' --macaroon
    refuse 'Usage:' --self-test extra
    refuse 'filename' bake pay ../phone.macaroon
    refuse 'filename' --macaroon ''
    refuse 'dedicated filename' bake view admin.macaroon
    refuse 'private terminal' --macaroon readonly.macaroon
    [[ ! -s calls ]] || die 'FAIL redirected input reached container'
    private_terminal() { return 0; }
    echo 'PASS usage, bake arguments, filename validation and terminal refusal'

    local bad method
    valid_onion "$fixture_host" || die 'FAIL valid v3 onion'
    for bad in example.com "A${fixture_host:1}" "${fixture_host:1}" "0${fixture_host:1}" \
        "b${fixture_host:1}" "${fixture_host%d.onion}c.onion" "${fixture_host%.onion}"; do
        if valid_onion "$bad"; then die 'FAIL invalid onion accepted'; fi
    done
    for scenario in locked wrong-chain; do
        refuse 'Signet getinfo failed' bake view
        [[ $(cat calls) == getinfo ]] || die 'FAIL bake before unlock'
        refuse 'Signet getinfo failed' --macaroon readonly.macaroon
        [[ $(cat calls) == getinfo ]] || die 'FAIL credential access before unlock'
    done
    scenario=ok
    echo 'PASS v3 onion checksum and unlocked signet getinfo gate'

    local receipt clear
    clear=$'\033[3J\033[H\033[2J'
    (main bake view) >"$result" 2>&1 <<< ''
    receipt=$(cat "$result")
    [[ $receipt == 'Root key ID 3  zeus-view.macaroon'$'\nWarning: scrollback'*$'\nQR fixture\nPress Enter'*"$clear" ]] ||
        die 'FAIL bake receipt or clear-after-Enter order'
    [[ $(LC_ALL=C ls -ld zeus-view.macaroon) == -rw-------* ]] || die 'FAIL macaroon permissions'
    for method in ChannelBalance ClosedChannels DecodePayReq FeeReport GetChanInfo GetInfo \
        GetNodeInfo GetTransactions ListChannels ListInvoices ListPayments ListPeers \
        LookupInvoice PendingChannels WalletBalance; do
        printf 'uri:/lnrpc.Lightning/%s\n' "$method"
    done > expected.grants
    printf '%s\n' uri:/routerrpc.Router/TrackPaymentV2 uri:/walletrpc.WalletKit/ListUnspent >> expected.grants
    sort grants > actual.grants
    cmp -s expected.grants actual.grants || die 'FAIL view permissions'
    if grep -q 'synthetic .* output' "$result"; then die 'FAIL lncli bake output leaked'; fi
    # An existing name must fail even before listing IDs.
    refuse 'fresh filename' bake pay zeus-view.macaroon
    [[ $(cat calls) == $'getinfo\ntor' ]] || die 'FAIL baking over existing file'
    (main bake pay phone.macaroon) >"$result" 2>&1 <<< ''
    [[ $(head -1 "$result") == 'Root key ID 4  phone.macaroon' ]] || die 'FAIL custom pay filename'
    printf '%s\n' uri:/lnrpc.Lightning/AddInvoice uri:/routerrpc.Router/SendPaymentV2 \
        uri:/lnrpc.Lightning/NewAddress >> expected.grants
    sort -o expected.grants expected.grants
    sort grants > actual.grants
    cmp -s expected.grants actual.grants || die 'FAIL pay permission difference'
    echo 'PASS root ID selection, fresh filenames, mode 0600 and view/pay grants'

    exec 8< .
    flock -n 8
    refuse 'Cannot acquire the Zeus bake lock' bake pay
    [[ $(cat calls) == $'getinfo\ntor' ]] || die 'FAIL simultaneous root ID allocation'
    exec 8<&-
    for scenario in list-failure bake-failure; do
        refuse 'Bake failed' bake pay
        [[ ! -e zeus-pay.macaroon ]] || die 'FAIL failed bake published a credential'
        if compgen -G '.zeus-bake.*' >/dev/null; then die 'FAIL failed bake cleanup'; fi
    done
    scenario=ok
    for bad in '' '{}' '{"root_key_ids":["oops"]}'; do
        printf '%s' "$bad" > ids.json
        refuse 'Bake failed' bake view unused.macaroon
        if grep -qx bakemacaroon calls; then die 'FAIL baked with invalid ID list'; fi
    done
    ln -s missing dangling.macaroon
    refuse 'fresh filename' bake view dangling.macaroon
    for scenario in partial corrupt; do refuse 'Could not read or decode' --macaroon phone.macaroon; done
    scenario=ok
    : > empty.macaroon
    refuse 'Empty or invalid' --macaroon empty.macaroon
    refuse 'Could not read or decode' --macaroon shared-alias.macaroon
    echo 'PASS concurrent bake refusal, failed bakes, invalid ID lists, aliases and failed credential reads'

    (main --macaroon readonly.macaroon) >"$result" 2>&1 <<< ''
    grep -q 'root ID 0.*ListAccounts.*revoked per phone' "$result" || die 'FAIL readonly warning'
    (main --macaroon admin.macaroon) >"$result" 2>&1 <<< ''
    grep -q 'grants full control' "$result" || die 'FAIL admin warning'
    if (main --macaroon phone.macaroon) >"$result" 2>&1 </dev/null; then die 'FAIL accepted EOF as Enter'; fi
    [[ $(cat "$result") == *'before Enter.'$'\n'"$clear" ]] || die 'FAIL clear on EOF'
    if grep -q 'synthetic .* output' "$result"; then die 'FAIL lncli output leaked'; fi
    echo 'PASS existing credential warnings, QR encoding and clear after Enter or EOF'
)
