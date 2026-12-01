#!/usr/bin/env bash
set +x
set +a
set -euo pipefail
unset token host
export LC_ALL=C
shopt -u nocasematch

wallet_dir=/root/.lnd/data/chain/bitcoin/signet
usage='Usage: scripts/zeus-qr.sh bake {view|pay} [NAME.macaroon]
       scripts/zeus-qr.sh --macaroon NAME.macaroon
       scripts/zeus-qr.sh --self-test'
die() { printf '%s\n' "$1" >&2; exit 1; }
read_container() { docker compose --profile lnd exec -T "$@"; }
private_terminal() { [[ -t 0 && -t 1 ]]; }
render_qr() { uvx --from 'qrcode==8.2' qr --ascii; }

valid_onion() {
    # SHA3-256 is in the standard library of every Python supported by qrcode 8.2.
    [[ $1 =~ ^[a-z2-7]{56}\.onion$ ]] || return 1
    builtin printf '%s' "${1%.onion}" | uv run --no-project python -I -c '
import base64, hashlib, sys
raw = base64.b32decode(sys.stdin.buffer.read().upper())
checksum = hashlib.sha3_256(b".onion checksum" + raw[:32] + b"\x03").digest()[:2]
sys.exit(raw[32:] != checksum + b"\x03")
'
}

# The network flag selects lncli credentials. Check the responding chain too.
unlocked_signet() {
    read_container lnd lncli --network=signet getinfo | uv run --no-project python -I -c '
import json, sys
chains = json.load(sys.stdin)["chains"]
sys.exit([(c["chain"], c["network"]) for c in chains] != [("bitcoin", "signet")])
' 2>/dev/null
}

bake_macaroon() {
    local mode=$1 name=$2 method
    local -a permissions=()
    for method in GetInfo WalletBalance ChannelBalance GetTransactions ListChannels \
        PendingChannels ClosedChannels GetChanInfo GetNodeInfo ListPeers FeeReport \
        ListInvoices ListPayments DecodePayReq LookupInvoice; do
        permissions+=("uri:/lnrpc.Lightning/$method")
    done
    permissions+=(uri:/walletrpc.WalletKit/ListUnspent uri:/routerrpc.Router/TrackPaymentV2)
    if [[ $mode == pay ]]; then
        permissions+=(uri:/lnrpc.Lightning/AddInvoice uri:/routerrpc.Router/SendPaymentV2
                      uri:/lnrpc.Lightning/NewAddress)
    fi

    # Keep allocation and publication together. The pinned LND image includes bash and jq.
    read_container -w "$wallet_dir" lnd bash -se -o pipefail -- "$name" "${permissions[@]}" <<'BAKE'
name=$1
shift
umask 077
# Alpine BusyBox flock locks the open directory until this shell exits.
exec 9< .
flock -n 9 || { echo 'Cannot acquire the Zeus bake lock.' >&2; exit 1; }
[[ ! -e $name && ! -L $name ]] || { echo 'Choose a fresh filename.' >&2; exit 1; }

# Protobuf JSON encodes uint64 IDs as strings. With N entries at least one
# ID in 1..N+1 is free. Keep existing IDs as strings to avoid rounding.
id=$(lncli --network=signet listmacaroonids | jq -er '
    .root_key_ids | select(type == "array" and all(.[]; type == "string" and test("^(0|[1-9][0-9]*)$")))
    | INDEX(.[]; .) as $used
    | first(range(1; length + 2) | select($used[tostring] == null))
')
[[ $id =~ ^[1-9][0-9]*$ ]] || exit 1
staged=$(mktemp .zeus-bake.XXXXXX)
baked=false
cleanup() {
    if (( $? != 0 )) && [[ $baked == true ]]; then
        printf 'Bake allocated root ID %s. Check for shared use before revoking it.\n' "$id" >&2
    fi
    rm -f "$staged"
}
trap cleanup EXIT
lncli --network=signet bakemacaroon --root_key_id="$id" --save_to="$staged" "$@" >/dev/null
# A successful RPC allocates a key even if verification or publication fails.
baked=true
root_id() {
    lncli --network=signet printmacaroon --macaroon_file=/dev/stdin < "$1" 2>/dev/null |
        jq -er '.root_key_id | strings | select(test("^(0|[1-9][0-9]*)$"))'
}
actual=$(root_id "$staged")
[[ $actual == "$id" ]] || { echo 'Baked macaroon has the wrong root ID.' >&2; exit 1; }
shopt -s dotglob nullglob
for other in *.macaroon; do
    case $other in admin.macaroon|readonly.macaroon|invoice.macaroon) continue ;; esac
    [[ -f $other ]] || continue
    if ! other_id=$(root_id "./$other"); then
        printf 'Warning: could not check the root ID of %q.\n' "$other" >&2
    elif [[ $other_id == "$id" ]]; then
        printf 'Warning: %q also uses root ID %s. Revoking it revokes both credentials.\n' "$other" "$id" >&2
    fi
done
chmod 600 "$staged"
# Hard-link the finished file without overwriting an existing credential.
ln "$staged" "$name"
[[ $name -ef $staged ]] || exit 1
printf '%s\n' "$id"
BAKE
}

macaroon_token() {
    read_container -w "$wallet_dir" lnd bash -se -o pipefail -- "$1" "$2" <<'READ'
set +x
set +a
name=$1
[ -f "$name" ] && [ ! -L "$name" ] || exit 1
for shared in admin.macaroon readonly.macaroon; do
    if [ "$name" != "$shared" ] && [ "$name" -ef "$shared" ]; then exit 1; fi
done
# Take one in-memory snapshot. Both the decoder and the QR consume its bytes.
unset snapshot
snapshot=$(base64 < "$name")
warning=$(builtin printf '%s' "$snapshot" | base64 -d |
    lncli --network=signet printmacaroon --macaroon_file=/dev/stdin 2>/dev/null |
    jq -er --arg expected "$2" '
        select(.root_key_id | type == "string" and test("^(0|[1-9][0-9]*)$"))
        | select($expected == "" or .root_key_id == $expected)
        | select(.permissions | type == "array" and all(.[]; type == "string"))
        | if .root_key_id == "0" then
            "Warning: this macaroon shares root ID 0 and cannot be revoked per phone."
            + (if any(.permissions[]; endswith(":write"))
               then " It includes write permissions. An unrestricted admin copy grants full control." else "" end)
            + (if any(.permissions[]; . == "onchain:read" or . == "uri:/walletrpc.WalletKit/ListAccounts")
               then " ListAccounts can expose account xpubs." else "" end)
          else "" end')
if [[ -n $warning ]]; then printf '%s\n' "$warning" >&2; fi
builtin printf '%s' "$snapshot" | tr '/+' '_-' | tr -d '=\r\n'
READ
}

display_qr() (
    printf '%s\n' 'Warning: scrollback can retain this credential. Clear terminal and multiplexer history after scanning.'
    trap 'printf "\033[3J\033[H\033[2J"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    builtin printf 'lndconnect://%s:8080?macaroon=%s' "$host" "$token" | render_qr ||
        die 'Could not render the pairing QR.'
    printf '%s' 'Press Enter after scanning to clear the QR and scrollback. '
    IFS= read -r || die 'Terminal input closed before Enter.'
)

main() {
    local mode=existing name host token id=''
    case ${1-} in
        --self-test)
            [[ $# == 1 ]] || die "$usage"
            # shellcheck source=scripts/zeus-qr-self-test.sh
            source "$(dirname "${BASH_SOURCE[0]}")/zeus-qr-self-test.sh"
            self_test
            return ;;
        --macaroon)
            [[ $# == 2 ]] || die "$usage"
            name=$2 ;;
        bake)
            [[ ( $# == 2 || $# == 3 ) && ( $2 == view || $2 == pay ) ]] || die "$usage"
            mode=$2
            name=${3-zeus-$mode.macaroon}
            case $name in admin.macaroon|readonly.macaroon|invoice.macaroon)
                die 'Choose a dedicated filename for the phone.' ;;
            esac ;;
        *) die "$usage" ;;
    esac
    [[ $name =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*\.macaroon$ ]] ||
        die 'Choose a .macaroon filename in the signet wallet directory.'
    private_terminal || die 'Use a private terminal for both input and QR output.'
    unlocked_signet || die 'Signet getinfo failed. Create and unlock the signet wallet before pairing.'
    host=$(read_container tor cat /var/lib/tor/zeus-lnd/hostname) ||
        die 'Could not read the Zeus onion hostname. Check the Tor overlay.'
    valid_onion "$host" || die 'Invalid v3 onion hostname or checksum.'

    if [[ $mode != existing ]]; then
        id=$(bake_macaroon "$mode" "$name") || die 'Bake failed. No QR displayed.'
        [[ $id =~ ^[1-9][0-9]*$ ]] || die 'Missing bake receipt. No QR displayed.'
        printf 'Root key ID %s  %s\n' "$id" "$name"
    fi
    token=$(macaroon_token "$name" "$id") || die 'Could not read or decode the selected signet macaroon.'
    if [[ -z $token || $token == *[!A-Za-z0-9_-]* ]] || (( ${#token} % 4 == 1 )); then
        die 'Empty or invalid signet credential.'
    fi
    display_qr
}
main "$@"
