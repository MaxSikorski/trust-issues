# Use synthetic inputs throughout.
# The test overrides functions called from the sourced production script.
# shellcheck shell=bash disable=SC2329
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    echo 'run scripts/zeus-qr.sh --self-test'
    exit 0
fi

self_test() (
    local tmp fixture_host scenario=ok result repo expected_token name
    repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    mkdir "$tmp/wallet" "$tmp/bin"
    export PATH="$tmp/bin:$PATH"
    export UV_CACHE_DIR="$tmp/uv-cache" UV_OFFLINE=1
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
        staged=${3#--save_to=}
        role=view
        if [[ " $* " == *' uri:/routerrpc.Router/SendPaymentV2 '* ]]; then role=pay; fi
        file_id=$id
        if [[ $scenario == wrong-id ]]; then file_id=0; fi
        printf '%s %s\n\373\377\000' "$file_id" "$role" > "$staged"
        case $scenario in
            collision) cp "$staged" .manual-phone.macaroon ;;
            publish-failure) echo 'other writer' > raced.macaroon ;;
        esac
        shift 3
        printf '%s\n' "$@" > grants
        echo 'synthetic lncli output must stay private'
        [[ $scenario != bake-failure ]] || exit 1
        jq --arg id "$id" '.root_key_ids += [$id]' ids.json > next.json
        mv next.json ids.json ;;
    printmacaroon)
        [[ $2 == --macaroon_file=* && $scenario != corrupt ]] || exit 1
        path=${2#--macaroon_file=}
        {
            read -r id role
            [[ $(base64) == '+/8A' ]] || exit 1
        } < "$path"
        case $role in
            admin) permissions='["onchain:read","offchain:write"]' ;;
            readonly) permissions='["onchain:read"]' ;;
            invoice) permissions='["invoices:write"]' ;;
            view|pay) permissions='["uri:/lnrpc.Lightning/GetInfo"]' ;;
            *) exit 1 ;;
        esac
        if [[ $scenario == replace ]]; then cp admin.macaroon swap.macaroon; fi
        jq -n --arg id "$id" --argjson permissions "$permissions" \
            '{root_key_id:$id, permissions:$permissions, caveats:["synthetic decoder output must stay private"]}' ;;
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
    printf '0 readonly\n\373\377\000' > readonly.macaroon
    ln readonly.macaroon shared-alias.macaroon
    printf '0 admin\n\373\377\000' > admin.macaroon
    printf '0 invoice\n\373\377\000' > invoice.macaroon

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
        if [[ $1 == bash && $scenario == partial ]]; then printf '\373'; exit 1; fi
        "$@"
    )
    render_qr() {
        echo render >> calls
        [[ $(cat) == "lndconnect://$fixture_host:8080?macaroon=$expected_token" ]] || return 1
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

    [[ $(bash "$repo/scripts/zeus-qr-self-test.sh") == 'run scripts/zeus-qr.sh --self-test' ]] ||
        die 'FAIL standalone self-test invocation'
    echo 'PASS standalone self-test prints the runnable command'

    # Exercise the documented override with Compose's offline config renderer.
    uv run --no-project python -I - "$repo" <<'DOCS'
import ipaddress
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

repo = Path(sys.argv[1])
section = (repo / "README.md").read_text().split("### Connect Zeus ", 1)[1].split("\n### ", 1)[0]
setting = "wallet-unlock-password-file=/run/secrets/lnd-wallet-password"
assert f"`{setting}`" in section and "/root/.lnd/lnd.conf" in section
assert "0600" in section and "bind-mount it read-only" in section
assert "replaces LND's entire Compose `command`" in section
assert "docker compose --profile lnd down" in section and "docker compose up -d tor lnd" in section
assert "previously paired phone can send it the macaroon" in section
snippet = re.search(r"^```yaml\n(networks:.*?)^```", section, re.M | re.S).group(1)
if not shutil.which("docker") or subprocess.run(
    ["docker", "compose", "version"], capture_output=True
).returncode:
    print("SKIP README Compose config rendering (docker compose unavailable)")
    sys.exit(0)
override = Path("override.yaml")
override.write_text(snippet + f"""
services:
  lnd:
    command: ["--{setting}"]
    volumes:
      - ./fixture.conf:/root/.lnd/lnd.conf:ro
      - ./fixture-password:/run/secrets/lnd-wallet-password:ro
""")
cmd = ["docker", "compose", "--env-file", "/dev/null", "--profile", "lnd",
       "-f", str(repo / "compose.yaml"), "-f", str(override)]


def config(args):
    return json.loads(subprocess.check_output([*cmd, *args, "config", "--format", "json"]))


assert "--" + setting in config([])["services"]["lnd"]["command"]
paired = config(["-f", str(repo / "examples/compose.zeus-lnd.yaml")])
lnd = paired["services"]["lnd"]
assert "--" + setting not in lnd["command"] and "--bitcoin.signet" in lnd["command"]
mounts = {v["target"]: v for v in lnd["volumes"]}
assert all(mounts[target]["read_only"] for target in ["/root/.lnd/lnd.conf", setting.split("=")[1]])
print("PASS mounted auto-unlock configuration survives Zeus command replacement")

backend = paired["networks"]["backend"]
pool, = backend["ipam"]["config"]
subnet = ipaddress.ip_network(pool["subnet"])
dynamic = ipaddress.ip_network(pool["ip_range"])
assert backend["internal"] and str(subnet) == "172.31.250.0/24" and dynamic.subnet_of(subnet)
assert lnd["networks"]["backend"]["ipv4_address"] == "172.31.250.240"
assert all(subnet[i] not in dynamic for i in range(240, 256))
print("PASS README IPAM snippet reserves .240 through .255 and documents network recreation")
DOCS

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
    expected_token=MyB2aWV3Cvv_AA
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
    expected_token=NCBwYXkK-_8A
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
        if grep -q 'allocated root ID' "$result"; then die 'FAIL false allocation receipt'; fi
        [[ ! -e zeus-pay.macaroon ]] || die 'FAIL failed bake published a credential'
        if compgen -G '.zeus-bake.*' >/dev/null; then die 'FAIL failed bake cleanup'; fi
    done
    expected_token=NSB2aWV3Cvv_AA
    scenario=collision
    : > undecodable.macaroon
    (main bake view second.macaroon) >"$result" 2>&1 <<< ''
    grep -Fq '.manual-phone.macaroon also uses root ID 5' "$result" || die 'FAIL missed shared ID'
    grep -Fq 'could not check the root ID of undecodable.macaroon' "$result" || die 'FAIL silent unchecked peer'
    scenario=wrong-id
    refuse 'wrong root ID' bake view mismatch.macaroon
    grep -Fq 'allocated root ID 6' "$result" || die 'FAIL wrong-ID recovery receipt'
    [[ ! -e mismatch.macaroon ]] || die 'FAIL published wrong ID'
    scenario=publish-failure
    refuse 'allocated root ID 8' bake pay raced.macaroon
    [[ $(cat raced.macaroon) == 'other writer' ]] || die 'FAIL overwrote other writer'
    if compgen -G '.zeus-bake.*' >/dev/null; then die 'FAIL staged credential left behind'; fi
    echo 'PASS post-bake ID verification, shared-ID warning and recovery ID on publication failure'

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
    refuse 'Could not read or decode' --macaroon empty.macaroon
    refuse 'Could not read or decode' --macaroon shared-alias.macaroon
    echo 'PASS concurrent bake refusal, failed bakes, invalid ID lists, aliases and failed credential reads'

    cp readonly.macaroon phone-read.macaroon
    expected_token=MCByZWFkb25seQr7_wA
    for name in readonly.macaroon phone-read.macaroon; do
        (main --macaroon "$name") >"$result" 2>&1 <<< ''
        grep -q 'root ID 0.*revoked per phone.*ListAccounts' "$result" || die 'FAIL readonly warning'
        if grep -q 'write permissions' "$result"; then die 'FAIL readonly warned for writes'; fi
    done
    cp admin.macaroon phone-admin.macaroon
    expected_token=MCBhZG1pbgr7_wA
    for name in admin.macaroon phone-admin.macaroon; do
        (main --macaroon "$name") >"$result" 2>&1 <<< ''
        grep -q 'root ID 0.*write permissions' "$result" || die 'FAIL admin warning'
    done
    cp phone.macaroon swap.macaroon
    expected_token=NCBwYXkK-_8A
    scenario=replace
    (main --macaroon swap.macaroon) >"$result" 2>&1 <<< ''
    cmp -s swap.macaroon admin.macaroon || die 'FAIL replacement fixture'
    if grep -q 'root ID 0' "$result"; then die 'FAIL unexpected shared-ID warning'; fi
    echo 'PASS root-0 warnings on renamed copies and QR from validated bytes after replacement'
    scenario=ok
    if (main --macaroon phone.macaroon) >"$result" 2>&1 </dev/null; then die 'FAIL accepted EOF as Enter'; fi
    [[ $(cat "$result") == *'before Enter.'$'\n'"$clear" ]] || die 'FAIL clear on EOF'
    if grep -q 'synthetic .* output' "$result"; then die 'FAIL lncli output leaked'; fi
    echo 'PASS existing credential warnings, QR encoding and clear after Enter or EOF'
)
