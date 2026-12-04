#!/usr/bin/env bash
set +x
set -euo pipefail
export LC_ALL=C
unset CDPATH
umask 077

repo=$(cd -P "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
wallet_dir=${HOME:?}/trust-issues-signet
lan=false

die() { echo "$*" >&2; exit 1; }
usage() {
    echo 'Usage: scripts/quickstart.sh [--dir PATH] [--lan|--local]
       scripts/quickstart.sh status|stop [--dir PATH]
       scripts/quickstart.sh --self-test' >&2
    exit 2
}

# Resolve existing ancestors before creating anything (also works on macOS).
wallet_path() {
    local path=$1 parent suffix='' home
    [[ $path == /* ]] || path="$(pwd -P)/$path"
    case "$path/" in
        "$repo/"*|/tmp/*|/private/tmp/*|/var/folders/*|/private/var/folders/*|*/scratch*/*|*/../*)
            die 'Choose a permanent wallet folder outside the checkout, temp and scratch folders, without .. components.' ;;
    esac
    while [[ ! -d $path ]]; do
        [[ ! -e $path && ! -L $path ]] || die 'The wallet path must be a directory.'
        parent=${path%/*}
        [[ ${path##*/} == . || -z ${path##*/} ]] || suffix="/${path##*/}$suffix"
        path=${parent:-/}
    done
    path=$(cd -P "$path" && pwd -P) || die 'Cannot read the wallet folder.'
    path=${path%/}$suffix
    case "$path/" in
        /|"$repo/"*|/tmp/*|/private/tmp/*|/var/folders/*|/private/var/folders/*|*/scratch*/*)
            die 'Choose a permanent wallet folder outside the checkout, temp and scratch folders.' ;;
    esac
    home=$(cd -P "$HOME" 2>/dev/null && pwd -P) || home=$HOME
    [[ $repo/ != "$path/"* && $path != "$home" ]] || die 'Choose a dedicated wallet subfolder.'
    case "$path$repo" in *:*|*[[:cntrl:]]*) die 'Compose paths must be free of colons and control characters.' ;; esac
    printf '%s\n' "$path"
}

# Only a new, empty or earlier quickstart folder: never take over ~/Documents.
check_wallet_contents() {
    local dir=$1
    [[ -d $dir ]] || return 0
    [[ ! -f $dir/.trust-issues-quickstart ]] || return 0
    # Folders from before the marker existed still have the quickstart's env.
    if [[ -f $dir/env ]] && grep -qx 'export COMPOSE_PROJECT_NAME=trust-issues-quickstart' "$dir/env"; then return 0; fi
    [[ -z $(ls -A "$dir") ]] || die "$dir already has files that the quickstart didn't create. Choose a new or empty folder with --dir."
}

require_compose() {
    local version major minor patch
    command -v docker >/dev/null || die 'Install Docker Desktop on Mac, or Docker Engine and the Compose plugin on Linux.'
    docker info >/dev/null 2>&1 || die 'Docker is unavailable. Open Docker Desktop, or start Docker Engine and check your user can run docker info.'
    version=$(docker compose version --short 2>/dev/null) || die 'Install the Docker Compose plugin or update Docker Desktop.'
    [[ $version =~ ^v?([0-9]+)\.([0-9]+)\.([0-9]+)([-+].*)?$ ]] || die 'Cannot read the Compose version. Update Docker Desktop or the Compose plugin.'
    major=$((10#${BASH_REMATCH[1]})); minor=$((10#${BASH_REMATCH[2]})); patch=$((10#${BASH_REMATCH[3]}))
    (( major > 2 || (major == 2 && (minor > 24 || (minor == 24 && patch >= 4))) )) ||
        die "Compose $version is too old for !override. Update Docker Desktop or the Compose plugin to 2.24.4 or later."
}

# A dated hard link preserves the exact old file before the atomic rename.
backup() {
    local file=$1 dest
    dest="$file.bak-$(date -u +%Y%m%dT%H%M%SZ)-$$"
    while [[ -e $dest || -L $dest ]]; do dest+=.1; done
    # Hard links fail on FAT/exFAT disks; a copy keeps the same content.
    ln "$file" "$dest" 2>/dev/null || cp -p "$file" "$dest"
}

write_config() {
    local file=$1 tmp
    tmp=$(mktemp "$wallet_dir/.quickstart.XXXXXX")
    cat > "$tmp"
    if [[ -f $file ]]; then
        if cmp -s "$tmp" "$file"; then
            rm "$tmp"
            chmod 600 "$file"
            return
        fi
        backup "$file"
    fi
    mv -f "$tmp" "$file"
}

setup_files() {
    local name path files local_overlay="$wallet_dir/compose.electrum-local.yaml"
    mkdir -p "$wallet_dir"
    chmod 700 "$wallet_dir"
    [[ -f $wallet_dir/.trust-issues-quickstart ]] || echo 'Created by scripts/quickstart.sh (Trust Issues, signet).' > "$wallet_dir/.trust-issues-quickstart"
    for name in tor trust-issues cln lnd; do
        path="$wallet_dir/$name"
        [[ ! -L $path ]] || die "Choose a real directory for $name instead of a symlink."
        mkdir -p "$path"
        # The service may already own its 0700 directory after a previous run.
        if [[ -O $path ]]; then chmod 700 "$path"; fi
    done
    for name in compose.override.yaml compose.electrum-local.yaml env; do
        path="$wallet_dir/$name"
        [[ ! -L $path && ( ! -e $path || -f $path ) ]] || die "Expected a regular file for $name."
    done
    # Escape literals for Compose interpolation and YAML single-quoted scalars.
    path=${wallet_dir//\$/\$\$}
    path=${path//\'/\'\'}
    write_config "$wallet_dir/compose.override.yaml" <<EOF
services:
  tor:
    volumes: !override
      - '$path/tor:/var/lib/tor'
  trust-issues:
    volumes: !override
      - '$path/trust-issues:/data'
  cln:
    volumes: !override
      - '$path/cln:/root/.lightning'
      - '$path/trust-issues:/bitcoin/signet:ro'
  lnd:
    volumes: !override
      - '$path/lnd:/root/.lnd'
      - '$path/trust-issues:/cookie:ro'
networks:
  backend:
    ipam:
      config: !override
        - subnet: 172.31.250.0/24
          ip_range: 172.31.250.0/25
EOF
    files="$repo/compose.yaml:$wallet_dir/compose.override.yaml:$repo/examples/compose.electrum.yaml"
    if [[ $lan == true ]]; then
        echo 'LAN mode publishes unauthenticated Electrum on all host interfaces. Use a trusted network.'
    else
        write_config "$local_overlay" <<'EOF'
services:
  electrum-forward:
    ports: !override ["127.0.0.1:50001:50001"]
EOF
        files+=":$local_overlay"
    fi
    write_config "$wallet_dir/env" <<EOF
export COMPOSE_FILE=$(printf '%q' "$files")
export COMPOSE_PATH_SEPARATOR=:
export COMPOSE_PROJECT_NAME=trust-issues-quickstart
export TRUST_ISSUES_QUICKSTART_LAN=$lan
EOF
    # Retire this file only after the new env no longer refers to it.
    if [[ $lan == true && -f $local_overlay ]]; then backup "$local_overlay"; rm "$local_overlay"; fi
}

# The mode of the last start, so a plain restart keeps --lan.
remembered_lan() {
    if [[ -f $1 ]] && grep -qx 'export TRUST_ISSUES_QUICKSTART_LAN=true' "$1"; then echo true; else echo false; fi
}

load_env() {
    [[ -f $wallet_dir/env && ! -L $wallet_dir/env ]] || die 'No quickstart env file here. Run setup first, or select its folder with --dir.'
    # shellcheck disable=SC1091
    source "$wallet_dir/env"
}

port_busy() { (: <>/dev/tcp/127.0.0.1/50001) 2>/dev/null; }

check_resources() {
    local available docker_disk docker_os=''
    # Our own running forwarder owns the port on a rerun; anything else fails late.
    if port_busy && [[ -z $(docker compose ps -q electrum-forward 2>/dev/null) ]]; then
        die 'Port 50001 is already in use by another app (maybe another Electrum server). Stop it, then run the quickstart again.'
    fi
    available=$(free_kb "$wallet_dir")
    if [[ ! $available =~ ^[0-9]+$ ]] || (( available < 5 * 1024 * 1024 )); then
        echo 'Could not confirm 5 GB free on the wallet disk. Make room there before the build.' >&2
    fi
    docker_disk=$(docker_disk_dir) || docker_disk=''
    docker_os=${docker_disk%%|*} docker_disk=${docker_disk#*|}
    available=''
    [[ -n $docker_disk ]] && available=$(free_kb "$docker_disk")
    if [[ ! $available =~ ^[0-9]+$ ]] || (( available < 5 * 1024 * 1024 )); then
        echo 'Could not confirm 5 GB free for Docker (images and the build). Make room on the disk Docker uses.' >&2
    fi
    if [[ $docker_os == 'Docker Desktop'* ]]; then
        echo 'Docker Desktop also has its own disk limit: Settings, Resources, "Disk usage limit".' >&2
    fi
}

free_kb() { df -Pk "$1" 2>/dev/null | awk 'END {print $4}'; }

# Prints "<Docker OS>|<folder on this computer where Docker keeps images>".
# DockerRootDir is a path inside Docker's virtual machine on macOS (OrbStack,
# Docker Desktop), so there we measure the Mac folder that holds that disk.
docker_disk_dir() {
    local info os root dir='' d
    info=$(docker info --format '{{.OperatingSystem}}|{{.DockerRootDir}}' 2>/dev/null) || return 1
    os=${info%%|*} root=${info#*|}
    case $os in
        OrbStack*) dir=$HOME ;; # its disk grows inside the Mac's home disk
        'Docker Desktop'*)
            dir=$HOME
            for d in "$HOME/Library/Containers/com.docker.docker" "$HOME/.docker/desktop"; do
                if [[ -d $d ]]; then dir=$d; break; fi
            done ;;
        *)
            if [[ -n $root && -d $root ]]; then
                dir=$root
            elif [[ $(uname -s) == Darwin ]]; then
                # Colima, Rancher Desktop and similar: the folder is inside a VM
                # whose disk lives on the Mac's home disk.
                dir=$HOME
            fi ;;
    esac
    printf '%s|%s\n' "$os" "$dir"
}

prepare_mount() {
    local service=$1 account=$2 mount=$3
    # A running service already owns its folder, and a one-off container would
    # clash with its fixed address.
    [[ -z $(docker compose ps -q "$service" 2>/dev/null) ]] || return 0
    # Use the IDs in the actual image, including on rootless Docker. Only change
    # the mount itself; existing wallet files and Tor keys keep their modes.
    docker compose run --rm --no-deps -T --user 0:0 --entrypoint sh "$service" -ec '
        chown "$(id -u "$1"):$(id -g "$1")" "$2"
        chmod 700 "$2"
    ' sh "$account" "$mount" || die "Docker could not prepare the $service folder (see the Docker error above). An overlapping address pool is covered under Troubleshooting in docs/try-it.md; otherwise choose a local disk shared with Docker that supports Unix permissions."
}

logs_hint() {
    printf 'To see what happened, run:\n  source %q\n  docker compose logs --tail=50 tor trust-issues electrum-forward\n' "$wallet_dir/env" >&2
}

# The forwarder depends on service_healthy. Poll while Compose itself is
# waiting, so a slow first sync has visible progress and a real deadline.
wait_healthy() {
    local pid=$1 start=$SECONDS next=30 elapsed health
    while :; do
        health=$(docker compose ps --format '{{.Health}}' trust-issues) || { logs_hint; return 1; }
        if ! kill -0 "$pid" 2>/dev/null; then
            if [[ $health == healthy ]]; then return 0; fi
            # Compose may give up on the dependency while the node keeps syncing.
            if [[ $health != unhealthy && $health != starting ]] && ! wait "$pid"; then logs_hint; return 1; fi
        fi
        elapsed=$((SECONDS - start))
        if (( elapsed >= 1500 )); then
            echo 'Still waiting for a checked signet tip after 25 minutes.' >&2
            logs_hint
            return 1
        fi
        if (( elapsed >= next )); then
            printf 'Waiting for signet sync over Tor (%d seconds elapsed).\n' "$elapsed"
            next=$((elapsed + 30))
        fi
        sleep 10
    done
}

start_services() (
    docker compose up -d tor trust-issues electrum-forward &
    local pid=$!
    trap 'kill "$pid" 2>/dev/null || true' EXIT
    wait_healthy "$pid" || exit 1
    if ! wait "$pid"; then
        # Retry once now that the health dependency is satisfied.
        docker compose up -d tor trust-issues electrum-forward || { logs_hint; exit 1; }
    fi
    trap - EXIT
)

print_tip() {
    local reply pid watchdog result='"result"[[:space:]]*:[[:space:]]*\{[^{}]*"height"[[:space:]]*:[[:space:]]*([0-9]+)[[:space:]]*[,}]'
    if ! command -v nc >/dev/null; then
        echo 'Skipping the Electrum tip query because nc is unavailable. See tip.height in the status below.'
        return
    fi
    # Some nc builds (ncat) only time out the connect; cut a hung query off.
    reply=$(
        printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"blockchain.headers.subscribe","params":[]}' |
            nc -w 3 127.0.0.1 50001 2>/dev/null &
        pid=$!
        ( command sleep "${tip_timeout:-5}"; kill "$pid" 2>/dev/null ) >/dev/null 2>&1 &
        watchdog=$!
        wait "$pid" || true
        kill "$watchdog" 2>/dev/null || true
    ) || reply=''
    if [[ ${reply%%$'\n'*} =~ $result ]]; then
        echo "Electrum signet tip height: ${BASH_REMATCH[1]}"
    else
        echo 'Could not read an Electrum tip. Check the forwarder logs before connecting Sparrow.'
    fi
}

print_status() {
    local body
    # Dockerfile uses debian:bookworm-slim, which includes bash and coreutils
    # (base64). Keep the cookie and the complete Basic header inside that shell.
    if ! body=$(docker compose exec -T trust-issues bash -c '
        set +x
        set -euo pipefail
        auth=$(base64 < /data/.cookie | tr -d "\n")
        exec 3<>/dev/tcp/127.0.0.1/38332 4>&3
        printf "GET /status HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Basic %s\r\nConnection: close\r\n\r\n" "$auth" >&4
        IFS= read -r -t 10 line <&3
        [[ $line == HTTP/*" 200 "* ]] || exit 1
        while IFS= read -r -t 10 line <&3; do
            if [[ $line == "$(printf "\r")" ]]; then cat <&3; exit; fi
        done
        exit 1
    ' 2>/dev/null); then
        echo 'Could not read node status. Check that Trust Issues is running and can read its private data folder.' >&2
        logs_hint
        return 1
    fi
    if command -v jq >/dev/null; then jq . <<< "$body"; else printf '%s\n' "$body"; fi
}

main() {
    local action=start dir_set=false lan_flag=''
    if [[ $# == 1 && $1 == --self-test ]]; then self_test; return; fi
    while (( $# )); do
        case $1 in
            --dir) [[ $dir_set == false && $# -ge 2 && -n $2 && $2 != --* ]] || usage
                wallet_dir=$2; dir_set=true; shift ;;
            --lan|--local) [[ -z $lan_flag ]] || usage; lan_flag=$1 ;;
            status|stop) [[ $action == start ]] || usage; action=$1 ;;
            *) usage ;;
        esac
        shift
    done
    [[ $action == start || -z $lan_flag ]] || usage
    if [[ $(id -u) == 0 && $dir_set == false ]]; then
        # shellcheck disable=SC2016 # The user types $USER; it must stay literal.
        die 'Please run this as your normal user, not with sudo. On Linux, add yourself to the docker group (sudo usermod -aG docker "$USER", then log out and in) or use rootless Docker.'
    fi
    [[ -f $repo/compose.yaml && -f $repo/examples/compose.electrum.yaml ]] ||
        die 'Cannot find the Trust Issues Compose files. Run the script from a complete git checkout.'
    wallet_dir=$(wallet_path "$wallet_dir")
    [[ $action != start ]] || check_wallet_contents "$wallet_dir"
    require_compose
    if [[ $action != start ]]; then
        load_env
        if [[ $action == stop ]]; then docker compose stop; else print_status; fi
        return
    fi
    case $lan_flag in
        --lan) lan=true ;;
        --local) lan=false ;;
        *) lan=$(remembered_lan "$wallet_dir/env") ;;
    esac
    if [[ $lan == true ]]; then
        echo 'Electrum will listen on every network this computer is on (--lan). Use --local to go back to this computer only.'
    else
        echo 'Electrum will listen on this computer only (127.0.0.1:50001). Use --lan to reach it from your home network.'
    fi
    setup_files
    load_env
    check_resources
    echo 'Building Tor, Trust Issues and the Electrum forwarder. Allow 10-20 minutes the first time.'
    docker compose build tor trust-issues electrum-forward
    prepare_mount tor debian-tor /var/lib/tor
    prepare_mount trust-issues trustissues /data
    echo 'Starting services and waiting for a checked signet tip...'
    start_services
    echo 'Synced.'
    print_tip
    echo 'Compare the latest block height at https://mempool.space/signet'
    print_status || echo 'The node is synced; try scripts/quickstart.sh status again in a minute.'
    echo 'Next: level 2 in docs/try-it.md'
    echo 'Sparrow on signet: Private Electrum, 127.0.0.1, port 50001, TCP, SSL off.'
    printf 'For Docker Compose commands from any directory:\n  source %q\n' "$wallet_dir/env"
}

# These shell functions stand in for commands called by the production helpers.
# shellcheck disable=SC2329
self_test() (
    local fixture output path name fake_version=2.24.4 fake_reply mode rc healthy_at=30
    fixture=$(mktemp -d)
    trap 'rm -rf "$fixture"' EXIT
    docker() { die 'FAIL contacted Docker before validating arguments'; }

    for path in "$repo" "$repo/subfolder" /tmp/wallet /private/tmp/wallet /var/folders/x/wallet \
        /private/var/folders/x/wallet "$HOME/scratch-meetup/wallet"; do
        rc=0
        (main --dir "$path") >"$fixture/out" 2>&1 || rc=$?
        [[ $rc == 1 ]] || die 'FAIL unsafe folder accepted'
        grep -q 'permanent wallet folder' "$fixture/out" || die 'FAIL folder refusal message'
    done
    echo 'PASS refused checkout, temp and scratch wallet folders'
    for path in --bogus --dir 'status --lan' 'stop status' '--self-test extra'; do
        local args=()
        read -r -a args <<< "$path"
        rc=0
        (main "${args[@]}") > "$fixture/out" 2>&1 || rc=$?
        [[ $rc == 2 ]] || die 'FAIL usage exit code'
        grep -q '^Usage:' "$fixture/out"
    done

    # Exercise the writer directly. The public entry point always rejects temp folders.
    wallet_dir="$fixture/wallet with spaces"
    setup_files
    load_env
    local files="$repo/compose.yaml:$wallet_dir/compose.override.yaml:$repo/examples/compose.electrum.yaml"
    [[ $COMPOSE_PROJECT_NAME == trust-issues-quickstart && $COMPOSE_FILE == "$files:$wallet_dir/compose.electrum-local.yaml" ]] || die 'FAIL env'
    for path in "$wallet_dir" "$wallet_dir"/{tor,trust-issues,cln,lnd}; do
        [[ $(find "$path" -prune -type d -perm 0700 -print) == "$path" ]] || die 'FAIL directory mode'
    done
    for path in "$wallet_dir"/{compose.override.yaml,compose.electrum-local.yaml,env}; do
        [[ $(find "$path" -prune -type f -perm 0600 -print) == "$path" ]] || die 'FAIL file mode'
    done
    for name in tor:/var/lib/tor trust-issues:/data cln:/root/.lightning trust-issues:/bitcoin/signet:ro lnd:/root/.lnd trust-issues:/cookie:ro; do
        grep -Fqx "      - '$wallet_dir/$name'" "$wallet_dir/compose.override.yaml"
    done
    [[ $(grep -c 'volumes: !override' "$wallet_dir/compose.override.yaml") == 4 ]] || die 'FAIL mount overrides'
    grep -Fqx '      config: !override' "$wallet_dir/compose.override.yaml"
    grep -Fqx '        - subnet: 172.31.250.0/24' "$wallet_dir/compose.override.yaml"
    grep -Fqx '          ip_range: 172.31.250.0/25' "$wallet_dir/compose.override.yaml"
    grep -Fqx '    ports: !override ["127.0.0.1:50001:50001"]' "$wallet_dir/compose.electrum-local.yaml"
    echo 'PASS private folders, six bind mounts, reserved addresses, loopback port and sourceable env'

    printf 'previous configuration\n' > "$wallet_dir/compose.override.yaml"
    setup_files
    setup_files
    local backups=("$wallet_dir"/compose.override.yaml.bak-*)
    [[ ${#backups[@]} == 1 && $(cat "${backups[0]}") == 'previous configuration' ]] || die 'FAIL backup'
    lan=true
    setup_files > "$fixture/out"
    load_env
    [[ ! -e $wallet_dir/compose.electrum-local.yaml && $COMPOSE_FILE == "$files" ]] || die 'FAIL LAN env'
    backups=("$wallet_dir"/compose.electrum-local.yaml.bak-*)
    [[ -f ${backups[0]} ]] || die 'FAIL retired overlay backup'
    echo 'PASS rerun preserves the previous file and LAN mode retires the loopback overlay'

    # Review findings (2026-12-01): each was a failing case before its fix.
    mkdir -p "$fixture/full" "$fixture/marked" "$fixture/empty"
    echo keep > "$fixture/full/important.txt"
    : > "$fixture/marked/.trust-issues-quickstart"
    if (check_wallet_contents "$fixture/full") >"$fixture/out" 2>&1; then die 'FAIL non-empty foreign folder accepted'; fi
    grep -q 'already has files' "$fixture/out" || die 'FAIL foreign folder message'
    check_wallet_contents "$fixture/marked"
    check_wallet_contents "$fixture/empty"
    mkdir -p "$fixture/older"
    printf 'export COMPOSE_PROJECT_NAME=trust-issues-quickstart\n' > "$fixture/older/env"
    check_wallet_contents "$fixture/older" || die 'FAIL folder from an earlier quickstart refused'
    check_wallet_contents "$fixture/does-not-exist"
    [[ -f "$fixture/wallet with spaces/.trust-issues-quickstart" ]] || die 'FAIL marker not written'
    id() { [[ $1 == -u ]] && echo 0; }
    rc=0; (main) >"$fixture/out" 2>&1 || rc=$?
    if [[ $rc != 1 ]] || ! grep -q 'docker group' "$fixture/out"; then die 'FAIL root without --dir accepted'; fi
    unset -f id
    ln() { return 1; }
    printf 'old\n' > "$fixture/bk"
    backup "$fixture/bk"
    unset -f ln
    backups=("$fixture"/bk.bak-*)
    [[ $(cat "${backups[0]}") == old ]] || die 'FAIL backup without hard links'
    nc() { cat >/dev/null; exec sleep 30; }
    tip_timeout=1
    [[ $(print_tip) == 'Could not read an Electrum tip.'* ]] || die 'FAIL hanging nc not cut off'
    unset -f nc
    echo 'PASS foreign folders refused, marker kept, root refused, backup without hard links, hanging nc cut off'

    docker() {
        case "$*" in
            info) return 0 ;;
            'compose version --short') echo "$fake_version" ;;
            "compose ps --format {{.Health}} trust-issues")
                if (( SECONDS >= healthy_at )); then echo healthy; else echo starting; fi ;;
            'compose exec -T trust-issues bash -c '*)
                [[ $# == 7 ]] || return 1
                # Run the *actual* container shell with local files for the two
                # ends of the socket. No cookie or header crosses into its argv.
                local script
                # shellcheck disable=SC2016 # Expanded by the child bash.
                script=$(sed -e 's|/data/\.cookie|"$fixture/cookie"|' \
                    -e 's|exec 3<>/dev/tcp/127\.0\.0\.1/38332 4>\&3|exec 3<"$fixture/response" 4>"$fixture/request"|' <<< "$7")
                [[ $script != *'/dev/tcp/'* && $script != *'/data/.cookie'* ]] || return 1
                bash -c "$script" ;;
            *) return 1 ;;
        esac
    }
    fake_version=2.24.3
    if (require_compose) >"$fixture/out" 2>&1; then die 'FAIL old Compose accepted'; fi
    for fake_version in 2.24.4 5.5.0; do require_compose; done
    echo 'PASS Compose 2.24.3 refused, 2.24.4 and 5.5.0 accepted'

    # Bash SECONDS normally measures wall time. Shadow it with a plain counter.
    unset SECONDS
    SECONDS=0
    sleep() { [[ $1 == 10 ]] || die 'FAIL polling interval'; SECONDS=$((SECONDS + 10)); }
    # A completed Compose client, as after a normal detached start.
    (exit 0) &
    local pid=$!
    wait "$pid"
    healthy_at=40
    wait_healthy "$pid" > "$fixture/out"
    [[ $SECONDS == 40 && $(wc -l < "$fixture/out") -eq 1 ]] || die 'FAIL progress timing'
    grep -Fq '(30 seconds elapsed)' "$fixture/out"
    healthy_at=2000
    SECONDS=0
    if wait_healthy "$pid" >"$fixture/out" 2>&1; then die 'FAIL timeout'; fi
    [[ $SECONDS == 1500 ]] || die 'FAIL timeout timing'
    grep -q 'after 25 minutes' "$fixture/out"
    grep -q 'docker compose logs' "$fixture/out"
    echo 'PASS health polling, 30-second progress and 25-minute timeout with log command'

    nc() {
        [[ $* == '-w 3 127.0.0.1 50001' ]] || return 1
        IFS= read -r line
        [[ $line == '{"jsonrpc":"2.0","id":1,"method":"blockchain.headers.subscribe","params":[]}' ]] || return 1
        echo "$fake_reply"
    }
    fake_reply='{"id":1,"jsonrpc":"2.0","result":{"height":12345,"hex":"abcd"}}'
    [[ $(print_tip) == 'Electrum signet tip height: 12345' ]] || die 'FAIL Electrum height'
    fake_reply='garbage'
    [[ $(print_tip) == 'Could not read an Electrum tip.'* ]] || die 'FAIL malformed Electrum reply'
    unset -f nc
    [[ $(PATH="$fixture" print_tip) == 'Skipping the Electrum tip query'* ]] || die 'FAIL missing nc'
    echo 'PASS Electrum height, malformed reply and missing nc'

    export fixture
    local cookie='user:fixture-password' encoded
    printf '%s' "$cookie" > "$fixture/cookie"
    encoded=$(base64 < "$fixture/cookie" | tr -d '\n')
    for mode in ok denied; do
        if [[ $mode == ok ]]; then
            printf 'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{"synced":true}' > "$fixture/response"
        else
            printf 'HTTP/1.0 401 Unauthorized\r\n\r\n%s' "$cookie" > "$fixture/response"
        fi
        rc=0
        output=$(print_status 2>&1) || rc=$?
        [[ $output != *"$cookie"* && $output != *"$encoded"* && $output != *'Authorization:'* ]] || die 'FAIL private status output'
        if [[ $mode == ok ]]; then
            [[ $rc == 0 && $output == *'"synced"'* && $output == *true* && $output != *HTTP/* ]] || die 'FAIL status body'
        else
            [[ $rc == 1 && $output == *'Could not read node status.'* ]] || die 'FAIL status refusal'
        fi
        grep -Fqx $'GET /status HTTP/1.0\r' "$fixture/request"
        grep -Fqx "Authorization: Basic $encoded"$'\r' "$fixture/request"
    done
    echo 'PASS authenticated GET /status, JSON body and private credentials on success and refusal'

    # Rerun while running: no one-off container; a foreign port owner stops us early.
    local running=yes
    docker() {
        case "$*" in
            'compose ps -q tor'|'compose ps -q trust-issues') [[ $running == yes ]] && echo abc123 ;;
            'compose ps -q electrum-forward') [[ $running == yes ]] && echo def456 ;;
            'compose run '*) return 1 ;;
            *) return 1 ;;
        esac
        return 0
    }
    prepare_mount trust-issues trustissues /data
    port_busy() { return 0; }
    df() { printf 'Filesystem 1024-blocks Used Available\nx 1 1 99999999\n'; }
    check_resources 2>/dev/null
    running=no
    if (check_resources) >"$fixture/out" 2>&1; then die 'FAIL foreign port owner accepted'; fi
    grep -q 'Port 50001 is already in use' "$fixture/out" || die 'FAIL port message'
    if (prepare_mount tor debian-tor /var/lib/tor) >"$fixture/out" 2>&1; then die 'FAIL failed prepare accepted'; fi
    grep -q 'see the Docker error above' "$fixture/out" || die 'FAIL prepare message'
    unset -f port_busy df
    echo 'PASS rerun while running skips the one-off container, foreign port owner stops early, honest Docker errors'

    # Free space: the wallet disk and Docker's own disk, measured on this computer.
    local fake_info fake_free real_home=$HOME
    HOME="$fixture/home"
    mkdir -p "$HOME/Library/Containers/com.docker.docker" "$fixture/dockerroot"
    port_busy() { return 1; }
    docker() {
        case "$*" in
            'info --format {{.OperatingSystem}}|{{.DockerRootDir}}') [[ -n $fake_info ]] && echo "$fake_info" ;;
            *) return 1 ;;
        esac
    }
    df() { echo "$2" >> "$fixture/df-paths"; printf 'Filesystem 1024-blocks Used Available\nx 1 1 %s\n' "$fake_free"; }
    for c in "OrbStack|/var/lib/docker|$HOME" \
        "Docker Desktop|/var/lib/docker|$HOME/Library/Containers/com.docker.docker" \
        "Ubuntu 24.04.1 LTS|$fixture/dockerroot|$fixture/dockerroot"; do
        fake_info=${c%|*} fake_free=99999999
        : > "$fixture/df-paths"
        check_resources 2> "$fixture/out"
        [[ $(sed -n 2p "$fixture/df-paths") == "${c##*|}" ]] || die "FAIL Docker disk for ${c%%|*}"
        if [[ $c == 'Docker Desktop'* ]]; then
            grep -q 'Disk usage limit' "$fixture/out" || die 'FAIL Docker Desktop limit hint'
        else
            [[ ! -s $fixture/out ]] || die "FAIL warning with room to spare for ${c%%|*}"
        fi
    done
    # Colima, Rancher Desktop and similar on a Mac: Docker's folder is inside a
    # virtual machine, so measure the Mac's home disk instead of warning.
    uname() { echo Darwin; }
    fake_info="Ubuntu 24.04 LTS (colima)|/nonexistent/docker" fake_free=99999999
    : > "$fixture/df-paths"
    check_resources 2> "$fixture/out"
    [[ $(sed -n 2p "$fixture/df-paths") == "$HOME" ]] || die 'FAIL macOS VM backend measured the wrong disk'
    [[ ! -s $fixture/out ]] || die 'FAIL warning for a macOS VM backend with room to spare'
    unset -f uname
    fake_info='OrbStack|/var/lib/docker' fake_free=1024
    check_resources 2> "$fixture/out"
    grep -q 'on the wallet disk' "$fixture/out" || die 'FAIL low wallet disk not reported'
    grep -q 'free for Docker' "$fixture/out" || die 'FAIL low Docker disk not reported'
    fake_info='' fake_free=99999999
    check_resources 2> "$fixture/out"
    grep -q 'free for Docker' "$fixture/out" || die 'FAIL unknown Docker disk not reported'
    grep -q 'on the wallet disk' "$fixture/out" && die 'FAIL wallet disk wrongly reported'
    HOME=$real_home
    unset -f port_busy df docker
    echo 'PASS free space checked on the wallet disk and on Docker'"'"'s own disk (OrbStack, Docker Desktop, Linux), warnings only'

    # --lan is remembered by later plain starts; --local turns it off again.
    lan=false; lan_flag=''
    printf 'export COMPOSE_FILE=x\nexport TRUST_ISSUES_QUICKSTART_LAN=true\n' > "$fixture/env-lan"
    [[ $(remembered_lan "$fixture/env-lan") == true ]] || die 'FAIL LAN mode forgotten'
    printf 'export COMPOSE_FILE=x\n' > "$fixture/env-local"
    [[ $(remembered_lan "$fixture/env-local") == false && $(remembered_lan "$fixture/nope") == false ]] || die 'FAIL LAN default'
    echo 'PASS LAN mode remembered across plain restarts'

    # Drive the public start/status/stop dispatcher. Only the test maps an
    # accepted folder to the temporary filesystem and skips the host TCP probe.
    wallet_path() { printf '%s\n' "$fixture/wallet with spaces"; }
    check_resources() { :; }
    lan=false
    docker() {
        case "$*" in
            info) return 0 ;;
            'compose version --short') echo "$fake_version"; return ;;
        esac
        [[ $COMPOSE_FILE == "$files:$wallet_dir/compose.electrum-local.yaml" &&
            $COMPOSE_PROJECT_NAME == trust-issues-quickstart ]] || return 1
        case "$*" in
            'compose build tor trust-issues electrum-forward'|'compose up -d tor trust-issues electrum-forward'|'compose stop')
                echo "$*" >> "$fixture/actions" ;;
            'compose run --rm --no-deps -T --user 0:0 --entrypoint sh '*) return 0 ;;
            'compose ps --format {{.Health}} trust-issues') echo healthy ;;
            'compose exec -T trust-issues bash -c '*) echo '{"synced":true}' ;;
            *) return 1 ;;
        esac
    }
    nc() { cat >/dev/null; echo '{"result":{"height":12345}}'; }
    (main --dir "$wallet_dir" --local) > "$fixture/out"
    grep -q '^Electrum signet tip height: 12345$' "$fixture/out"
    grep -q '^Next: level 2 in docs/try-it.md' "$fixture/out"
    unset COMPOSE_PROJECT_NAME COMPOSE_FILE
    (main status --dir "$wallet_dir") > "$fixture/out"
    grep -q '"synced"' "$fixture/out"
    (main stop --dir "$wallet_dir")
    [[ $(cat "$fixture/actions") == $'compose build tor trust-issues electrum-forward\ncompose up -d tor trust-issues electrum-forward\ncompose stop' ]] || die 'FAIL lifecycle'
    echo 'PASS setup, status and stop use the selected Compose project, invalid arguments exit 2'
)

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
