#!/usr/bin/env bash
set +x
set -euo pipefail
export LC_ALL=C

print_onion() {
    local host
    if ! host=$(docker compose exec -T tor cat /var/lib/tor/electrum/hostname 2>/dev/null); then
        echo 'Could not read the Electrum hostname. Check that Tor is running with the Electrum overlay.' >&2
        return 1
    fi
    if [[ ! $host =~ ^[a-z2-7]{56}\.onion$ ]]; then
        echo 'Invalid Electrum onion hostname.' >&2
        return 1
    fi
    printf '%s:50001\n' "$host"
}

self_test() (
    local fixture=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaam2dqd.onion
    local reply=$fixture status=0 output
    docker() {
        [[ $# == 6 && $* == 'compose exec -T tor cat /var/lib/tor/electrum/hostname' ]] || return 1
        printf '%s\n' "$reply"
        return "$status"
    }
    [[ $(print_onion) == "$fixture:50001" ]] || exit 1
    for reply in '' 'unexpected contents' "$fixture"$'\nextra'; do
        if output=$(print_onion 2>&1) || [[ $output != 'Invalid Electrum onion hostname.' ]]; then exit 1; fi
    done
    reply=$fixture
    status=1
    if output=$(print_onion 2>&1) || [[ $output != 'Could not read the Electrum hostname.'* ]]; then exit 1; fi
    echo 'PASS Electrum hostname and port, malformed or empty hostname, and failed Docker read'
)

if [[ $# == 0 ]]; then
    print_onion
elif [[ $# == 1 && $1 == --self-test ]]; then
    self_test
else
    echo 'Usage: scripts/electrum-onion.sh [--self-test]' >&2
    exit 2
fi
