#!/usr/bin/env bash
set -euo pipefail
[[ $# == 1 && $1 == --self-test ]] || { echo 'Usage: check-compose-zeus.sh --self-test' >&2; exit 2; }
if ! docker compose version >/dev/null 2>&1; then
    echo 'SKIP Zeus Compose checks (docker compose unavailable)'
    exit 0
fi
cd "$(dirname "$0")/.."
export TI_WALLETS=/tmp/ti-zeus-compose-test
uv run --no-project python -I - <<'PY'
import json
import subprocess
from pathlib import Path

ip = "172.31.250.240"
fragment = Path("docker/tor/zeus-lnd.conf").resolve()
target = "/etc/tor/torrc.d/zeus-lnd.conf"
overlay = "examples/compose.zeus-lnd.yaml"


def config(files):
    cmd = ["docker", "compose", "--env-file", "/dev/null", "--profile", "*"]
    for file in files:
        cmd.extend(["-f", file])
    return json.loads(subprocess.check_output([*cmd, "config", "--format", "json"]))


def mounts(service):
    return {v["target"]: v for v in service["volumes"]}


settings = [line for line in fragment.read_text().splitlines() if line and not line.startswith("#")]
assert settings == [
    "HiddenServiceDir /var/lib/tor/zeus-lnd",
    "HiddenServiceVersion 3",
    f"HiddenServicePort 8080 {ip}:8080",
], "unexpected onion mapping"

storage_configs = {"named volumes": [], "wallet override": ["examples/compose.override.example.yaml"]}
for storage, extra in storage_configs.items():
    files = ["compose.yaml", *extra]
    stock = config(files)
    paired = config([*files, overlay])
    base = stock["services"]
    phone = paired["services"]
    assert base.keys() == phone.keys(), "service list changed"
    assert stock["networks"] == paired["networks"], "network definitions changed"
    assert paired["networks"]["backend"]["internal"], "backend must be internal"
    for name, service in phone.items():
        assert not service.get("ports") and not base[name].get("ports"), f"{name} publishes a port"
        assert set(service["networks"]) == set(base[name]["networks"]), f"{name} networks changed"

    cmd = base["lnd"]["command"]
    assert "--bitcoin.signet" in cmd and "--bitcoind.rpccookie=/cookie/.cookie" in cmd
    assert phone["trust-issues"]["environment"]["TRUST_ISSUES_NETWORK"] == "signet"
    assert not any(flag.startswith("--restlisten") for flag in cmd), "stock LND has a REST bind"
    assert phone["lnd"]["command"] == [*cmd, f"--restlisten={ip}:8080"], "LND command drift"
    assert phone["lnd"]["networks"]["backend"]["ipv4_address"] == ip, "LND backend IP"
    assert mounts(base["lnd"]) == mounts(phone["lnd"]), "LND wallet or cookie mount changed"
    cookie = mounts(phone["lnd"])["/cookie"]
    assert cookie["read_only"] and cookie["source"] == mounts(phone["trust-issues"])["/data"]["source"]

    tor_mounts = mounts(phone["tor"])
    conf = tor_mounts.pop(target)
    assert tor_mounts == mounts(base["tor"]), "Tor storage changed or stock has a fragment"
    assert conf["type"] == "bind" and conf["source"] == str(fragment) and conf["read_only"]
    print(f"PASS stock and Zeus Compose configs ({storage})")
PY
