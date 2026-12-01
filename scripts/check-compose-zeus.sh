#!/usr/bin/env bash
set -euo pipefail
[[ $# == 1 && $1 == --self-test ]] || { echo 'Usage: check-compose-zeus.sh --self-test' >&2; exit 2; }
if ! docker compose version >/dev/null 2>&1; then
    echo 'SKIP Zeus, BlueWallet and Electrum Compose checks (docker compose unavailable)'
    exit 0
fi
cd "$(dirname "$0")/.."
export TI_WALLETS=/tmp/ti-zeus-compose-test
uv run --no-project python -I - <<'PY'
import json
import os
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


def check_electrum(files, original, description):
    rendered = config([*files, "examples/compose.electrum.yaml"])
    services = rendered["services"]
    node = services["trust-issues"]
    assert services.keys() == original["services"].keys() | {"electrum-forward"}
    for name in original["services"].keys() - {"tor", "trust-issues"}:
        assert services[name] == original["services"][name], f"Electrum changed {name}"
    assert node["environment"]["TRUST_ISSUES_NETWORK"] == "signet"
    assert node["environment"]["TRUST_ISSUES_ELECTRUM_BIND"] == "0.0.0.0:50001"
    # Trust Issues itself stays on the internal network only: no route out.
    assert set(node["networks"]) == {"backend"}
    assert node["networks"]["backend"]["ipv4_address"] == "172.31.250.243"
    assert rendered["networks"]["backend"]["internal"]
    assert "ports" not in node
    assert mounts(node) == mounts(original["services"]["trust-issues"])
    fwd = services["electrum-forward"]
    assert set(fwd["networks"]) == {"backend", "electrum_publish"}
    assert fwd["read_only"] and fwd["cap_drop"] == ["ALL"]
    assert "volumes" not in fwd and "environment" not in fwd
    port, = fwd["ports"]
    assert port.get("host_ip") in (None, "0.0.0.0")
    assert (str(port["published"]), port["target"], port["protocol"]) == ("50001", 50001, "tcp")
    dockerfile = Path("docker/electrum-forward/Dockerfile").read_text()
    assert "TCP:172.31.250.243:50001" in dockerfile and "@sha256:" in dockerfile
    bridge = rendered["networks"]["electrum_publish"]
    assert bridge.get("driver", "bridge") == "bridge" and not bridge.get("internal")
    assert bridge["driver_opts"]["com.docker.network.bridge.enable_ip_masquerade"] == "false"
    assert {name for name, svc in services.items() if "electrum_publish" in svc["networks"]} == {"electrum-forward"}

    tor_mounts = mounts(services["tor"])
    conf = tor_mounts.pop("/etc/tor/torrc.d/electrum.conf")
    assert tor_mounts == mounts(original["services"]["tor"]), "existing Tor mounts changed"
    source = Path("docker/tor/electrum.conf").resolve()
    assert conf["type"] == "bind" and conf["source"] == str(source)
    assert conf["read_only"] and not conf["bind"]["create_host_path"]
    assert source.read_text().splitlines() == [
        "HiddenServiceDir /var/lib/tor/electrum", "HiddenServiceVersion 3",
        "HiddenServicePort 50001 172.31.250.243:50001",
    ]
    print(f"PASS Electrum LAN port via the forwarder, Trust Issues backend-only, Tor mapping ({description})")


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
    assert base["trust-issues"].get("stop_grace_period") == "45s", "shutdown needs time to drain and save"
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

    phone_files = [*files, overlay, "examples/compose.bluewallet.yaml"]
    combined = config(phone_files)
    services = combined["services"]
    assert services.keys() == phone.keys() | {"lndhub", "postgres"}
    for name in phone:
        assert services[name]["networks"] == phone[name]["networks"]
        if name != "tor":
            assert mounts(services[name]) == mounts(phone[name])
    assert services["lnd"]["command"] == phone["lnd"]["command"] + [
        "--rpclisten=127.0.0.1:10009", f"--rpclisten={ip}:10009",
        "--tlsextradomain=lnd", "--tlsautorefresh",
    ], "BlueWallet LND command drift"
    for name, service in services.items():
        if name != "lndhub":
            assert not service.get("ports"), f"{name} publishes a port"

    hub, db = services["lndhub"], services["postgres"]
    assert hub["profiles"] == db["profiles"] == ["bluewallet"]
    port, = hub["ports"]
    assert (port["host_ip"], str(port["published"]), port["target"], port["protocol"]) == (
        "127.0.0.1", "3000", 3000, "tcp"
    )
    assert set(hub["networks"]) == {"backend", "hub_db", "hub_publish"}
    assert hub["networks"]["backend"]["ipv4_address"] == "172.31.250.242"
    assert set(db["networks"]) == {"hub_db"}
    assert {k for k, v in services.items() if "hub_db" in v["networks"]} == {"lndhub", "postgres"}
    assert all(combined["networks"][n].get("internal") for n in ("backend", "hub_db"))
    # Only the hub may join the one non-internal network, which carries the loopback port.
    assert {k for k, v in services.items() if "hub_publish" in v["networks"]} == {"lndhub"}
    assert not combined["networks"]["hub_publish"].get("internal")
    # Live check 2026-11-30: with masquerade off the port still publishes and egress times out.
    assert combined["networks"]["hub_publish"].get("driver_opts") == {
        "com.docker.network.bridge.enable_ip_masquerade": "false"
    }, "hub_publish must not NAT outbound traffic"
    assert hub["platform"] == "linux/amd64"
    assert hub["image"] == "ghcr.io/getalby/lndhub.go:main-a0f7607@sha256:4dc147e54f611939359e7550f488a473aa5ce9478d8da599afc399c585197446"
    assert db["image"] == "postgres:16.16-bookworm@sha256:cd0e9518bda5f2ea667ff84d22795d089720c883f288e215d97ce57437e8ef37"
    assert hub["working_dir"] == "/run/hub" and not hub.get("environment")
    wallet = Path(os.environ["TI_WALLETS"]) / "lndhub"
    hub_files = mounts(hub)
    for src, dst in [("hub.env", ".env"), ("tls.cert", "tls.cert"), ("lndhub.macaroon", "lndhub.macaroon")]:
        v = hub_files.pop(f"/run/hub/{dst}")
        assert v["type"] == "bind" and v["source"] == str(wallet / src) and v["read_only"]
        assert not v["bind"]["create_host_path"]
    assert not hub_files
    assert db["environment"] == {"POSTGRES_PASSWORD_FILE": "/run/secrets/db_password",
                                 "POSTGRES_DB": "lndhub", "POSTGRES_USER": "lndhub"}
    assert db["secrets"][0]["source"] == "db_password"
    assert combined["secrets"]["db_password"]["file"] == str(wallet / "db_password")
    assert mounts(db)["/var/lib/postgresql/data"]["source"] == str(wallet / "pgdata")

    tor_mounts = mounts(services["tor"])
    bw = tor_mounts.pop("/etc/tor/torrc.d/bluewallet.conf")
    assert tor_mounts == mounts(phone["tor"]), "Zeus fragment or Tor data changed"
    fragment_bw = Path("docker/tor/bluewallet.conf").resolve()
    assert bw["source"] == str(fragment_bw) and bw["read_only"] and not bw["bind"]["create_host_path"]
    assert fragment_bw.read_text().splitlines() == [
        "HiddenServiceDir /var/lib/tor/bluewallet", "HiddenServiceVersion 3",
        "HiddenServicePort 80 172.31.250.242:3000",
    ]
    print(f"PASS BlueWallet Compose command, loopback port, disabled outbound NAT and private mounts ({storage})")
    check_electrum(files, stock, f"{storage}, standalone")
    check_electrum(phone_files, combined, f"{storage}, Zeus + BlueWallet")
PY
