# Trust Issues

**Not a node. Just a chorus of block explorers it doesn't believe.**

Trust Issues stands in for `bitcoind` under a home Lightning node. Instead of downloading the whole blockchain, it reads the chain from several block explorers over Tor, and it doesn't take any of them at their word:
- it **checks everything it can prove**: proof of work on every header, block hashes, merkle roots;
- it **cross-checks what it can't**: fees, "unspent", the newest tip;
- it **broadcasts every transaction to every explorer at once**, so nobody can quietly drop your channel close.

LND and Core Lightning talk to it as if it were bitcoind.

> **Status: milestone 1, signet only.** Mainnet and testnet are refused in code. Please don't use it with real money. [What's unsafe](#whats-unsafe-for-real-money) says why.

## Why I built this

A full node is still the best way to run Lightning, and if you can, run one. But it's 700+ GB and about a week of syncing, and plenty of people setting up a node at home just don't have that. The usual shortcut is to point your node at one block explorer. Then you're trusting that one company to show you every block, on time, forever.

That worries me, because Lightning's safety depends on it. If someone closes a channel with an old state, you have a fixed window to notice and broadcast the penalty transaction. An explorer that hides that one block, or quietly drops your penalty transaction, can make you miss it.

So I wanted the light setup without the blind trust. Ask several explorers over Tor. Prove everything that can be proven. Treat everything else as a claim to cross-check. And if the chain goes quiet for too long, say so loudly.

Credit where it's due: [trustedcoin](https://github.com/nbd-wtf/trustedcoin) showed that Core Lightning can run on explorers. Neutrino showed how far light clients can go. Blockstream's Esplora API and [mempool.space](https://mempool.space) make all of this possible, and they do it for free. Thank you!

## Watch it catch a liar

![The liar demo in a terminal: five lies, five caught](docs/liar-demo.gif)

**In your browser, no install:** https://maxsikorski.github.io/trust-issues/

**Or in a terminal, no setup:**

```bash
cargo run --locked --example liar
```

We set up three fake explorers on a made-up chain: alice and bob are honest, mallory lies. In five scenes she:
1. hides blocks;
2. forges a block;
3. says a closed channel is still open;
4. drops a penalty transaction;
5. and finally, every explorer goes quiet.

You watch the real code catch each lie. There's no Tor, no network and no coins. Add `--fast` to skip the pauses. If a check ever fails to catch a lie, the demo says so and exits with an error. I'd rather it tell on itself than look good.

The browser version is the same five scenes, run by the real Rust code compiled to WebAssembly (about 530 KB, no network; it leaves out the signet signature checker, which it doesn't need). It lives in [`docs/`](docs/), and `docs/build.sh` rebuilds it from source.

## What milestone 1 does
- **Headers:** we follow the chain from a checkpoint and take the **valid chain with the most work** that any explorer shows. Proof of work, links, difficulty rules and timestamps are checked on every header, and on signet each new block's signature too (BIP325), so an explorer following another signet can't feed us its chain. That goes for the starting checkpoint too, when we pick it ourselves. At a difficulty change the new target has to be exactly what Bitcoin Core computes. It's proof, not a vote: one honest explorer is enough. That includes the first difficulty change after the checkpoint, which needs the block that started that period (up to 2015 blocks below the checkpoint): we walk back to it from the checkpoint one header at a time, and each header has to hash to the parent its child names, so that's proof too, and one honest explorer is enough. An explorer that hands us a different header is caught. Until the walk gets there, we wait at that height and blame nobody. If a block's signature uses a form our checker doesn't model, we don't follow it, but we don't blame the explorer either (Core might accept it): you get a warning instead.
- **"Synced":** only when **at least two explorers** are healthy and the tip isn't stale.
- **Blocks and transactions:** verified before serving (hash, merkle root with no duplicated transactions, witness data against its commitment, txid, merkle proofs against our own headers), so a stripped or padded copy of a real block never gets served. Below the checkpoint, `getblock` asks another explorer if the first is silent for 15 seconds or is still sending on its own at 30 seconds. A fallback tells another explorer which old block you want. Callers waiting for the same hash share the first verified copy, and each call has a 45-second deadline. An explorer caught serving bad data is ignored for 24 hours, and an alarm goes off.
- **`gettxout`:** says "unspent" only when two explorers agree *and* the funding transaction is proven confirmed. A proven spend always wins. Anything uncertain answers null, so it fails closed.
- **Fees:** the median of the explorers for normal targets, and the highest for 6 blocks or sooner, clamped between 1 sat/vB and a ceiling. With three or more explorers, the top figure counts only up to twice the next one, so one broken or lying explorer can push the fee up by at most 2×. With only two, it pays the higher one, because an underpaid penalty transaction can cost you the channel. That's one more reason to use at least three. Quotes more than 15 minutes older than the newest are dropped, and an alarm says so when only one explorer's quote is left, or when none has answered for 15 minutes. An alarm goes off if they differ by more than 2×.
- **Broadcasts:** sent to every explorer in parallel, each on a fresh Tor circuit. If one forgets your transaction, we send it again. If fewer than two can see it after 5 minutes, an alarm goes off.
- **Restarts:** the proven chain (with the headers walked below the checkpoint) and the transactions we're still following up are saved to `state.bin` in the data folder, readable only by Trust Issues. A broadcast is saved within seconds of being accepted, the chain at most every 30 minutes, and both again on shutdown. On start it's proven again as far as a fresh start would be: every header is re-checked (links, proof of work, difficulty, timestamps); with no pinned checkpoint the saved one has to pass the same checks as a fresh automatic one; and the saved chain is only kept if its tip block is proven against its header (on signet, signed by the signer, who never builds on a forged block, so that vouches for every header below it). A saved chain more than two days old gives no head start and isn't kept. After a restart we don't report "synced" until two explorers' tips are seen on our chain. Your pending broadcasts come back first, whatever happens to the chain. A file that doesn't check out, or was saved for another network or checkpoint, is ignored with a warning and we start fresh. To force a fresh start, stop Trust Issues and delete `state.bin`. Keep the data folder private: `state.bin` holds the raw transactions you broadcast until they confirm.
- **Being polite:** at most 1 request a second per explorer (hard ceiling 2), backing off with jitter on 429 or 5xx, and honouring `Retry-After`. These services are free, so let's not hammer them. On signet, checking signatures means we fetch every new block before following it (once, however many explorers offer it). Day to day that costs nothing extra, because LND and Core Lightning fetch each new block anyway and get it from our cache. Catching up is where it shows: for every block, one header request per explorer plus one download of the block (about two requests per block per explorer at worst). After a restart we pick up from the saved chain; a node that was off for a day re-reads about 144 blocks, and one off for more than two days starts afresh. The walk back from the checkpoint costs at most 2015 header requests once (it's saved), 64 a round, shared between the explorers; and however many calls want the same block at once, at most three downloads of it run, with at most two block downloads from any one explorer at a time.
- **Alarms:**
  - the tip stale for 90 minutes (warning) or 3 hours (critical, and we stop saying "synced");
  - an explorer lagging, lying, or on the wrong network;
  - too few explorers;
  - fees that disagree;
  - a broadcast nobody can see.

  You can read them at `GET /status`, which needs the same login as the RPC.
- **No wallet calls, no keys, no funds.** The supported RPC list is in `src/rpc.rs` (`SUPPORTED`).

## Run it on signet
You'll need Tor running locally (its SOCKS port), and Rust from `rust-toolchain.toml`. The server supports only Unix systems, and native macOS installs need a private data folder (`chmod 700`) with no inherited ACLs.

```bash
cargo build --locked --release
```

```bash
./target/release/trust-issues --config examples/signet.toml
```

Then point LND (`bitcoind.rpchost=127.0.0.1:38332`, `bitcoind.rpccookie=<data_dir>/.cookie`, `bitcoind.rpcpolling=true`) or Core Lightning (`bitcoin-rpcconnect`, `bitcoin-rpcport=38332`, `bitcoin-datadir`) at it. **Both have now run against it on signet:** Core Lightning v26.06.10 synced, received faucet coins and sent a payment through it (Trust Issues sent the transaction to every explorer at once). LND v0.21.8 synced too. Then Core Lightning opened a 200,000-sat channel to LND, it confirmed through Trust Issues, and a 21,000-sat payment went across it. One rough edge: LND's first rescan gave up when one explorer missed a single old-block lookup, and a restart got it through. Trust Issues now asks a missed explorer once more after its backoff (waiting at most 15 seconds), still needing two that agree.

**Sources:** by default it uses three explorers over their onions: mempool.space, [Emzy's mempool](https://mempool.emzy.de) (a separate, community-run instance) and Blockstream. Blockstream's keyless API allows 700 requests an hour per IP, and through their onion every Tor user shares that, so it's rate-limited most of the time; the other two do the work. You can add a self-hosted Esplora on your own network too.

**Old blocks:** LND's wallet looks up blocks from long before Trust Issues's starting point (it searches from block 0 for its "birthday"). For those, two explorers must agree on the block, its header must check out, and a disagreement is refused and reported. That's cross-checked, not proven like the chain from the starting point on, so they're reported with 0 confirmations. The tip, which keeps your channels safe, always comes from the proven chain.

## Run it with Docker
This starts Tor, Trust Issues and one Lightning node together. It's signet only.

```bash
docker compose --profile cln up    # Core Lightning
docker compose --profile lnd up    # LND
```

The Lightning node starts only after Trust Issues says it's synced, so the first start takes a few minutes. If the Lightning node didn't start (compose gave up waiting), run the same `up` again once Trust Issues is healthy.

- **LND wallet:** make it yourself. I don't turn on `--noseedbackup`.
  `docker compose exec lnd lncli --network=signet create`
- **CLN address:** `docker compose exec cln lightning-cli --network=signet newaddr`
- **Where data lives:** four Docker volumes: `tor-data`, `trust-issues-data`, `cln-data`, `lnd-data`. To keep wallets in folders you choose, copy `examples/compose.override.example.yaml` to `compose.override.yaml` and set `TI_WALLETS`. Never put them inside the repo or in a temp folder.
- **Nothing is published to the host.** There are two Docker networks. `backend` is internal (subnet `172.31.250.0/24`) and holds Tor, Trust Issues and the Lightning node. Trust Issues is only on `backend`, so it can't reach anything except Tor. Tor and the Lightning node are also on `egress`, which has internet. Use `docker compose exec` to talk to the node.
- **Linux caveat:** on Linux the host itself can still reach containers on a Docker bridge by their IP. Don't run untrusted software on that machine.
- **LND and clearnet:** LND's own peer bootstrapping uses DNS seeds over clearnet unless you add `--nobootstrap`. That's Lightning peers, not explorer lookups, and I haven't changed it.
- **Login:** the Lightning node reads Trust Issues’s private `.cookie` through a read-only mount.

**Is it up?** `GET /health` needs no login and says only whether it's up and synced. From a script or Docker's `HEALTHCHECK`:

```bash
trust-issues health-check --config examples/signet.toml
```

It exits 0 if the server answers. Add `--synced` to also require "synced".

**systemd:** Trust Issues speaks systemd's notify protocol (no extra dependency). It reports ready once the RPC server is listening, shows its state in `systemctl status`, and pings the watchdog only while it's making progress. If it ever hangs, systemd restarts it instead of letting it quietly serve an old tip. Explorers being down isn't a hang: it keeps running and raises its alarms.

```ini
[Service]
Type=notify
ExecStart=/usr/local/bin/trust-issues --config /etc/trust-issues/signet.toml
WatchdogSec=120
Restart=on-failure
```

### Connect Zeus (signet, over Tor)

**Create and unlock the signet wallet before adding the Zeus overlay.** Start LND with your usual Compose files and wallet storage. Use a strong wallet password. For a new wallet, run `docker compose exec lnd lncli --network=signet create`. For an existing locked wallet, use `unlock` in place of `create`. Confirm that `docker compose exec lnd lncli --network=signet getinfo` succeeds before continuing.

Keep the onion hostname secret. The overlay makes LND's REST listener reachable over the onion, from other containers on the backend bridge, and from the Docker host on native Linux. LND's WalletUnlocker endpoints (`/v1/genseed`, `/v1/initwallet`, `/v1/unlockwallet` and `/v1/changepassword`) accept requests without a macaroon during wallet setup or unlock. Someone who knows the onion can try passwords while the wallet is locked, including after a restart, or initialize a wallet in an empty data directory. The helper's unlock check only governs QR display.

For unattended restarts, put `wallet-unlock-password-file=/run/secrets/lnd-wallet-password` under `[Application Options]` in LND's mounted `/root/.lnd/lnd.conf`. Set the password file's mode to `0600` and bind-mount it read-only at that container path. The Zeus overlay replaces LND's entire Compose `command`, so an unlock flag in an earlier Compose file disappears when the overlay is applied. With this setting, LND reads the password at startup and disables RPC unlocking. A wrong password or missing wallet stops startup. Leave `wallet-unlock-allow-create` off. [LND v0.21.8-beta flags](https://github.com/lightningnetwork/lnd/blob/v0.21.8-beta/config.go#L423-L425)

**Reserve LND's address before enabling the onion.** Tor forwards to `172.31.250.240:8080` even if LND fails to attach. If another container gets that address and serves HTTPS there, a previously paired phone can send it the macaroon through the genuine onion. Keep explicit assignments of `.240` exclusive to LND. To exclude `.240`–`.255` from dynamic allocation, add this to your local `compose.override.yaml` (Compose 2.24.4 or later). The `/25` puts the dynamic pool in the lower half of the existing `/24`.

```yaml
networks:
  backend:
    ipam:
      config: !override
        - subnet: 172.31.250.0/24
          ip_range: 172.31.250.0/25
```

Keep your existing `TI_WALLETS` and wallet mounts. With stock named volumes, the local override can contain just the network snippet. Changing an existing network's IPAM requires downtime. With the file list below, run `docker compose --profile lnd down` **without `-v`** to preserve wallet volumes, then bring the services back up. This recreates the network with the reserved range. Rebuild Tor once and apply the overlay to **both** services. Recreating LND can lock the wallet again. Use the local `lncli` unlock command promptly if needed.

```bash
export COMPOSE_FILE=compose.yaml:compose.override.yaml:examples/compose.zeus-lnd.yaml
# When changing IPAM on an existing network:
docker compose --profile lnd down
docker compose build tor && docker compose up -d tor lnd
```

One Tor process hosts the Zeus onion and carries Trust Issues' explorer queries. Protect `$TI_WALLETS/tor` (or the `tor-data` volume) and its backups like a wallet. Someone with the onion keys under `zeus-lnd/` can impersonate the onion and collect a connecting phone's macaroon. Zeus v13.2.5 trusts the onion identity for HTTPS over Tor, and this QR supplies no pinned certificate. [Zeus Tor transport](https://github.com/ZeusLN/zeus/blob/v13.2.5/backends/LND.ts#L60-L79)

To change subnets, update the backend subnet and dynamic pool in your local override and the matching `SocksPolicy` in `docker/tor/torrc`. Choose a free address outside the dynamic pool on that subnet and update both `ipv4_address` and `--restlisten` in `examples/compose.zeus-lnd.yaml` and the `HiddenServicePort` target in `docker/tor/zeus-lnd.conf`. Adjust the expected address in `scripts/check-compose-zeus.sh` when checking a customized overlay.

**Pair one phone.** In a private, unrecorded terminal wide enough to show the whole QR without wrapping, choose **one** command below. The host needs `uv` with Python and `uvx`. Each bake checks that the wallet is unlocked and the v3 onion checksum is valid, selects an unused nonzero root key ID, verifies the baked ID, and saves a fresh mode-`0600` file in LND's signet wallet directory before displaying its QR. The optional filename defaults to `zeus-view.macaroon` or `zeus-pay.macaroon`. Record the ID and filename against the phone before pressing Enter. Pick a new filename for each additional phone.

Keep manual root-ID bakes separate in time from the helper. Its lock covers only other helper invocations. It checks the other nonstandard macaroon files visible in the signet wallet directory and warns about shared IDs or files it cannot decode. A manual bake saved elsewhere or after that check can still share the ID. Revoking a shared ID disables every credential using it. If publication fails after baking, the helper reports the allocated ID so you can check for shared use before revoking it.

```bash
scripts/zeus-qr.sh bake view my-phone-view.macaroon
# For a phone that should also pay and receive:
scripts/zeus-qr.sh bake pay my-phone-pay.macaroon
```

| Profile | Zeus v13.2.5 calls covered |
| --- | --- |
| **View** | Node identity and balances (`getMyNodeInfo`, `getBlockchainBalance`, `getLightningBalance`), channels and peers (`getChannels`, `getPendingChannels`, `getClosedChannels`, `getChannelInfo`, `getNodeInfo`, `listPeers`), fees and outputs (`getFees`, `getUTXOs`), transactions, invoices and payments (`getTransactionsPage`, `getInvoices`, `getPayments`, `decodePaymentRequest`, `lookupInvoice`, `lookupPayment`). |
| **Pay** | All view calls plus `createInvoice` (AddInvoice), `payLightningInvoice` (SendPaymentV2) and `getNewAddress` (NewAddress). Anyone with this QR can spend the wallet's Lightning balance. |

Both profiles grant individual RPC methods. View grants no writes. Both exclude WalletKit/ListAccounts and NextAddr, on-chain spending and channel management. Screens that require other permissions may show an error. [Zeus v13.2.5 LND calls](https://github.com/ZeusLN/zeus/blob/v13.2.5/backends/LND.ts) · [LND WalletKit REST mappings](https://github.com/lightningnetwork/lnd/blob/v0.21.8-beta/lnrpc/walletrpc/walletkit.yaml)

In Zeus, open **Settings → Wallets → + → Scan**, select **LND (REST)**, check port **8080** and the hostname against `docker compose exec -T tor cat /var/lib/tor/zeus-lnd/hostname` in a private terminal, turn **Use Tor** on, and save. Press **Enter** after scanning to clear the screen and scrollback. Clear any separate terminal or multiplexer history that retained the QR. Anyone with a screenshot or recording holds the credential. With Wi-Fi off, compare the node public key and signet height with local `lncli --network=signet getinfo`.

**Stick to invoices, payments and balances over the onion** until you confirm your Zeus release uses Tor-aware WebSockets. In v13.2.5 those ordinary REST requests honor **Use Tor**. Streaming channel opens (`openChannelStream`), channel acceptance (`initChanAcceptor`) and custom-message subscriptions (`subscribeCustomMessages`) construct native WebSockets and may attempt DNS or connections outside Tor. A successful balance check verifies only the REST path. [Zeus v13.2.5 transport and streaming calls](https://github.com/ZeusLN/zeus/blob/v13.2.5/backends/LND.ts)

**Rescan or revoke.** Use `scripts/zeus-qr.sh --macaroon NAME.macaroon` to rescan an existing file. The built-in `readonly.macaroon` shares root ID 0, exposes account xpubs through ListAccounts and can generate addresses via NextAddr. You cannot revoke it per phone. The built-in `admin.macaroon` grants full control. For a lost phone with a dedicated credential, run `docker compose exec lnd lncli --network=signet deletemacaroonid ID` with its recorded ID. This invalidates all copies under that ID. Deleting the file alone leaves copies usable. [LND macaroon commands](https://github.com/lightningnetwork/lnd/blob/v0.21.8-beta/cmd/commands/cmd_macaroon.go#L239-L275)

### Connect BlueWallet (signet, through LNDHub)

LNDHub is an account server in front of LND. BlueWallet shows the balance of one hub account. A new account starts at zero even when LND has channel funds. Back up the account ledger in `$TI_WALLETS/lndhub/pgdata` along with the wallet and the other private files in `lndhub/`.

Start **after the breach test**, from this checkout, with the existing Zeus stack running. Use its exported `TI_WALLETS` and Compose project. If its wallet override lives elsewhere, set `TI_WALLET_OVERRIDE` to that file's absolute path. BlueWallet requires the Zeus overlay first because Compose replaces LND's command and Zeus assigns its backend address. The helper uses Bash, jq, curl and uvx.

```bash
export COMPOSE_FILE="compose.yaml:${TI_WALLET_OVERRIDE:-compose.override.yaml}:examples/compose.zeus-lnd.yaml:examples/compose.bluewallet.yaml"
export COMPOSE_PROFILES=lnd,cln,bluewallet
docker compose config --quiet
scripts/bluewallet-setup.sh init
docker compose up -d --no-deps --wait lnd postgres
# If LND asks for its wallet password:
docker compose exec lnd lncli --network=signet unlock
scripts/bluewallet-setup.sh macaroon
docker compose up -d --no-deps --force-recreate lndhub
docker compose port lndhub 3000
```

The last command must show `127.0.0.1:3000`. Docker Desktop can omit a port published from a container attached only to internal networks. If the mapping is missing, stop here before entering credentials. The helper checks the mapping too. [Docker maintainer's explanation](https://github.com/moby/moby/discussions/53256)

```bash
curl --disable --noproxy '*' -fsS --retry 10 --retry-connrefused --max-time 5 http://127.0.0.1:3000/ >/dev/null
scripts/bluewallet-setup.sh account
docker compose up -d --no-deps --force-recreate lndhub
```

Use a private terminal for the QR. On the Mac choose **Add wallet → Import wallet**. The import string is `lndhub://<login>:<password>@http://localhost:3000`. BlueWallet's Apple transport settings allow HTTP for `localhost`. To enter it on the same screen, use the values in the private `$TI_WALLETS/lndhub/account.json`. The helper sets `ALLOW_ACCOUNT_CREATION=false` in `hub.env` after provisioning. The last recreate applies that setting. Rerunning `account` displays the saved account.

For iPhone, activate the hub onion after locking registration. Connect Orbot in VPN mode, then scan the QR in **Import wallet**. It uses the same account at `http://<service>.onion`.

```bash
docker compose up -d --no-deps --wait tor
scripts/bluewallet-setup.sh account --onion
```

**Known limit.** Stock BlueWallet cannot decode signet's `lntbs` invoices. Its Receive screen can create an invoice and then fail to display the QR. Its Send screen also fails during preview. Mainnet invoices use a prefix the app recognizes. For the signet receive test, use the hub to issue 10 sats, pay from CLN over an active route, then refresh BlueWallet. The helper prints the invoice to stdout and the exact signet CLN command to stderr. It leaves payment to you.

```bash
scripts/bluewallet-setup.sh invoice 10
# Run the printed docker compose exec cln lightning-cli --network=signet pay … command.
```

### LND login across restarts

Run only one Trust Issues instance per data folder.

LND reads the RPC cookie once, when it starts. Trust Issues now keeps the same private cookie across restarts, so LND can stay running. To rotate it, stop Trust Issues, delete `.cookie` from its data directory, start Trust Issues, then restart LND and unlock its wallet. Restart LND once after upgrading if the old version removed its cookie on shutdown.

For a fixed login, put these top-level settings in the Trust Issues TOML file selected by `--config`. Replace the password placeholder with the output of `openssl rand -hex 32`.

```toml
rpc_user = "example-lnd"
rpc_password = "<generate one: openssl rand -hex 32>"
```

Remove `bitcoind.rpccookie` from LND’s settings (including the Compose command if used). In Compose, also remove LND’s `trust-issues-data:/cookie:ro` volume mount (and any equivalent bind mount in your override) so LND can no longer read `state.bin` or the cookie. Set both fixed-login values in `lnd.conf`.

```ini
bitcoind.rpcuser=example-lnd
bitcoind.rpcpass=<same generated password>
```

Give each config file mode `0600`, make its service user the owner, and mount each file read-only in its own container. After an exposure, rotate both credentials independently. Generate a new fixed password for both config files and follow the cookie rotation steps above. Keep credentials out of Compose YAML, command-line arguments, the environment and git. Trust Issues deliberately ignores `TRUST_ISSUES_RPC_USER` and `TRUST_ISSUES_RPC_PASSWORD` because container inspection can display them.

## What's unsafe for real money
Signet and regtest are what it's for right now. With real money, these are unsafe:
- **Only one explorer.** One source can hide a cheating close until your penalty window passes.
- **Large channels.** Even at its best, this is light-client (SPV) security, the same level as Neutrino. It trusts that miners only build on valid blocks, and it trusts the explorers' fee estimates. Only put in what you'd keep on a phone wallet.
- **No watchtower.** A second, independent watcher covers the case where every explorer hides a block.
- **Short CSV delays.** Ask your peers for a long `to_self_delay` (for example 2016 blocks), so the tip-lag alarm has days, not hours, to fire.
- **Clearnet.** It ties your home IP to your channel outputs.

Mainnet stays off until someone outside the project has reviewed it. Even then, it'll be small amounts only. Do your own research.

## Checks

```bash
cargo fmt --all --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked && cargo deny --locked check
```

The tests use fake explorers, a hand-set clock and local sockets. Every one is listed in [tests/README.md](tests/README.md).

## Found a problem?
If it's a security issue, please report it privately. [SECURITY.md](SECURITY.md) says how. For anything else, open an issue. I'd especially love to hear where you think the threat model is wrong.

## Licence
Apache-2.0 ([LICENSE](LICENSE)). It's free to use, change and share, and it includes a patent grant. Dependencies are permissive only, checked by `cargo deny`.
