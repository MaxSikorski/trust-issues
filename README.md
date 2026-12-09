<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/favicon-dark.svg">
    <img src="docs/favicon-light.svg" alt="Trust Issues logo: three hexagons whose notches form a block in the middle" width="96" height="96">
  </picture>
</p>

<h1 align="center">Trust Issues</h1>

<p align="center"><strong>Not a node. Just a chorus of block explorers it doesn't believe.</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/status-signet%20only-orange?style=flat-square" alt="Status: signet only">
  <a href="https://github.com/MaxSikorski/trust-issues/stargazers"><img src="https://img.shields.io/github/stars/MaxSikorski/trust-issues?style=flat-square&logo=github&label=stars" alt="GitHub stars"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/MaxSikorski/trust-issues?style=flat-square" alt="License: Apache-2.0"></a>
  <a href="https://github.com/sponsors/MaxSikorski"><img src="https://img.shields.io/github/sponsors/MaxSikorski?style=flat-square&logo=githubsponsors&label=sponsors&color=EA4AAA" alt="GitHub Sponsors"></a>
  <a href="https://njump.me/npub18rxdd7k5ayly50965a9rv8r7qrqmxn3tjsdp348xg205msrwyc9sacjx70"><img src="https://img.shields.io/badge/nostr-follow-8E44AD?style=flat-square&logo=nostr&logoColor=white" alt="Follow on Nostr"></a>
  <a href="https://github.com/MaxSikorski"><img src="https://img.shields.io/github/followers/MaxSikorski?style=flat-square&logo=github&label=follow" alt="Follow on GitHub"></a>
  <a href="https://maxsikorski.github.io/trust-issues/"><img src="https://img.shields.io/badge/website-trust--issues-000000?style=flat-square" alt="Website"></a>
</p>

Trust Issues stands in for `bitcoind` under a home Lightning node. Instead of downloading the whole blockchain, it reads the chain from several block explorers over Tor, and it doesn't take any of them at their word:
- it **checks everything it can prove**: proof of work on every header, block hashes, merkle roots;
- it **cross-checks what it can't**: fees, "unspent", the newest tip;
- it **broadcasts every transaction to every explorer at once**, so nobody can quietly drop your channel close.

LND and Core Lightning talk to it as if it were bitcoind.

**Try it yourself:** [docs/try-it.md](docs/try-it.md) — your own checked signet node in one command, then a wallet on it.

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
- **Being polite:** at most 1 request a second per explorer (hard ceiling 2), backing off with jitter on 429 or 5xx, and honouring `Retry-After`. These services are free, so let's not hammer them. On signet, checking signatures means we fetch every new block before following it (once, however many explorers offer it). Day to day that costs nothing extra, because LND and Core Lightning fetch each new block anyway and get it from our cache. Catching up is where it shows: for every block, one header request per explorer plus one download of the block (about two requests per block per explorer at worst). After a restart we pick up from the saved chain; a node that was off for a day re-reads about 144 blocks, and one off for more than two days starts afresh. The difficulty and timestamp checks need at most 2015 headers below the checkpoint. Wallets can need older headers too. The walk is saved and proves at most 64 headers per round, shared between the explorers. However many calls want the same block at once, at most three downloads of it run, with at most two block downloads from any one explorer at a time.
- **Alarms:**
  - the tip stale for 90 minutes (warning) or 3 hours (critical, and we stop saying "synced");
  - an explorer lagging, lying, or on the wrong network;
  - too few explorers;
  - fees that disagree;
  - a broadcast nobody can see.

  You can read them at `GET /status`, which needs the same login as the RPC.
- **No wallet calls, no keys, no funds.** The supported RPC list is in `src/rpc.rs` (`SUPPORTED`).

### Trust Issues RPC extensions

- `pausesource <name> [minutes]` pauses lookups and votes for the exact configured explorer name for 60 minutes by default, up to 24 hours. Transaction broadcasts still go to it. The pause clears on restart.
- `resumesource <name>` ends the explorer's pause early.

## What has run on it so far

All of this was on signet, with my own test wallets and no real money. Don't take my word for any of it: the transactions are on [mempool.space/signet](https://mempool.space/signet).

- **A channel and a payment (2026-11-17).** LND and Core Lightning opened a channel to each other, paid across it and closed it, with Trust Issues as their only "bitcoind".
- **A cheating close, caught (2026-11-30).** I made my LND cheat on purpose: I restored an old backup and force-closed with a balance it no longer owned ([`6a29d6f1…067a`](https://mempool.space/signet/tx/6a29d6f1818d4708eaad953ae1fe1d9c0c0539dc016c524e22acff0ca426067a), block 333211). Trust Issues proved the block, my Core Lightning node published its penalty 25 seconds later, and it was mined one block after that ([`5a5417b2…451e`](https://mempool.space/signet/tx/5a5417b2d969a1e635a75b9d31dca3c38e33f89bf60c81de8f803b21fd28451e), block 333212), taking the cheater's whole 36,530 sats. One honest lesson: the penalty paid about 167 sat/vB, because one explorer was quoting crazy fees. Better fee handling is what I'm working on next.
- **A restart in the middle of a send (2026-11-30).** Trust Issues picked up its saved chain in seconds and kept following a transaction it had broadcast before the restart.
- **BlueWallet (2026-11-30).** BlueWallet on my Mac imported an account from my own node through LNDHub and received 1,000 sats over Lightning.
- **Zeus, the first step (2026-11-30).** LND's REST interface answered over its own onion, which is what Zeus connects to. A phone scanning the QR is still to do.
- **Sparrow (2026-12-01).** Sparrow connected to Trust Issues as its Electrum server ("Connected to Trust Issues 0.1.0") and received 50,000 sats from my Core Lightning node ([`9b6dfff3…950d`](https://mempool.space/signet/tx/9b6dfff31bb4faad5c4d1b922267942f0a2588081229457c921df025de13950d), block 333305). Showing it as confirmed in Sparrow needs the one-time header walk described in [Use it as your wallet's Electrum server](#use-it-as-your-wallets-electrum-server).
- **The quickstart (2026-12-01).** `scripts/quickstart.sh` brought up a checked node from scratch in a clean Ubuntu virtual machine.

## Run it on signet
You'll need Tor running locally (its SOCKS port), and Rust from `rust-toolchain.toml`. The server supports only Unix systems, and native macOS installs need a private data folder (`chmod 700`) with no inherited ACLs.

```bash
cargo build --locked --release
```

```bash
./target/release/trust-issues --config examples/signet.toml
```

Then point LND (`bitcoind.rpchost=127.0.0.1:38332`, `bitcoind.rpccookie=<data_dir>/.cookie`, `bitcoind.rpcpolling=true`) or Core Lightning (`bitcoin-rpcconnect`, `bitcoin-rpcport=38332`, `bitcoin-datadir`, `bitcoin-retry-timeout=300`) at it. **Both have now run against it on signet:** Core Lightning v26.06.10 synced, received faucet coins and sent a payment through it (Trust Issues sent the transaction to every explorer at once). LND v0.21.8 synced too. Then Core Lightning opened a 200,000-sat channel to LND, it confirmed through Trust Issues, and a 21,000-sat payment went across it. One rough edge: LND's first rescan gave up when one explorer missed a single old-block lookup, and a restart got it through. Trust Issues now asks a missed explorer once more after its backoff (waiting at most 15 seconds), still needing two that agree.

**Sources:** by default it uses three explorers over their onions: mempool.space, [Emzy's mempool](https://mempool.emzy.de) (a separate, community-run instance) and Blockstream. Blockstream's keyless API allows 700 requests an hour per IP, and through their onion every Tor user shares that, so it's rate-limited most of the time; the other two do the work. You can add a self-hosted Esplora on your own network too.

**Old blocks:** LND's wallet looks up blocks from long before Trust Issues's starting point (it searches from block 0 for its "birthday"). For those, two explorers must agree on the block, its header must check out, and a disagreement is refused and reported. That's cross-checked, not proven like the chain from the starting point on, so they're reported with 0 confirmations. The tip, which keeps your channels safe, always comes from the proven chain.

To connect a signet wallet, see [Use it as your wallet's Electrum server](#use-it-as-your-wallets-electrum-server).

### What LND and Core Lightning should know

- **Core Lightning: give old blocks time.** CLN's `bcli` plugin asks for a block again every second for `bitcoin-retry-timeout` seconds (60 by default), and then `lightningd` shuts down. An old block through Tor can take longer than that when an explorer is slow: each `getblock` gets up to 45 seconds. So set `bitcoin-retry-timeout=300`. `compose.yaml` already does. The catch: `bcli` raises `bitcoin-cli`'s own timeout to match, so a stuck call waits up to 300 seconds instead of 60. CLN v26.06.10 bcli: [the retry](https://github.com/ElementsProject/lightning/blob/v26.06.10/plugins/bcli.c#L397-L403), [the raised timeout](https://github.com/ElementsProject/lightning/blob/v26.06.10/plugins/bcli.c#L83-L91)
- **LND: checking the channel graph costs one block and one `gettxout` per channel.** With a bitcoind backend, LND checks each channel announcement by downloading the whole block with that channel's funding transaction, then asking `gettxout` whether the funding output is still unspent. Through Trust Issues, that's an explorer download of the block, plus a `gettxout` that asks every explorer whether the output is spent and then fetches and proves the transaction. So it's several requests per channel. Signet's graph is small, so you won't notice, but on a big graph it's thousands of blocks and many more requests over Tor, from explorers that are free. There's a second reason to turn the check off: when Trust Issues isn't sure, `gettxout` answers null, and LND then marks that channel a zombie for good, even if it's still open. To keep it polite, put `routing.assumechanvalid=true` under `[routing]` in `lnd.conf` (in Docker, `/root/.lnd/lnd.conf`, which the overlays don't replace). LND's sample config calls it deprecated and meant only for Neutrino, but v0.21.8 still honours it with bitcoind. It skips both the block and the `gettxout`. The trade-off: LND routes over a graph it hasn't checked against the chain, so a payment can try a channel that's already closed and fail. Your own channels are still watched as usual. [LND v0.21.8 sample config](https://github.com/lightningnetwork/lnd/blob/v0.21.8-beta/sample-lnd.conf#L1966-L1971), [its gossip check](https://github.com/lightningnetwork/lnd/blob/v0.21.8-beta/discovery/gossiper.go#L4047-L4064)
- **Core Lightning has no such switch, and it asks for more per old block.** For a channel in a block it has already seen, CLN answers from its own records. For a channel in an older block, it downloads that block, then asks `gettxout` about every P2WSH output in it, one after another, to see which are still unspent. It saves that list, so each old block is fetched once. Through Trust Issues, each `gettxout` asks every explorer whether the output is spent and then fetches and proves the transaction, so that's several requests per output. A busy block can have hundreds of P2WSH outputs, so the `gettxout` calls cost far more than the block download. A new CLN catching up on gossip makes a long burst of requests the first time. [CLN v26.06.10 getfilteredblock](https://github.com/ElementsProject/lightning/blob/v26.06.10/lightningd/bitcoind.c)
- **The mempool is only what Trust Issues broadcast.** It doesn't see the network's mempool. `getrawmempool`, `gettxspendingprevout` and `getmempoolinfo` list only the transactions it sent itself (`getmempoolentry` asks the explorers about the one transaction you name). So LND learns about a peer's spend when it confirms, not when it shows up: a peer claiming an HTLC with its preimage, say, or a transaction that conflicts with one of LND's sweeps. It still works, just a block or more later, which leaves a bit less time to pass a preimage back. Core Lightning doesn't watch the mempool for spends, so that part doesn't change for it. It does read its fee floor from `getmempoolinfo`, and Trust Issues always gives it a fixed 1 sat/vB there, not the network's minimum, which rises when mempools fill up. RaspiBlitz's "mempool transactions" count will read about 0.

## Run it with Docker
This starts Tor, Trust Issues and one Lightning node together. It's signet only.

```bash
docker compose --profile cln up    # Core Lightning
docker compose --profile lnd up    # LND
```

For ZMQ, set `zmq_pub_raw_block = "tcp://127.0.0.1:23332"` and `zmq_pub_raw_tx = "tcp://127.0.0.1:23333"` in the Trust Issues TOML. These are the RaspiBlitz signet endpoints. Point LND’s `bitcoind.zmqpubrawblock` and `bitcoind.zmqpubrawtx` at the corresponding addresses and LND can run without `bitcoind.rpcpolling`. Wildcard binds (`0.0.0.0`, `[::]`) are refused: bind a loopback or private address. For separate Docker containers, give Trust Issues a fixed private address on its network (for example `ipv4_address` in a compose override) and bind to that. With `bitcoind.rpcpolling=true`, both publishers can stay off.

Each ZMQ endpoint allows 16 TCP peers, including handshakes, which time out after five seconds. Each peer may register 64 subscriptions with prefixes up to 256 bytes. Peer frames are limited to 266 bytes of content. Each subscriber can have up to 1,000 notifications and 64 MiB of wire data outstanding in the publisher, including the notification being written. A shared endpoint uses one queue per subscriber for both topics. When either limit would be exceeded, the publisher drops the new notification for that subscriber, which sees a gap in the topic sequence.

LND logs a warning that the chain backend has fewer than 6 outbound peers. That is expected and never fatal: each "peer" Trust Issues reports is one healthy explorer, and I report the real count rather than inflate it. Trust Issues raises its own alarm on `/status` when too few explorers answer.

The Lightning node starts only after Trust Issues says it's synced, so the first start takes a few minutes. If the Lightning node didn't start (compose gave up waiting), run the same `up` again once Trust Issues is healthy.

- **LND wallet:** make it yourself. I don't turn on `--noseedbackup`.
  `docker compose exec lnd lncli --network=signet create`
- **CLN address:** `docker compose exec cln lightning-cli --network=signet newaddr`
- **Where data lives:** four Docker volumes: `tor-data`, `trust-issues-data`, `cln-data`, `lnd-data`. To keep wallets in folders you choose, copy `examples/compose.override.example.yaml` to `compose.override.yaml` and set `TI_WALLETS`. Never put them inside the repo or in a temp folder.
- **The base stack publishes no host ports.** There are two Docker networks. `backend` is internal (subnet `172.31.250.0/24`) and holds Tor, Trust Issues and the Lightning node. Trust Issues is only on `backend`, so it can't reach the internet directly. Tor and the Lightning node are also on `egress`, which has internet. Use `docker compose exec` to talk to the node.
- **Linux caveat:** on Linux the host itself can still reach containers on a Docker bridge by their IP. Don't run untrusted software on that machine.
- **LND and clearnet:** LND's own peer bootstrapping uses DNS seeds over clearnet unless you add `--nobootstrap`. That's Lightning peers, not explorer lookups, and I haven't changed it.
- **Login:** the Lightning node reads Trust Issues’s private `.cookie` through a read-only mount.

**Is it up?** `GET /health` needs no login and says only whether it's up and synced. From a script or Docker's `HEALTHCHECK`:

```bash
trust-issues health-check --config examples/signet.toml
```

It exits 0 if the server answers. Add `--synced` to also require "synced".

**systemd:** Trust Issues speaks systemd's notify protocol (no extra dependency). It reports ready once its sources have agreed a checkpoint, so LND or Core Lightning ordered after it don't start against a backend that still answers "warming up". While it waits it asks systemd for more start-up time, so the first `systemctl start` can take a few minutes, and units with `After=` on it wait too. If the sources still haven't agreed after 30 minutes (Tor or the explorers down), it reports ready anyway so the boot can finish. It shows its state in `systemctl status`, and pings the watchdog only while it's making progress. If it ever hangs, systemd restarts it instead of letting it quietly serve an old tip. Explorers being down isn't a hang: it keeps running and raises its alarms.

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

LNDHub is an account server in front of LND. **A hub balance is only what was paid into that account's hub invoices, less payments and fees. The hub's macaroon can spend all of LND's Lightning balance.** A new account starts at zero even when LND has channel funds. The optional lndhub.go image runs as a separate GPL-3.0 service. Treat hub logs as private. They can contain account logins and invoice details.

lndhub.go talks only to LND, so it needs nothing from Trust Issues. If you run BlueWallet's original LndHub instead, remove the `bitcoind` block from its `config.js` ([its own README allows that](https://github.com/BlueWallet/LndHub/blob/v1.4.1/README.md?plain=1#L28-L29)). With the block, it calls wallet RPCs (`importaddress`, `listtransactions`) that Trust Issues refuses, so on-chain top-ups never get credited. Without it, LndHub reads on-chain history from LND.

The helper bakes the hub macaroon under a dedicated nonzero root key ID and records it in `$TI_WALLETS/lndhub/macaroon-root-id` (mode `0600`). Keep manual root-ID bakes separate in time from the helper. To revoke every copy of this hub credential, run `docker compose exec lnd lncli --network=signet deletemacaroonid <id>` with the recorded ID, then rerun `scripts/bluewallet-setup.sh macaroon` and recreate lndhub. For an existing root-0 bake, run `scripts/bluewallet-setup.sh macaroon --replace` and recreate lndhub to mount the replacement. Old root-0 copies remain usable. Revoking them also revokes the admin macaroon. If you replace a dedicated credential before revoking it, keep its old ID for revocation.

Start **after the breach test**, from this checkout, with the existing Zeus stack and Compose project. Set `TI_WALLETS` to the existing absolute wallet folder outside the checkout, including when LND uses named volumes. BlueWallet requires the Zeus overlay first because Compose replaces LND's command and Zeus assigns its backend address. The helper uses Bash, jq, curl and uvx. Select the file list for your storage layout.

```bash
# Wallet bind mounts (set TI_WALLET_OVERRIDE if the override lives elsewhere)
export COMPOSE_FILE="compose.yaml:${TI_WALLET_OVERRIDE:-compose.override.yaml}:examples/compose.zeus-lnd.yaml:examples/compose.bluewallet.yaml"
```

```bash
# Stock named volumes
export COMPOSE_FILE=compose.yaml:examples/compose.zeus-lnd.yaml:examples/compose.bluewallet.yaml
```

```bash
export COMPOSE_PROFILES=lnd,cln,bluewallet
docker compose config --quiet
scripts/bluewallet-setup.sh init  # first setup only
docker compose up -d --no-deps --wait lnd postgres
# If LND asks for its wallet password:
docker compose exec lnd lncli --network=signet unlock
scripts/bluewallet-setup.sh macaroon
docker compose up -d --no-deps --force-recreate lndhub
docker compose port lndhub 3000
```

The last command must show `127.0.0.1:3000`. The dedicated `hub_publish` bridge lets Docker Desktop publish that loopback port. Only lndhub joins it. Outbound masquerading is disabled, so the hub has no Internet egress on the stock network. LND and Postgres are reachable on internal bridges. On native Linux with Docker Engine before 28, hosts on the same LAN may reach the published port via the bridge despite the loopback bind. Use Engine 28 or newer, or block LAN forwarding to `hub_publish`, before pairing. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/#publishing-ports)

Use a private, unrecorded terminal. On the Mac choose **Add wallet → Import wallet** and scan the local QR. For manual import on the same screen, use `lndhub://<login>:<password>@http://localhost:3000` with the values from the private `$TI_WALLETS/lndhub/account.json`. BlueWallet's Apple transport settings allow HTTP for `localhost`. Press **Enter** after scanning to clear the screen and scrollback. Clear any separate terminal or multiplexer history that retained the QR.

```bash
curl --disable --noproxy '*' -fsS --retry 10 --retry-connrefused --max-time 5 http://127.0.0.1:3000/ >/dev/null
scripts/bluewallet-setup.sh account
docker compose up -d --no-deps --force-recreate lndhub
```

After provisioning, `account` sets `ALLOW_ACCOUNT_CREATION=false` and removes `ADMIN_TOKEN` from `hub.env`. The token also authorizes user updates. The pinned server accepts an unset token at startup. Recreating lndhub applies both changes. The mode-`0600` file `$TI_WALLETS/lndhub/registration.txt` describes how to re-enable registration with a fresh token. [Pinned server configuration](https://github.com/getAlby/lndhub.go/blob/a0f7607eafda/lib/service/config.go)

For iPhone, activate the hub onion after locking registration. `account --onion` authenticates the saved account over loopback and requires HTTP 404 from both registration routes (`POST /create` and `POST /v2/users`) and the admin update route. If the check fails, apply the recreate above and rerun the helper. Connect Orbot in VPN mode and scan the same account at its onion address in **Import wallet**. Press **Enter** to clear this QR too.

```bash
docker compose up -d --no-deps --wait tor
scripts/bluewallet-setup.sh account --onion
```

**Back up the ledger.** Use `pg_dump` for a consistent backup while Postgres is running. A live copy of `pgdata` can be inconsistent. The following command creates a fresh mode-`0600` dump. Keep a successful dump with your wallet backup and the other private hub configuration and credential files.

```bash
(
  set -e
  umask 077
  dump=$(mktemp "$TI_WALLETS/lndhub/ledger.sql.XXXXXX")
  if docker compose exec -T postgres pg_dump -U lndhub lndhub > "$dump"; then
    printf 'Ledger backup saved to %s\n' "$dump"
  else
    rm -f "$dump"
    exit 1
  fi
)
```

**Test a signet payment.** Stock BlueWallet cannot decode signet's `lntbs` invoices. Its Receive screen can create an invoice and then fail to display the QR. Its Send screen also fails during preview. Use the helper to request a 10-sat hub invoice. CLN must be running with a route and outbound liquidity to LND. The LND→CLN channel from the breach test is closed. If you need a new route, start CLN with its existing funded signet wallet, check `listfunds` for confirmed funds covering 100,000 sats plus fees, and open a CLN→LND channel. The address below is LND's fixed backend IP in the stock overlay.

```bash
docker compose up -d --no-deps cln
docker compose exec cln lightning-cli --network=signet listfunds
lnd_id=$(docker compose exec -T lnd lncli --network=signet getinfo | jq -er .identity_pubkey)
docker compose exec cln lightning-cli --network=signet connect "$lnd_id" 172.31.250.240 9735
docker compose exec cln lightning-cli --network=signet fundchannel "$lnd_id" 100000
docker compose exec cln lightning-cli --network=signet listpeerchannels "$lnd_id"
```

Once the channel reaches `CHANNELD_NORMAL` with enough spendable balance, request the invoice. The helper decodes it with signet LND and checks both the exact amount and LND's destination public key before printing the invoice to stdout and the CLN pay command to stderr. Run the printed command, then refresh BlueWallet to see the credit.

```bash
scripts/bluewallet-setup.sh invoice 10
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

## Use it as your wallet's Electrum server

**Start the server.** Add `examples/compose.electrum.yaml` at the end of your `COMPOSE_FILE` list. Trust Issues itself stays on the internal network with no route out; a tiny forwarder container (`docker/electrum-forward`, only `socat`, no secrets) relays port 50001 to it. With stock named volumes:

```bash
export COMPOSE_FILE=compose.yaml:examples/compose.electrum.yaml
```

If you already have a `COMPOSE_FILE` list (wallet storage, Zeus, BlueWallet), append to it instead, so the earlier onions stay:

```bash
export COMPOSE_FILE="$COMPOSE_FILE:examples/compose.electrum.yaml"
```

The overlay gives Trust Issues the fixed address `172.31.250.243`. Before the first start, keep it out of Docker's dynamic pool: put the `/25` `ip_range` shown under "Reserve LND's address" above in your `compose.override.yaml` and make sure that file is in your list (`compose.yaml:compose.override.yaml:…:examples/compose.electrum.yaml`). Then start it:

```bash
docker compose up -d --build tor trust-issues electrum-forward
```
 If you run Trust Issues directly, uncomment `electrum_bind = "127.0.0.1:50001"` in `examples/signet.toml` for a wallet on the same machine. To accept wallets on your home network, use your node's private LAN IP in that setting and restart Trust Issues.

**At home.** In your wallet's Electrum server settings, enter your node's LAN IP (for example, `192.168.1.10`), set the port to **50001**, select **TCP** (SSL off), and click **Connect**. There's no login or certificate to set up.

- **Sparrow** — start it on signet: on a Mac, `open /Applications/Sparrow.app --args -n signet`; elsewhere `Sparrow -n signet`. In the server settings choose **Private Electrum** and enter the details above. On the first start, Trust Issues checks the older headers wallets need, back to height 316512 by default (Sparrow starts asking at 318528, Electrum desktop at 316512). It requests one header at a time in the background. This takes about half a day the first time, and progress is saved in `state.bin`. Until the headers are ready, Sparrow can show payments but can't confirm them. In `/status`, watch `headers_proven_from` count down to `headers_wanted_from`.
- **Electrum desktop** — start it with `--signet --oneserver`, choose manual server selection in the network settings, and enter your node's IP as `192.168.1.10:50001:t`. The final `t` selects TCP. There's nothing to set in Trust Issues: Electrum 4.8.4's [built-in signet checkpoints](https://github.com/spesmilo/electrum/blob/4.8.4/electrum/chains/signet/checkpoints.json) end at block 316511, so it asks for headers from 316512 on, which Trust Issues checks by default. As with Sparrow, it can't confirm payments until those headers are ready. If your wallet has transactions older than that, set `electrum_headers_from` (in Docker, `TRUST_ISSUES_ELECTRUM_HEADERS_FROM`) to a lower multiple of 2016, at one header request per older block, once. `--oneserver` matters: without it, Electrum also keeps connections open to up to 10 public servers from its list, which tells them your IP and that you run a signet wallet. [Electrum 4.8.4 `--oneserver` and server address format](https://github.com/spesmilo/electrum/blob/4.8.4/electrum/commands.py#L2517-L2522)
- **BlueWallet** — its on-chain wallet appears to lack signet support. Use Sparrow to test on signet.

**Away from home.** Run `scripts/electrum-onion.sh` with the same Compose file list. It prints your Electrum server as `hostname.onion:50001`. Enter that hostname and port in the wallet, keep SSL off, and connect through Tor. On a phone, you can route the wallet through Orbot.

**Who can use it?** Electrum has no password. Anyone who can reach port 50001 can read chain data, ask about any address through your node, and send signet transactions through it. By default that means every network this machine is on: your home network, any VPN it's connected to, and a public IPv6 address if it has one, even without router port forwarding. Anyone who knows the onion can do the same. On the LAN the traffic is plain TCP, so other devices on the network could see which addresses your wallet asks about. Each lookup spends some of your explorer request budget; LND always gets priority. Only enable this on a home network you trust, never on a shared or guest network, and never forward port 50001 on your router. To limit it to one interface, change the port line in the overlay to `"192.168.1.10:50001:50001"` (your LAN IP), or `"127.0.0.1:50001:50001"` to keep the TCP port on this machine only (the onion still works; to turn it off, leave `docker/tor/electrum.conf` out by not using this overlay).

**How many wallets?** Every LAN connection reaches Trust Issues through the forwarder, and every onion connection through Tor, and Trust Issues allows 4 connections from one address. So about 4 wallet connections at once from the LAN and 4 over the onion, which is plenty for one person's wallets.

**Who sees my addresses?** Your wallet tells your own node which addresses it cares about. Your node then asks at least two explorers about each address over Tor. Each lookup uses a fresh circuit per explorer. Tor hides your IP, but the explorers see the address hashes and can infer which ones belong to one anonymous wallet from the timing. A full node with electrs or Fulcrum looks up the addresses locally and reveals none of them to explorers.

**What gets checked?** Trust Issues verifies the transaction bytes, checks that each transaction pays the address or spends one of its outputs, and verifies confirmed transactions with Merkle proofs against the node's headers. To cross-check completeness, it requires full lists from two explorers at the node's current tip and keeps every proven entry from either list. It also scans recent verified blocks locally. A pending payment or spend needs two independent mempool reports and verified funding outputs. The node checks watched addresses again at each new block, so an incoming unconfirmed payment shows up at the next block or when you refresh your wallet.

**Check the fee before sending.** Wallets use the node's fee estimates. When only two explorers answer and one quotes a very high fee, the node uses the higher estimate for urgent transactions. I'm still deciding how to handle that case for wallets.

## What's unsafe for real money
Signet and regtest are what it's for right now. With real money, these are unsafe:
- **Only one explorer.** One source can hide a cheating close until your penalty window passes.
- **Large channels.** Even at its best, this is light-client (SPV) security, the same level as Neutrino. It trusts that miners only build on valid blocks, and it trusts the explorers' fee estimates. Only put in what you'd keep on a phone wallet.
- **No watchtower.** A second, independent watcher covers the case where every explorer hides a block.
- **Short CSV delays.** Ask your peers for a long `to_self_delay` (for example 2016 blocks), so the tip-lag alarm has days, not hours, to fire.
- **Clearnet.** It ties your home IP to your channel outputs.

Mainnet stays off until someone outside the project has reviewed it. Even then, it'll be small amounts only. Do your own research.

**The cryptography it leans on.** Trust Issues holds no Bitcoin keys and signs nothing. Its header, block and merkle-proof checks use SHA-256, not elliptic curves. Two parts do use elliptic curves: on signet, the block-signature check (BIP325, secp256k1), and Tor itself (onion addresses are Ed25519 keys, circuits use X25519). So run a current Tor, and treat any "quantum upgrade" that asks for your seed or a signature as a scam.

## Checks

```bash
cargo fmt --all --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked && cargo deny --locked check
```

The tests use fake explorers, a hand-set clock and local sockets. Every one is listed in [tests/README.md](tests/README.md).

## Found a problem?
If it's a security issue, please report it privately. [SECURITY.md](SECURITY.md) says how. For anything else, open an issue. I'd especially love to hear where you think the threat model is wrong.

## Licence
Apache-2.0 ([LICENSE](LICENSE)). It's free to use, change and share, and it includes a patent grant. `cargo deny` checks that the Rust crate dependencies use permissive licences.
