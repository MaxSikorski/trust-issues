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

From the checkout with the Zeus overlay, use your existing `compose.override.yaml` and the same `TI_WALLETS` as your running node. The file order below also applies if you pass each file with `-f`. If your node uses the stock named volumes, omit `compose.override.yaml`. Rebuild Tor once so it reads the onion configuration.

```bash
export COMPOSE_FILE=compose.yaml:compose.override.yaml:examples/compose.zeus-lnd.yaml
docker compose build tor && docker compose --profile lnd up -d lnd
```

Unlock the existing wallet if prompted by LND (`docker compose exec lnd lncli --network=signet unlock`). In the same shell, display the public onion hostname, then the pairing QR. The helper needs `uvx` on the host.

```bash
docker compose exec -T tor cat /var/lib/tor/zeus-lnd/hostname
scripts/zeus-qr.sh
```

**The QR is a bearer credential.** Scan it directly from a private, unrecorded terminal. Anyone with a screenshot can use its permissions. In Zeus, open **Settings → Wallets → + → Scan**, select **LND (REST)**, check the onion against the hostname above and port **8080**, turn **Use Tor** on, and save. With Wi-Fi off, compare the node public key and signet height with `docker compose exec lnd lncli --network=signet getinfo`.

The default `readonly.macaroon` shows balances, channels and history. It cannot pay, create invoices or generate receive addresses. For a phone you plan to keep paired, choose one of the dedicated credentials below so you can revoke it individually. First run `docker compose exec lnd lncli --network=signet listmacaroonids`. Replace the example IDs 73 and 74 with unused nonzero IDs and record which one belongs to the phone. Use a new filename for each pairing.

**View only.** Grant just the calls for node identity, balances, channels and history. Other screens may report permission errors.

```bash
docker compose exec -T lnd sh -ec '
  umask 077
  cd /root/.lnd/data/chain/bitcoin/signet
  lncli --network=signet bakemacaroon --root_key_id=73 --save_to=zeus-view.macaroon \
    uri:/lnrpc.Lightning/GetInfo uri:/lnrpc.Lightning/WalletBalance \
    uri:/lnrpc.Lightning/ChannelBalance uri:/lnrpc.Lightning/ListChannels \
    uri:/lnrpc.Lightning/GetTransactions uri:/lnrpc.Lightning/ListInvoices \
    uri:/lnrpc.Lightning/ListPayments'
scripts/zeus-qr.sh --macaroon zeus-view.macaroon
```

**Pay and receive.** This grants Lightning spending, invoice creation and on-chain receive addresses. The read permissions cover invoice decoding, payment tracking, balances and history. On-chain spending and channel management stay disabled.

```bash
docker compose exec -T lnd sh -ec '
  umask 077
  cd /root/.lnd/data/chain/bitcoin/signet
  lncli --network=signet bakemacaroon --root_key_id=74 --save_to=zeus-pay.macaroon \
    info:read peers:read onchain:read offchain:read invoices:read address:read \
    uri:/lnrpc.Lightning/AddInvoice uri:/routerrpc.Router/SendPaymentV2 \
    uri:/lnrpc.Lightning/NewAddress'
scripts/zeus-qr.sh --macaroon zeus-pay.macaroon
```

**Lost phone.** Run `docker compose exec lnd lncli --network=signet deletemacaroonid 74` with the phone's recorded ID. This invalidates every copy baked under that ID. Deleting a file leaves other copies usable. LND's built-in read-only credential shares the default root key and cannot be revoked individually. [LND macaroon guide](https://docs.lightning.engineering/lightning-network-tools/lnd/macaroons)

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
