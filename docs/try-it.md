# Try it yourself

**Signet only. The coins are free test coins. Use a fresh wallet and you have no real money to lose.** By the end you'll have seen your own node check a block height, then watched Sparrow receive a payment through that node.

## Level 0 · Catch a liar in your browser

Open the demo and watch three pretend explorers report on the same chain. One hides a block, then tries to pass off a forged block. Watch which check catches each lie. There are five scenes and nothing to install. [Play the liar demo](https://maxsikorski.github.io/trust-issues/)

## Level 1 · My own checked node

You'll need git, an internet connection and about 5 GB of free disk space. On a Mac, install Docker Desktop or [OrbStack](https://orbstack.dev/), open it and wait for the engine to start. On Linux, install Docker Engine and its Compose plugin, and check that your user can run Docker. Both platforms need Compose 2.24.4 or later. [Docker Desktop for Mac](https://docs.docker.com/desktop/setup/install/mac-install/) · [Docker Engine for Linux](https://docs.docker.com/engine/install/)

Open Terminal and paste this one line. It downloads Trust Issues, opens the checkout and starts the node.

```bash
git clone https://github.com/MaxSikorski/trust-issues && cd trust-issues && scripts/quickstart.sh
```

| When | What you'll see |
| --- | --- |
| First few seconds | The helper checks Docker and sets up a private folder called `trust-issues-signet` in your home folder. |
| First build, about 10–20 minutes | Docker prints build steps for Tor, Trust Issues and the Electrum forwarder. The forwarder lets a wallet on this computer talk to the node. Later builds usually reuse this work. |
| First sync, often a few minutes | Tor connects. Trust Issues fetches headers, checks proof of work and signet signatures, and compares the explorers' tips. A progress line appears every 30 seconds. The helper waits up to 25 minutes. |
| When synced | You'll see **Synced**, an Electrum tip height if your computer has netcat, and a JSON status report. The terminal prompt comes back. The node keeps running in Docker. |

**Check your result.** On the signet explorer, find the height of the latest **mined** block. Compare it with the Electrum height in your terminal. If a block arrived between readings, refresh both. For a closer check, open the explorer block at your node's height and compare its full hash with `tip.hash`. [Open the signet explorer](https://mempool.space/signet)

From the checkout, read the current report again:

```bash
scripts/quickstart.sh status
```

- **`tip`** is the newest block your node checked. `height` is its block number, `hash` identifies that exact block, and `age_secs` is its age in seconds.
- **`sources`** lists the explorers your node asks over Tor. By default they're mempool.space, Emzy's mempool and Blockstream. Check `healthy_sources` for the count and each source's `healthy`, `tip_height` and `last_error` for details. A synced node needs at least two healthy explorers and a recent tip.
- **`alarms`** lists problems your node sees. An empty list means there are no current alarms. Read the `level` and `message` of any alarm. It may tell you that a source is lagging or that the tip is stale.

### Stop, start and find your data

To pause the quickstart and keep its data, run this from the checkout:

```bash
scripts/quickstart.sh stop
```

To start again, use the same checkout:

```bash
scripts/quickstart.sh
```

For Docker commands from any directory, load the quickstart settings once in each new terminal:

```bash
source "$HOME/trust-issues-signet/env"
```

```bash
docker compose ps
```

Look for Tor and Trust Issues marked **healthy** and the Electrum forwarder running with port **50001** on **127.0.0.1**. The Compose project is called `trust-issues-quickstart`.

Level 2 uses the default port on this computer. The optional `--lan` flag publishes Electrum on every host interface, including VPN connections. The quickstart remembers `--lan` on later starts; `--local` switches back to this computer only. Anyone who can reach that port can use it without a password. Use that option only on a trusted network. The Electrum overlay also creates a Tor onion address in either mode.

The private folder holds Tor's keys in `tor`, the node's saved chain and login in `trust-issues`, and folders named `cln` and `lnd` for later. Sparrow stores its wallet separately. Keep the checkout too. The settings refer back to its Compose files.

For a different permanent folder, give its path at the **first** start and use the same path with subsequent starts, status and stop. Source the `env` file in that folder. For example:

```bash
scripts/quickstart.sh --dir "$HOME/wallets/meetup-signet"
```

### Remove this setup

First stop and remove the quickstart's containers and images. Run this from the checkout, in one terminal:

```bash
source "$HOME/trust-issues-signet/env" && docker compose down --rmi local
```

If you tried Level 3, back up anything you want to keep first, such as an LND wallet's `channel.backup`. Docker created some of these files, so they may need `sudo` to copy.

Then remove only what the quickstart created in its folder. This leaves anything else alone and stops with an error if the folder holds something unexpected. Docker owns some of these files, so your computer may ask for your login password. If you chose a custom folder, put its exact path at the end instead.

```bash
sudo bash -c 'cd "$1" && rm -rf -- tor trust-issues cln lnd env env.bak-* compose.override.yaml* compose.electrum-local.yaml* .quickstart.* .trust-issues-quickstart && cd .. && rmdir "$1"' _ "$HOME/trust-issues-signet"
```

You can now delete the downloaded checkout using Finder or your file manager. If you also want to erase the practice wallet from Level 2, delete that wallet separately in Sparrow.

## Level 2 · My wallet on it

1. Download Sparrow Desktop for your computer. Follow **Verifying the Release** on the download page before installing it. Quit any open copy of Sparrow, then launch it in signet mode using the command for your system. [Sparrow download and verification](https://sparrowwallet.com/download/)

   **Mac**

   ```bash
   open /Applications/Sparrow.app --args -n signet
   ```

   **Linux**

   ```bash
   /opt/sparrow/bin/Sparrow -n signet
   ```

2. In Sparrow's signet window, choose **Configure Server** in the welcome screen, or open **Settings → Server**. Select **Private Electrum**, enter **127.0.0.1** as the host and **50001** as the port. Use **TCP** with **SSL off** and leave the proxy off for this local connection. Click **Test Connection**. Look for a successful connection to your server. Close settings and turn on the connection switch at the bottom right if Sparrow is offline.
3. Choose **File → New Wallet** and give it a name such as *Meetup signet*. Keep **Single Signature** and **Native Segwit**. Choose **New or Imported Software Wallet**, generate fresh seed words, write them down privately, and confirm them when prompted. Click **Create Keystore**, **Import Keystore**, then **Apply** and finish saving. The new wallet starts with a zero balance. [Sparrow's wallet setup walkthrough](https://sparrowwallet.com/docs/quick-start.html#creating-your-first-wallet)
4. Open **Receive**, choose **Get Next Address** if the field is empty, and copy the address. Paste only the receiving address into the faucet and request free signet coins (it may first check that you're a human). Leave Sparrow connected. At a meetup, you can also ask me to send you some signet sats. [Alt Signet Faucet](https://alt.signetfaucet.com)
5. Open **Transactions**. Look for the incoming amount marked **unconfirmed**. Refresh the wallet if needed. Once a block includes the payment, Sparrow shows a confirmation. **On a brand-new node, give it about half a day first:** to let Sparrow check confirmations itself, your node proves the older block headers Sparrow asks for, one at a time and politely. Until then Sparrow shows the payment as unconfirmed, with a red mark on the wallet tab. Run `scripts/quickstart.sh status` and watch `headers_proven_from` count down to `headers_wanted_from`; when they match, close and reopen the wallet. If it was mined quickly, the first thing you see may already be one confirmation. Open the transaction details, copy the transaction ID (txid), and paste it into the signet explorer. Match the ID, amount to your receiving address, and block height to what Sparrow shows. [Find your transaction on signet](https://mempool.space/signet)

## Level 3 · Try Lightning

The Docker guide walks you through creating an LND wallet or starting Core Lightning (CLN). Once your signet Lightning node is ready, the phone guides show how to pair Zeus over Tor or connect BlueWallet through LNDHub. [Run LND or CLN with Docker](../README.md#run-it-with-docker) · [Connect Zeus](../README.md#connect-zeus-signet-over-tor) · [Connect BlueWallet](../README.md#connect-bluewallet-signet-through-lndhub)

## Troubleshooting

- **Docker is unavailable.** On Mac, open Docker Desktop and wait until it says the engine is running. On Linux, start Docker Engine and check that your user has Docker access. Retry the Level 1 command from inside the checkout, skipping the clone.
- **Port 50001 is busy.** A running quickstart already owns this port. Check its status first. If another Electrum server or container uses it, stop that service, then rerun the quickstart. Keep Sparrow on port 50001.
- **Sync is slow.** Tor needs time to connect. Blockstream rate-limits requests and other Tor users share that allowance. Give the other explorers time to answer. If the helper times out, source the settings, read the last log lines below, then rerun the quickstart. A restart can reuse the saved chain.
- **Sparrow can't connect.** Use Sparrow on the computer running Docker. Check that the node is synced and that the forwarder appears in the Compose listing. Recheck signet, Private Electrum, 127.0.0.1, port 50001, and SSL and proxy both off. Try **Test Connection** again.
- **Docker reports an overlapping address pool.** The quickstart has its own project name, but needs the same private subnet as the README's Docker stack. If you already run that stack, use its Electrum instructions to connect your wallet there. [Use an existing Trust Issues stack](../README.md#use-it-as-your-wallets-electrum-server)
- **Apple Silicon.** Levels 1 and 2 build the three services locally. The amd64-only LNDHub image belongs to the optional BlueWallet setup in Level 3.

To read the recent service logs after sourcing the settings:

```bash
docker compose logs --tail=50 tor trust-issues electrum-forward
```

## Tell me how it went

Share which level you tried, your operating system, the step you reached, how long it took, and what you saw. A short excerpt of the relevant logs is enough. Remove secrets and personal details first. Never paste the `.cookie`, macaroons or seed words. Use Discussions for meetup reports and questions, and Issues for a reproducible problem. [GitHub Discussions](https://github.com/MaxSikorski/trust-issues/discussions) · [GitHub Issues](https://github.com/MaxSikorski/trust-issues/issues)
