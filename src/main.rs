//! `trust-issues [--config <file>] [flags]`: run the stand-in bitcoind.
//! `trust-issues health-check [--synced]`: ask a running one whether it's up
//! (and synced), for Docker's HEALTHCHECK and scripts.
//! `trust-issues check-config`: print the settings and exit.

use std::sync::Arc;
use std::time::Duration;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{ArgMatches, CommandFactory, FromArgMatches, Parser, Subcommand};
use tracing::{info, warn};
use trust_issues::config::{Config, Overrides, Route, load_config};
use trust_issues::esplora::EsploraSource;
use trust_issues::limits::{DEFAULT_BURST, os_jitter};
use trust_issues::node::{Node, Settings, SystemClock};
use trust_issues::rpc::{Auth, router_with_peer_networks};
use trust_issues::source::Source;
use trust_issues::systemd;

/// Settings come from these flags, then `TRUST_ISSUES_*` variables, then the
/// config file. The RPC user and password are file-only on purpose.
#[derive(Parser)]
#[command(
    version,
    about = "A stand-in bitcoind that reads the chain from block explorers over Tor"
)]
struct Cli {
    /// signet (or regtest for tests)
    #[arg(
        long,
        global = true,
        env = "TRUST_ISSUES_NETWORK",
        hide_env_values = true
    )]
    network: Option<String>,
    /// Address of Tor's SOCKS port, like 127.0.0.1:9050
    #[arg(
        long,
        global = true,
        env = "TRUST_ISSUES_TOR_SOCKS",
        hide_env_values = true
    )]
    tor_socks: Option<String>,
    /// Where the RPC listens, like 127.0.0.1:38332
    #[arg(
        long,
        global = true,
        env = "TRUST_ISSUES_RPC_BIND",
        hide_env_values = true
    )]
    rpc_bind: Option<String>,
    /// Publish raw blocks on this private TCP endpoint
    #[arg(
        long,
        global = true,
        env = "TRUST_ISSUES_ZMQ_PUB_RAW_BLOCK",
        hide_env_values = true
    )]
    zmq_pub_raw_block: Option<String>,
    /// Publish raw transactions on this private TCP endpoint
    #[arg(
        long,
        global = true,
        env = "TRUST_ISSUES_ZMQ_PUB_RAW_TX",
        hide_env_values = true
    )]
    zmq_pub_raw_tx: Option<String>,
    /// Enable the Electrum TCP listener at this address, e.g. 127.0.0.1:50001
    #[arg(
        long,
        global = true,
        env = "TRUST_ISSUES_ELECTRUM_BIND",
        hide_env_values = true
    )]
    electrum_bind: Option<String>,
    /// Earliest header height to prove for Electrum wallets (0 for genesis)
    #[arg(
        long,
        global = true,
        env = "TRUST_ISSUES_ELECTRUM_HEADERS_FROM",
        hide_env_values = true
    )]
    electrum_headers_from: Option<String>,
    /// Where the cookie file goes
    #[arg(
        long,
        global = true,
        env = "TRUST_ISSUES_DATA_DIR",
        hide_env_values = true
    )]
    data_dir: Option<PathBuf>,
    #[arg(
        long,
        global = true,
        env = "TRUST_ISSUES_POLL_INTERVAL_SECS",
        hide_env_values = true
    )]
    poll_interval_secs: Option<String>,
    /// "<height>:<block hash>"
    #[arg(
        long,
        global = true,
        env = "TRUST_ISSUES_CHECKPOINT",
        hide_env_values = true
    )]
    checkpoint: Option<String>,
    #[arg(
        long,
        global = true,
        env = "TRUST_ISSUES_REQUESTS_PER_SEC",
        hide_env_values = true
    )]
    requests_per_sec: Option<String>,
    #[arg(
        long,
        global = true,
        env = "TRUST_ISSUES_FEE_CEILING_SAT_VB",
        hide_env_values = true
    )]
    fee_ceiling_sat_vb: Option<String>,
    /// name=url,name=url (replaces the file's sources)
    #[arg(
        long,
        global = true,
        env = "TRUST_ISSUES_SOURCES",
        hide_env_values = true
    )]
    sources: Option<String>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Ask a running server whether it's up (for Docker's HEALTHCHECK)
    HealthCheck {
        /// Also require it to be synced
        #[arg(long)]
        synced: bool,
    },
    /// Read and check the settings, print them, and exit (no network)
    CheckConfig,
}

/// The `--config` flag, added to the program and to each subcommand so that
/// clap keeps what was typed in each place instead of letting the last win.
fn config_arg() -> clap::Arg {
    clap::Arg::new("config")
        .long("config")
        .value_name("CONFIG")
        .help("Optional config file (TOML)")
        .env("TRUST_ISSUES_CONFIG")
        .hide_env_values(true)
        .allow_hyphen_values(true)
        .action(clap::ArgAction::Append)
        .value_parser(clap::value_parser!(PathBuf))
}

fn command() -> clap::Command {
    Cli::command()
        .arg(config_arg())
        .mut_subcommand("check-config", |s| s.arg(config_arg()))
        .mut_subcommand("health-check", |s| s.arg(config_arg()))
}

/// The config file named on the command line, else in the environment.
/// Refuses two `--config` flags. Only the places clap parsed as the flag count,
/// so a file that is itself named `--config` is just a value.
fn config_path(m: &ArgMatches) -> Result<Option<PathBuf>> {
    let from_flag = |m: &ArgMatches| -> Vec<PathBuf> {
        if m.value_source("config") == Some(clap::parser::ValueSource::CommandLine) {
            m.get_many::<PathBuf>("config")
                .map(|v| v.cloned().collect())
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    };
    let mut flags = from_flag(m);
    if let Some((_, sub)) = m.subcommand() {
        flags.extend(from_flag(sub));
    }
    if flags.len() > 1 {
        bail!("--config was given more than once; pass one config file");
    }
    Ok(flags
        .pop()
        .or_else(|| m.get_one::<PathBuf>("config").cloned()))
}

fn load(cli: &Cli, matches: &ArgMatches) -> Result<Config> {
    let text = match config_path(matches)? {
        Some(p) => {
            Some(std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?)
        }
        None => None,
    };
    let o = Overrides {
        network: cli.network.clone(),
        tor_socks: cli.tor_socks.clone(),
        rpc_bind: cli.rpc_bind.clone(),
        zmq_pub_raw_block: cli.zmq_pub_raw_block.clone(),
        zmq_pub_raw_tx: cli.zmq_pub_raw_tx.clone(),
        electrum_bind: cli.electrum_bind.clone(),
        electrum_headers_from: cli.electrum_headers_from.clone(),
        data_dir: cli.data_dir.clone(),
        poll_interval_secs: cli.poll_interval_secs.clone(),
        checkpoint: cli.checkpoint.clone(),
        requests_per_sec: cli.requests_per_sec.clone(),
        fee_ceiling_sat_vb: cli.fee_ceiling_sat_vb.clone(),
        sources: cli.sources.clone(),
    };
    load_config(text.as_deref(), &o).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Print the settings that would be used. Never the password.
fn print_config(cfg: &Config) {
    println!("network: {}", cfg.network);
    println!("rpc_bind: {}", cfg.rpc_bind);
    for (key, addr) in [
        ("zmq_pub_raw_block", cfg.zmq_pub_raw_block),
        ("zmq_pub_raw_tx", cfg.zmq_pub_raw_tx),
    ] {
        match addr {
            Some(addr) => println!("{key}: tcp://{addr}"),
            None => println!("{key}: off"),
        }
    }
    match cfg.electrum_bind {
        Some(addr) => println!("electrum_bind: {addr}"),
        None => println!("electrum_bind: off"),
    }
    match cfg.electrum_headers_from {
        Some(height) => println!("electrum_headers_from: {height}"),
        None => println!("electrum_headers_from: none"),
    }
    println!("data_dir: {}", cfg.data_dir.display());
    println!("poll_interval_secs: {}", cfg.poll_interval_secs);
    match &cfg.checkpoint {
        Some((h, hash)) => println!("checkpoint: {h}:{hash}"),
        None => println!("checkpoint: none"),
    }
    println!("requests_per_sec: {}", cfg.requests_per_sec);
    println!("fee_ceiling_sat_vb: {}", cfg.fee_ceiling_sat_vb);
    // Whether, never who: the user name is as private as the password.
    println!(
        "rpc_auth: {}",
        match (&cfg.rpc_user, &cfg.rpc_password) {
            (Some(_), Some(_)) => "user and password set in the file",
            (Some(_), None) => "user set in the file (no password)",
            (None, Some(_)) => "password set in the file (no user)",
            (None, None) => "cookie only",
        }
    );
    println!("sources:");
    for s in &cfg.sources {
        match &s.route {
            Route::Tor(socks) => println!("  {} {} via Tor at {socks}", s.name, s.url),
            Route::Direct => println!("  {} {} directly", s.name, s.url),
        }
    }
}

/// The RPC user and password are file-only; say so if someone tried the
/// environment, which `docker inspect` would expose. Names only, never values.
fn warn_ignored_credentials() {
    for var in ["TRUST_ISSUES_RPC_PASSWORD", "TRUST_ISSUES_RPC_USER"] {
        if std::env::var_os(var).is_some() {
            eprintln!(
                "warning: {var} is ignored on purpose (the environment is visible to docker inspect); use the config file or the cookie"
            );
        }
    }
}

/// Ask the running server on this machine for `GET /health`. Exits 0 when
/// it answers (and, with `--synced`, says it's synced); 1 otherwise.
async fn health_check(bind: std::net::SocketAddr, require_synced: bool) -> ! {
    let mut addr = bind;
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr {
            std::net::SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
            std::net::SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
        });
    }
    let answer = async {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| e.to_string())?;
        let r = client
            .get(format!("http://{addr}/health"))
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| e.to_string())?;
        let body = r.bytes().await.map_err(|e| e.to_string())?;
        serde_json::from_slice::<serde_json::Value>(&body).map_err(|e| e.to_string())
    }
    .await;
    match answer {
        Ok(v) => {
            let synced = v["synced"].as_bool().unwrap_or(false);
            println!("up, {}", if synced { "synced" } else { "not synced" });
            std::process::exit(if require_synced && !synced { 1 } else { 0 });
        }
        Err(e) => {
            println!("not answering on {addr}: {e}");
            std::process::exit(1);
        }
    }
}

/// Wait for Ctrl-C, SIGTERM (systemd and Docker), SIGHUP (the Terminal window
/// closed), or an authenticated RPC stop.
async fn shutdown_signal(node: &Node) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let (term, hangup) = {
        use tokio::signal::unix::SignalKind;
        (
            unix_signal(SignalKind::terminate(), true),
            unix_signal(SignalKind::hangup(), !hangup_ignored()),
        )
    };
    #[cfg(not(unix))]
    let (term, hangup) = (std::future::pending::<()>(), std::future::pending::<()>());
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
        _ = hangup => {},
        _ = node.wait_for_shutdown() => {},
    }
    // Before STOPPING=1, so the start-up wait has ended (and sends nothing
    // more) whichever way the shutdown came.
    node.request_shutdown();
    systemd::stopping();
    info!("shutting down");
}

/// Wait for one signal, or for ever when we don't (or can't) listen for it.
#[cfg(unix)]
async fn unix_signal(kind: tokio::signal::unix::SignalKind, listen: bool) {
    if listen && let Ok(mut s) = tokio::signal::unix::signal(kind) {
        s.recv().await;
    } else {
        std::future::pending().await
    }
}

/// `nohup` starts a program with SIGHUP ignored so that it outlives its window.
/// Listening for the signal would quietly undo that.
#[cfg(unix)]
fn hangup_ignored() -> bool {
    // SAFETY: all zeroes is a valid sigaction, and with no new action given
    // this only reads the current one into it.
    unsafe {
        let mut now: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut now) == 0
            && now.sa_sigaction == libc::SIG_IGN
    }
}

fn status_line(node: &Node) -> String {
    format!(
        "{}, tip {}, {} healthy sources",
        if node.is_synced() {
            "synced"
        } else {
            "NOT synced"
        },
        node.with_chain(|c| c.tip_height()),
        node.healthy_count()
    )
}

fn cookie_entropy() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    Ok(bytes)
}

#[cfg(unix)]
const COOKIE_RECOVERY: &str = "cannot use .cookie: stop Trust Issues, delete .cookie from the data folder, start Trust Issues, then restart LND";

#[cfg(unix)]
fn start_cookie(dir: &Path, fresh: impl Fn() -> Result<[u8; 32]>) -> Result<String> {
    use bitcoin::hex::DisplayHex;
    use std::io::ErrorKind;
    use std::os::unix::fs::OpenOptionsExt;
    use std::time::Instant;

    const RECHECK: Duration = Duration::from_millis(100);
    const EMPTY_GRACE: Duration = Duration::from_secs(2);

    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join(".cookie");
    let directory = std::fs::File::open(dir)?;
    // SAFETY: geteuid has no arguments or preconditions.
    let uid = unsafe { libc::geteuid() };
    let mut previous: Option<(std::fs::File, Instant)> = None;
    let mut replaced = false;
    loop {
        match read_cookie(&path, uid)? {
            Cookie::Valid(password) => {
                info!(path = %path.display(), "RPC cookie reused");
                return Ok(password);
            }
            Cookie::Malformed { file, empty } => {
                // Exclusive creation makes the empty file briefly visible. Reopen
                // and recheck before treating it as a crashed writer. Keeping the
                // first fd open prevents its inode number from being recycled.
                let current = file.metadata()?;
                let deadline = match previous.take() {
                    Some((old, deadline)) if same_inode(&old.metadata()?, &current) => deadline,
                    _ => {
                        let wait = if empty {
                            let age = current.modified()?.elapsed().unwrap_or_default();
                            EMPTY_GRACE.saturating_sub(age).max(RECHECK)
                        } else {
                            RECHECK
                        };
                        Instant::now() + wait
                    }
                };
                let remaining = deadline.saturating_duration_since(Instant::now());
                if !remaining.is_zero() {
                    previous = Some((file, deadline));
                    std::thread::sleep(remaining.min(RECHECK));
                    continue;
                }
                match remove_checked_cookie(&path, &current) {
                    Ok(true) => replaced = true,
                    Ok(false) => continue,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => return Err(e).context(COOKIE_RECOVERY),
                }
            }
            Cookie::Absent => {}
        }
        let password = fresh()?.to_lower_hex_string();
        let file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).context(COOKIE_RECOVERY),
        };
        write_new_cookie(file, uid, &password)?;
        directory
            .sync_all()
            .context("syncing the RPC cookie directory")?;
        if replaced {
            warn!("RPC cookie was unreadable; wrote a new one (restart LND)");
        } else {
            info!(path = %path.display(), "RPC cookie written");
        }
        return Ok(password);
    }
}

#[cfg(not(unix))]
fn start_cookie(_dir: &Path, _fresh: impl Fn() -> Result<[u8; 32]>) -> Result<String> {
    bail!("RPC cookie authentication requires a filesystem with Unix ownership and permissions")
}

#[cfg(unix)]
fn same_inode(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

#[cfg(unix)]
fn remove_checked_cookie(path: &Path, checked: &std::fs::Metadata) -> std::io::Result<bool> {
    if !same_inode(checked, &std::fs::symlink_metadata(path)?) {
        return Ok(false);
    }
    std::fs::remove_file(path)?;
    Ok(true)
}

#[cfg(unix)]
fn check_cookie_file(file: &std::fs::File, uid: libc::uid_t) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata().context(COOKIE_RECOVERY)?;
    if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o7777 != 0o600 || meta.nlink() != 1 {
        bail!(
            "{COOKIE_RECOVERY} (expected a regular file owned by the service user with mode 0600 and one link)"
        );
    }
    Ok(())
}

#[cfg(unix)]
enum Cookie {
    Absent,
    Valid(String),
    Malformed { file: std::fs::File, empty: bool },
}

#[cfg(unix)]
fn read_cookie(path: &Path, uid: libc::uid_t) -> Result<Cookie> {
    use std::io::{ErrorKind, Read};
    use std::os::unix::fs::OpenOptionsExt;

    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Cookie::Absent),
        Err(e) => return Err(e).context(COOKIE_RECOVERY),
    };
    check_cookie_file(&file, uid)?;
    let mut bytes = Vec::new();
    (&file)
        .take(77)
        .read_to_end(&mut bytes)
        .context(COOKIE_RECOVERY)?;
    let password = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| s.strip_prefix("__cookie__:"))
        .filter(|p| {
            p.len() == 64
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
    Ok(match password {
        Some(password) => Cookie::Valid(password.to_owned()),
        None => Cookie::Malformed {
            file,
            empty: bytes.is_empty(),
        },
    })
}

#[cfg(unix)]
fn write_new_cookie(mut file: std::fs::File, uid: libc::uid_t, password: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .context(COOKIE_RECOVERY)?;
    check_cookie_file(&file, uid)?;
    file.write_all(format!("__cookie__:{password}").as_bytes())
        .context("writing the RPC cookie")?;
    file.sync_all().context("syncing the RPC cookie")
}

/// Write `bytes` to `dir/name`, readable only by us, replacing any old copy
/// in one step: written to `name.tmp`, synced, then renamed over it.
fn write_private(dir: &std::path::Path, name: &str, bytes: &[u8]) -> Result<std::path::PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join(name);
    // Our own process id in the name, so two processes sharing a data dir
    // by mistake can never rename each other's half-written file.
    let tmp = dir.join(format!("{name}.{}.tmp", std::process::id()));
    // Created at 0600, never readable by others even for a moment (the data
    // dir may be a shared bind mount). A leftover .tmp from a crash, or
    // anything planted there, is removed and never written through.
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("removing {}", tmp.display())),
    }
    // Leftovers from earlier processes that died mid-write (another pid in
    // the name) hold old bytes, maybe raw transactions: remove them too.
    if let Ok(entries) = std::fs::read_dir(dir) {
        let prefix = format!("{name}.");
        for e in entries.flatten() {
            let f = e.file_name();
            let f = f.to_string_lossy();
            if f.starts_with(&prefix) && f.ends_with(".tmp") && e.path() != tmp {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        use std::io::Write;
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &path)?;
    // Sync the folder too, so the rename itself survives a power cut.
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(path)
}

/// Where the node's saved state lives (see `trust_issues::state`).
const STATE_FILE: &str = "state.bin";
/// A saved state bigger than this isn't read at all: decades of headers
/// fit in a few megabytes, and nothing should make us read gigabytes.
const STATE_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// How often the saver looks for something new to save.
const SAVE_CHECK: Duration = Duration::from_secs(5);
/// The chain alone is saved at most this often (it's rewritten whole, and
/// SD cards wear); a new or changed broadcast is saved within seconds.
const CHAIN_SAVE_EVERY: Duration = Duration::from_secs(30 * 60);

/// What's on disk: the fingerprints saved last, and when the chain was.
#[derive(Default)]
struct OnDisk {
    fingerprints: Option<(u64, u64)>,
    chain_saved_at: Option<std::time::Instant>,
}

/// Save the node's state if there's something new (see [`SAVE_CHECK`]), or
/// always when `force`. The write runs off the async workers. Returns an
/// error only when a save was due and failed.
async fn save_if_due(
    node: &Node,
    dir: &std::path::Path,
    on_disk: &mut OnDisk,
    force: bool,
) -> Result<()> {
    let (chain, broadcasts) = node.state_fingerprints();
    let broadcasts_changed = on_disk.fingerprints.is_none_or(|(_, b)| b != broadcasts);
    let chain_due = on_disk.fingerprints.is_none_or(|(c, _)| c != chain)
        && on_disk
            .chain_saved_at
            .is_none_or(|t| t.elapsed() >= CHAIN_SAVE_EVERY);
    if !(force || broadcasts_changed || chain_due) {
        return Ok(());
    }
    let Some(bytes) = node.save_state() else {
        return Ok(());
    };
    if bytes.len() as u64 > STATE_MAX_BYTES {
        bail!(
            "the state is {} bytes, more than the {STATE_MAX_BYTES} we'd read back; not saved",
            bytes.len()
        );
    }
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || write_private(&dir, STATE_FILE, &bytes))
        .await
        .context("the save task failed")??;
    node.state_saved();
    on_disk.fingerprints = Some((chain, broadcasts));
    on_disk.chain_saved_at = Some(std::time::Instant::now());
    Ok(())
}

/// Read the saved state, at most [`STATE_MAX_BYTES`] of it.
fn read_state(path: &std::path::Path) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    f.take(STATE_MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > STATE_MAX_BYTES {
        return Err(std::io::Error::other("far too big to be ours"));
    }
    Ok(Some(bytes))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        // A failed log write would otherwise be reported with eprintln!, which
        // panics once the Terminal window (and stderr with it) has closed.
        .log_internal_errors(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let matches = command().get_matches();
    let cli = Cli::from_arg_matches(&matches)?;
    if !matches!(cli.command, Some(Command::HealthCheck { .. })) {
        warn_ignored_credentials();
    }
    let cfg = match load(&cli, &matches) {
        Ok(c) => c,
        Err(e) if matches!(cli.command, Some(Command::CheckConfig)) => {
            eprintln!("{e:#}");
            std::process::exit(2);
        }
        Err(e) => return Err(e),
    };
    match cli.command {
        Some(Command::CheckConfig) => {
            print_config(&cfg);
            return Ok(());
        }
        Some(Command::HealthCheck { synced }) => health_check(cfg.rpc_bind, synced).await,
        None => {}
    }
    if !cfg.rpc_bind.ip().is_loopback() {
        warn!(bind = %cfg.rpc_bind, "RPC is listening beyond this machine; keep it on a private network");
    }

    let mut sources: Vec<Arc<dyn Source>> = Vec::new();
    for spec in &cfg.sources {
        let s =
            EsploraSource::new(spec).map_err(|e| anyhow::anyhow!("source {}: {e}", spec.name))?;
        info!(source = %spec.name, route = ?spec.route, "source configured");
        sources.push(Arc::new(s));
    }
    if sources.len() < 2 {
        bail!("at least two sources are needed");
    }

    let node = Arc::new(Node::new(
        Settings {
            network: cfg.network,
            checkpoint: cfg.checkpoint,
            electrum_headers_from: cfg.electrum_headers_from,
            fee_ceiling_sat_vb: cfg.fee_ceiling_sat_vb,
            requests_per_sec: cfg.requests_per_sec,
            burst: DEFAULT_BURST,
            jitter: os_jitter,
        },
        sources,
        Arc::new(SystemClock),
    ));

    trust_issues::zmq::start(&node, &cfg).await?;
    node.enable_broadcast_drains(tokio::runtime::Handle::current());
    let cookie_password = start_cookie(&cfg.data_dir, cookie_entropy)?;

    // Resume from the saved state if there is one; the node checks it.
    match read_state(&cfg.data_dir.join(STATE_FILE)) {
        Ok(Some(bytes)) => match node.load_state(&bytes) {
            Ok(()) => info!("saved state found; checking it at start"),
            Err(e) => warn!(error = %e, "saved state not used"),
        },
        Ok(None) => {}
        Err(e) => warn!(error = %e, "couldn't read the saved state; not used"),
    }

    let poller = node.clone();
    let interval = Duration::from_secs(cfg.poll_interval_secs);
    tokio::spawn(async move {
        poller
            .follow_broadcasts_during(async {
                loop {
                    poller.poll_round().await;
                    systemd::status(&status_line(&poller));
                    tokio::time::sleep(interval).await;
                }
            })
            .await;
    });

    // One saver, apart from the polling round: a broadcast is on disk within
    // seconds of being accepted, whatever the round is doing.
    let saver = node.clone();
    let state_dir = cfg.data_dir.clone();
    let on_disk = Arc::new(tokio::sync::Mutex::new(OnDisk::default()));
    let saver_state = on_disk.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(SAVE_CHECK).await;
            let mut st = saver_state.lock().await;
            if let Err(e) = save_if_due(&saver, &state_dir, &mut st, false).await {
                warn!(error = %e, "couldn't save the state");
            }
        }
    });

    // The watchdog pings only while the node is making progress, so a hang
    // gets us restarted instead of quietly serving an old tip.
    if let Some(every) = systemd::watchdog_interval() {
        let watched = node.clone();
        let poll_secs = cfg.poll_interval_secs;
        tokio::spawn(async move {
            let mut warned = false;
            loop {
                let idle = watched.seconds_since_progress();
                if systemd::should_ping(idle, poll_secs) {
                    systemd::notify("WATCHDOG=1");
                    warned = false;
                } else if !warned {
                    warn!(
                        idle_secs = idle,
                        "no progress: holding back the watchdog ping so systemd restarts us"
                    );
                    warned = true;
                }
                tokio::time::sleep(every).await;
            }
        });
        info!(ping_every_secs = every.as_secs(), "systemd watchdog on");
    }

    let app = router_with_peer_networks(
        node.clone(),
        Auth {
            cookie_password,
            user: cfg.rpc_user.clone(),
            password: cfg.rpc_password.clone(),
        },
        cfg.sources
            .iter()
            .map(|s| match s.route {
                Route::Tor(_) => "onion",
                Route::Direct => "not_publicly_routable",
            })
            .collect(),
    );
    let listener = tokio::net::TcpListener::bind(cfg.rpc_bind)
        .await
        .with_context(|| format!("binding {}", cfg.rpc_bind))?;
    info!(bind = %cfg.rpc_bind, network = %cfg.network, "bitcoind-compatible RPC listening");
    let electrum = if let Some(addr) = cfg.electrum_bind {
        let socket = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding Electrum to {addr}"))?;
        if !addr.ip().to_canonical().is_loopback() {
            warn!(
                "Electrum is listening beyond this machine. Electrum has no password: anyone on your private network can read chain data through it and ask it about addresses. Only use this on your home network."
            );
        }
        info!(bind = %socket.local_addr()?, "Electrum server listening");
        let recent = node.clone();
        tokio::spawn(async move { recent.follow_recent_blocks().await });
        Some(tokio::spawn(trust_issues::electrum::run(
            socket,
            node.clone(),
        )))
    } else {
        None
    };
    // Ready for Lightning once the checkpoint is agreed (or after 30 minutes
    // at most), not when the port opens.
    let starting = node.clone();
    let (bind, poll_secs) = (cfg.rpc_bind, cfg.poll_interval_secs);
    tokio::spawn(async move {
        if !systemd::wait_until_ready(&starting, poll_secs, systemd::notify).await {
            return;
        }
        let state = if starting.is_ready() {
            status_line(&starting)
        } else {
            warn!(
                minutes = systemd::START_CEILING_SECS / 60,
                "the sources haven't agreed a checkpoint yet; telling systemd we're ready anyway so the boot can finish. Calls answer \"warming up\" until they agree"
            );
            "still waiting for the sources to agree a checkpoint".into()
        };
        systemd::ready(&format!("listening on {bind}, {state}"));
    });
    let shutdown_node = node.clone();
    trust_issues::rpc::serve(listener, app, async move {
        shutdown_signal(&shutdown_node).await;
        if let Some(task) = electrum {
            task.abort();
            let _ = task.await;
        }
    })
    .await?;
    drain_and_save(&node, &cfg.data_dir, &on_disk).await
}

async fn drain_and_save(
    node: &Node,
    dir: &std::path::Path,
    on_disk: &tokio::sync::Mutex<OnDisk>,
) -> Result<()> {
    node.wait_for_broadcast_drains().await;
    finish_shutdown(node, dir, &mut *on_disk.lock().await).await
}

async fn finish_shutdown(node: &Node, dir: &std::path::Path, on_disk: &mut OnDisk) -> Result<()> {
    // A last save on the way out, so nothing accepted is lost.
    save_if_due(node, dir, on_disk, true)
        .await
        .context("the last save before stopping failed")?;
    info!("stopped");
    Ok(())
}

#[cfg(all(test, unix))]
#[path = "../tests/common/log.rs"]
mod log;

#[cfg(all(test, unix))]
#[path = "../tests/common/http.rs"]
mod http;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use trust_issues::demo::fakes::{FakeSource, build_chain, started_node};
    #[cfg(unix)]
    use trust_issues::rpc::router;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "trust-issues-cookie-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn hybrid_shutdown_leaves_the_saver_free_and_waits_at_most_30_seconds() {
        use trust_issues::demo::fakes::{spend, tx_hex};
        for (delay, wait) in [(75, 20), (100, 30)] {
            let blocks = build_chain(2, 1);
            let a = FakeSource::honest("alice", &blocks);
            let b = FakeSource::honest("bob", &blocks);
            let (node, _) = started_node(&[a.clone(), b.clone()], &blocks).await;
            node.enable_broadcast_drains(tokio::runtime::Handle::current());
            a.with(|s| s.request_delay = Some(Duration::from_secs(1)));
            b.with(|s| s.request_delay = Some(Duration::from_secs(delay)));
            let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
            let start = tokio::time::Instant::now();
            node.broadcast(&tx_hex(&tx)).await.unwrap();
            assert_eq!(start.elapsed(), Duration::from_secs(55));

            let dir = scratch("drain");
            let disk = tokio::sync::Mutex::new(OnDisk::default());
            let mut stop = std::pin::pin!(drain_and_save(&node, &dir, &disk));
            assert!(futures::poll!(&mut stop).is_pending());
            {
                let mut st = disk
                    .try_lock()
                    .expect("periodic saver can run during shutdown");
                save_if_due(&node, &dir, &mut st, false).await.unwrap();
            }
            let path = dir.join(STATE_FILE);
            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(
                trust_issues::state::decode(&bytes).unwrap().pending[0].raw,
                bitcoin::consensus::serialize(&tx)
            );
            std::fs::remove_file(&path).unwrap(); // Only the final save can recreate it.
            tokio::time::advance(Duration::from_millis(wait * 1000 - 1)).await;
            assert!(futures::poll!(&mut stop).is_pending());
            assert!(!path.exists());
            tokio::time::advance(Duration::from_millis(1)).await;
            tokio::time::timeout(Duration::from_millis(1), stop)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(start.elapsed(), Duration::from_secs(55 + wait));
            assert_eq!(b.with(|s| s.received.len()), usize::from(delay == 75));
            assert_eq!(std::fs::read(path).unwrap(), bytes);
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[cfg(unix)]
    async fn start_rpc(dir: &Path, entropy: u8) -> (Arc<Node>, axum::Router) {
        let blocks = build_chain(2, 1);
        let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
        let password = start_cookie(dir, || Ok([entropy; 32])).unwrap();
        let app = router(
            node.clone(),
            Auth {
                cookie_password: password,
                user: Some("fixture-lnd".into()),
                password: Some("fixture-fixed-password".into()),
            },
        );
        (node, app)
    }

    #[cfg(unix)]
    const COUNT: &str = r#"{"id":1,"method":"getblockcount"}"#;

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cached_login_survives_clean_shutdown_and_crash() {
        use std::os::unix::fs::MetadataExt;
        let sink = log::LogSink::default();
        let _guard = sink.capture();
        let dir = scratch("restart");
        let path = dir.join(".cookie");
        let (node, app) = start_rpc(&dir, 0xab).await;
        let cookie = std::fs::read(&path).unwrap();
        assert!(cookie == format!("__cookie__:{}", "ab".repeat(32)).as_bytes());
        let header = http::basic(&cookie);
        assert_eq!(
            http::request(&app, "/", Some(&header), COUNT).await.1["result"],
            2
        );
        finish_shutdown(&node, &dir, &mut OnDisk::default())
            .await
            .unwrap();
        drop((app, node));
        for entropy in [0xcd, 0xef] {
            let (_node, app) = start_rpc(&dir, entropy).await;
            assert!(std::fs::read(&path).unwrap() == cookie);
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!(meta.mode() & 0o7777, 0o600);
            assert_eq!(meta.uid(), std::fs::metadata(&dir).unwrap().uid());
            assert_eq!(
                http::request(&app, "/", Some(&header), COUNT).await.1["result"],
                2
            );
            // Drop the node without running shutdown to simulate a crash.
        }
        let logs = sink.text();
        assert_eq!(logs.matches("RPC cookie written").count(), 1);
        assert_eq!(logs.matches("RPC cookie reused").count(), 2);
        assert!(logs.contains(path.to_str().unwrap()));
        assert!(!logs.contains(&"ab".repeat(32)));
        assert!(!logs.contains(&header[6..]));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn deleting_the_cookie_revokes_only_the_cached_cookie_login() {
        let dir = scratch("rotate");
        let path = dir.join(".cookie");
        let (node, app) = start_rpc(&dir, 0xab).await;
        let old = http::basic(&std::fs::read(&path).unwrap());
        finish_shutdown(&node, &dir, &mut OnDisk::default())
            .await
            .unwrap();
        drop((app, node));
        std::fs::remove_file(&path).unwrap();
        let (_node, app) = start_rpc(&dir, 0xcd).await;
        let new = http::basic(&std::fs::read(&path).unwrap());
        assert!(old != new);
        assert_eq!(http::request(&app, "/", Some(&old), COUNT).await.0, 401);
        for header in [new, http::basic(b"fixture-lnd:fixture-fixed-password")] {
            assert_eq!(
                http::request(&app, "/", Some(&header), COUNT).await.1["result"],
                2
            );
        }
        assert_eq!(
            http::request(&app, "/", Some(&http::basic(b"fixture-lnd:wrong")), COUNT)
                .await
                .0,
            401
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_unsafe_cookie_is_refused_and_left_untouched() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        let valid = format!("__cookie__:{}", "ab".repeat(32));
        for case in [
            "hard link",
            "fifo",
            "public",
            "special bits",
            "symlink",
            "dangling",
            "directory",
        ] {
            let dir = scratch(case);
            let path = dir.join(".cookie");
            let target = dir.join("target");
            let value = &valid;
            match case {
                "directory" => std::fs::create_dir(&path).unwrap(),
                "fifo" => assert!(
                    std::process::Command::new("mkfifo")
                        .arg(&path)
                        .status()
                        .unwrap()
                        .success()
                ),
                "hard link" => {
                    std::fs::write(&target, value).unwrap();
                    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
                        .unwrap();
                    std::fs::hard_link(&target, &path).unwrap();
                }
                "dangling" => symlink(&target, &path).unwrap(),
                "symlink" => {
                    std::fs::write(&target, value).unwrap();
                    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
                        .unwrap();
                    symlink(&target, &path).unwrap();
                }
                _ => {
                    std::fs::write(&path, value).unwrap();
                    let mode = match case {
                        "public" => 0o644,
                        "special bits" => 0o1600,
                        _ => 0o600,
                    };
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
                }
            }
            let before = std::fs::symlink_metadata(&path).unwrap();
            let Err(error) = start_cookie(&dir, || Ok([0xcd; 32])) else {
                panic!("unsafe cookie accepted for {case}");
            };
            let message = format!("{error:#}");
            for instruction in ["stop", "delete", ".cookie", "start", "restart LND"] {
                assert!(
                    message.contains(instruction),
                    "missing recovery instruction for {case}"
                );
            }
            assert!(!message.contains(value.trim_end()));
            assert!(!message.contains(&value[11..20]));
            let after = std::fs::symlink_metadata(&path).unwrap();
            assert_eq!(before.ino(), after.ino());
            assert_eq!(before.mode(), after.mode());
            if before.is_symlink() {
                assert_eq!(std::fs::read_link(&path).unwrap(), target);
            }
            if case == "dangling" {
                assert!(!target.exists());
            } else if !matches!(case, "directory" | "fifo") {
                assert!(std::fs::read(&path).unwrap() == value.as_bytes());
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_starts_share_one_complete_cookie() {
        let dir = scratch("concurrent");
        let start = std::sync::Barrier::new(2);
        let run = |entropy| {
            start.wait();
            start_cookie(&dir, || Ok([entropy; 32])).unwrap()
        };
        std::thread::scope(|scope| {
            let other = scope.spawn(|| run(0xab));
            let ours = run(0xcd);
            assert!(ours == other.join().unwrap());
            let on_disk = std::fs::read(dir.join(".cookie")).unwrap();
            assert!(on_disk == format!("__cookie__:{ours}").as_bytes());
        });
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_cookie_owned_by_another_uid_is_refused() {
        use std::os::unix::fs::MetadataExt;
        let dir = scratch("owner");
        let path = dir.join(".cookie");
        start_cookie(&dir, || Ok([0xab; 32])).unwrap();
        let before = std::fs::read(&path).unwrap();
        let uid = std::fs::metadata(&path).unwrap().uid();
        let Err(error) = read_cookie(&path, uid.wrapping_add(1)) else {
            panic!("accepted the wrong owner");
        };
        let message = format!("{error:#}");
        assert!(message.contains("owned by the service user") && message.contains("restart LND"));
        assert!(!message.contains(&"ab".repeat(32)));
        assert!(std::fs::read(&path).unwrap() == before);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_new_cookie_recovers_owner_write_permission_after_umask() {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let dir = scratch("umask");
        let path = dir.join(".cookie");
        // Simulate the mode left by exclusive creation under umask 0277.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(&path)
            .unwrap();
        let uid = file.metadata().unwrap().uid();
        write_new_cookie(file, uid, &"ab".repeat(32)).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
        assert!(start_cookie(&dir, || panic!("cookie was replaced")).unwrap() == "ab".repeat(32));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_recent_empty_cookie_can_finish_writing() {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let dir = scratch("slow-creator");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(".cookie"))
            .unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(400));
                write!(file, "__cookie__:{}", "ab".repeat(32)).unwrap();
            });
            assert!(
                start_cookie(&dir, || panic!("replaced an active writer")).unwrap()
                    == "ab".repeat(32)
            );
        });
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_changed_cookie_path_is_left_for_reuse() {
        let dir = scratch("changed-inode");
        let path = dir.join(".cookie");
        let checked = std::fs::File::create(&path).unwrap();
        let winner = dir.join("winner");
        let contents = format!("__cookie__:{}", "ab".repeat(32));
        std::fs::write(&winner, &contents).unwrap();
        std::fs::rename(winner, &path).unwrap();
        assert!(!remove_checked_cookie(&path, &checked.metadata().unwrap()).unwrap());
        assert!(std::fs::read(&path).unwrap() == contents.as_bytes());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn malformed_private_cookies_are_replaced_and_warn_once() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = scratch("partial");
        let path = dir.join(".cookie");
        let valid = format!("__cookie__:{}", "ab".repeat(32));
        let sink = log::LogSink::default();
        let _guard = sink.capture();
        for value in [
            vec![],
            valid.as_bytes()[..74].to_vec(),
            format!("{valid}\n").into_bytes(),
            valid.replace("ab", "AB").into_bytes(),
            valid.replace("__cookie__", "__wrong___").into_bytes(),
            vec![0xff; 512],
        ] {
            std::fs::write(&path, value).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let original = std::fs::File::open(&path).unwrap();
            assert!(start_cookie(&dir, || Ok([0xcd; 32])).unwrap() == "cd".repeat(32));
            let meta = std::fs::metadata(&path).unwrap();
            assert_ne!(meta.ino(), original.metadata().unwrap().ino());
            assert_eq!((meta.mode() & 0o7777, meta.nlink()), (0o600, 1));
            assert!(
                start_cookie(&dir, || panic!("regenerated a valid cookie")).unwrap()
                    == "cd".repeat(32)
            );
        }
        let logs = sink.text();
        assert_eq!(
            logs.lines()
                .filter(|l| l.contains("WARN")
                    && l.contains("RPC cookie was unreadable; wrote a new one (restart LND)"))
                .count(),
            6
        );
        assert!(!logs.contains(&"ab".repeat(31)) && !logs.contains(&"cd".repeat(32)));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn losing_exclusive_creation_reuses_the_winner() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("winner");
        let path = dir.join(".cookie");
        let winner = format!("__cookie__:{}", "ab".repeat(32));
        let pass = start_cookie(&dir, || {
            std::fs::write(&path, &winner)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            Ok([0xcd; 32])
        })
        .unwrap();
        assert!(pass == "ab".repeat(32));
        assert!(std::fs::read(&path).unwrap() == winner.as_bytes());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_new_cookie_with_the_wrong_owner_stays_empty() {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let dir = scratch("new-metadata");
        let path = dir.join(".cookie");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        let wrong_uid = file.metadata().unwrap().uid().wrapping_add(1);
        assert!(write_new_cookie(file, wrong_uid, &"cd".repeat(32)).is_err());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_state_file_is_private_and_replaced_in_one_step() {
        let dir = scratch("state");
        let tmp = dir.join(format!("{STATE_FILE}.{}.tmp", std::process::id()));
        std::fs::write(&tmp, "half-written").unwrap();
        let path = write_private(&dir, STATE_FILE, b"first").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert!(!tmp.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        write_private(&dir, STATE_FILE, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
