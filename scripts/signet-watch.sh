#!/usr/bin/env bash
# Record a signet run of Trust Issues next to your own Bitcoin Core signet node,
# then compare the two. Read-only: it starts nothing and changes nothing.
#
#   scripts/signet-watch.sh record  --out DIR [--hours 24] <the two nodes>
#   scripts/signet-watch.sh compare --out DIR <the two nodes>
#   scripts/signet-watch.sh --self-test
#
# The two nodes:
#   --trust-issues HOST:PORT --trust-issues-login FILE
#   --core HOST:PORT --core-login FILE
# HOST is localhost or an IP address on your own network, not a name.
# FILE holds user:password on one line; the node's own .cookie file is one.
#
# `record` samples both every 10 seconds, then compares every block and writes
# the report. Ctrl-C ends the recording early and still does that; a second one
# ends the comparison. Run it in tmux: closing its window stops it. Whatever
# stops it, `compare` makes the report from the samples it wrote. It can be run
# again; earlier reports are kept as report-1.txt and so on.
#
# DIR must be new and outside any git repository. It gets start.json,
# samples.jsonl, blocks.jsonl and report.txt. No login is ever written there or
# printed. /status names your pending transactions, so read the files before
# you share them. The report doesn't check gettxout.
#
# Exit code: 0 every check passed, 1 one failed, 2 it couldn't run, 3 you need
# to look: a block that wasn't compared, or a fork only Trust Issues showed.
set +x
set -euo pipefail
if [[ $# == 0 || $1 == -h || $1 == --help ]]; then
    sed -n '2,/^set +x/p' "$0" | sed '$d; s/^# \{0,1\}//'
    exit 2
fi
# uv only finds Python. Left in between, it passes on a second Ctrl-C of its own.
python=$(uv run --no-project python -I -c 'import sys; print(sys.executable)')
exec "$python" -I - "$@" <<'PY'
import argparse
import base64
import contextlib
import hashlib
import http.client
import http.server
import io
import ipaddress
import json
import math
import os
import re
import resource
import socket
import statistics
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

EVERY_SECS = 10
SAMPLE_TIMEOUT = 8
# Trust Issues may have to fetch an older block or its hash over Tor first.
BLOCK_TIMEOUT = 180
# At the end, blocks that don't match yet are asked for again every 30 seconds
# until 15 minutes bring no progress: time for the slower node to catch up.
SETTLE_SECS, PATIENCE_SECS = 30, 15 * 60
# After this many unanswered requests in a row the node gets a rest.
UNANSWERED = 3
MAX_ANSWER = 1 << 20
# A 4 MB block is 8 MB of hex.
MAX_BLOCK_ANSWER = 16 << 20
# Far more than a run can see. Beyond it, a sampled height is nonsense.
MAX_BLOCKS = 10_000
READ_ONLY = {"getblockchaininfo", "getnetworkinfo", "getblockhash", "getblock"}
OUT_OF_RANGE = -8
STALE_SECS = 3 * 3600
SAMPLES_WANTED = 0.99
DIFFER = "blocks differ or are missing"
NAMES = {"trust_issues": "Trust Issues", "core": "Bitcoin Core"}


class Trouble(Exception):
    """Something went wrong, in words that are safe to print and save."""


class NoAnswer(Trouble):
    pass


class Refused(Trouble):
    """The node answered with an RPC error."""

    def __init__(self, code, message):
        super().__init__(f"error {clean(code)}: {clean(message)}")
        self.code = code


class Stop(Exception):
    """Not a run we can or should record."""


class Clock:
    """UTC for the labels. The schedule uses steady time, which nobody can set
    and which keeps counting while the machine sleeps."""

    now = staticmethod(time.time)
    sleep = staticmethod(time.sleep)

    @staticmethod
    def steady():
        return time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC))


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def clean(text):
    """A node's words, unable to move the cursor or start a line of their own."""
    return "".join(c if c.isprintable() else "?" for c in str(text)[:200])


def say(text):
    try:
        print(text, flush=True)
    except OSError:
        # Ctrl-C also ends a `| tee`. The files matter more than the screen.
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)


def want(answer, name, kind):
    value = answer.get(name) if isinstance(answer, dict) else None
    if type(value) is not kind:
        raise Trouble(f"an answer without a usable {name}")
    return value


class Node:
    sample_timeout = SAMPLE_TIMEOUT

    def __init__(self, key, address, login_file):
        self.name = NAMES[key]
        self.login_file = login_file
        host, _, port = address.rpartition(":")
        self.host = "127.0.0.1" if host == "localhost" else host.strip("[]")
        try:
            self.port = int(port)
            ip = ipaddress.ip_address(self.host)
        except ValueError:
            raise Stop(f"{self.name}: the address must look like 127.0.0.1:38332") from None
        # The login travels in plain HTTP.
        if not (ip.is_loopback or ip.is_private) or ip.is_unspecified:
            raise Stop(f"{self.name}: only this machine or your own network, not {self.host}")

    def ask(self, method, path, body=None, timeout=None, most=MAX_ANSWER):
        timeout = timeout or self.sample_timeout
        # Read every time: a restarted Bitcoin Core writes a new cookie.
        try:
            login = Path(self.login_file).read_bytes().strip()
        except OSError as e:
            raise Trouble(f"can't read the login file ({type(e).__name__})") from None
        password = login.partition(b":")[2]
        if not password:
            raise Trouble("the login file isn't user:password")
        encoded = base64.b64encode(login)
        connection = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        # That timeout is for each read; this one is for the whole answer.
        out_of_time = threading.Event()
        deadline = None
        try:
            connection.connect()
            deadline = threading.Timer(timeout, hang_up, [connection.sock, out_of_time])
            deadline.daemon = True
            deadline.start()
            connection.request(method, path, body, {"Authorization": "Basic " + encoded.decode()})
            answer = connection.getresponse()
            data = answer.read(most + 1)
        except (OSError, http.client.HTTPException) as e:
            raise NoAnswer(f"no answer ({type(e).__name__})") from None
        finally:
            if deadline:
                deadline.cancel()
            connection.close()
        if out_of_time.is_set():
            raise NoAnswer(f"no whole answer in {timeout:g} s")
        if answer.status == 401:
            raise Trouble("login refused")
        if len(data) > most:
            raise Trouble("an answer that is far too big")
        # A very short password on its own turns up in honest answers too.
        if login in data or encoded in data or len(password) >= 8 and password in data:
            raise Trouble("an answer that repeats the login")
        try:
            parsed = json.loads(data)
        except (ValueError, RecursionError):
            parsed = None
        if not isinstance(parsed, dict):
            raise Trouble(f"an unreadable answer (HTTP {answer.status})")
        return answer.status, parsed

    def rpc(self, method, *params, timeout=None, most=MAX_ANSWER):
        assert method in READ_ONLY, method
        body = json.dumps({"id": 1, "method": method, "params": params})
        status, answer = self.ask("POST", "/", body, timeout, most)
        error = answer.get("error")
        if isinstance(error, dict):
            raise Refused(error.get("code"), error.get("message"))
        if status != 200 or answer.get("result") is None:
            raise Trouble(f"no result (HTTP {status})")
        return answer["result"]


def hang_up(sock, out_of_time):
    out_of_time.set()
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)


def signet_only(node, network):
    if network != "signet":
        raise Stop(f"{node.name} is on {clean(network)}, not signet. Nothing more was asked of it.")


def tip_of(answer, height, digest):
    tip = {"height": want(answer, height, int), "hash": want(answer, digest, str)}
    if tip["height"] < 0 or not re.fullmatch("[0-9a-f]{64}", tip["hash"]):
        raise Trouble("an answer without a usable tip")
    return tip


def sample_trust_issues(node):
    code, status = node.ask("GET", "/status")
    if code != 200:
        raise Trouble(f"no /status (HTTP {code})")
    signet_only(node, want(status, "network", str))
    # Everything the report reads later has to be there now.
    want(status, "synced", bool)
    want(status.get("tip"), "age_secs", int)
    for source in want(status, "sources", list):
        want(source, "name", str)
        want(source, "healthy", bool)
    tip = tip_of(status["tip"], "height", "hash")
    return (tip if want(status, "ready", bool) else {"gap": "still starting"}), status


def sample_core(node):
    info = node.rpc("getblockchaininfo")
    signet_only(node, want(info, "chain", str))
    if want(info, "initialblockdownload", bool):
        return {"gap": "still catching up"}, None
    return tip_of(info, "blocks", "bestblockhash"), None


SAMPLERS = {"trust_issues": sample_trust_issues, "core": sample_core}


def attempt(key, node):
    try:
        return SAMPLERS[key](node)
    except Trouble as e:
        return {"gap": str(e)}, None


def identify(nodes, clock, patience):
    """Both must say signet before either is asked anything else."""

    def answered(node, question):
        since = clock.steady()
        while True:
            try:
                return question(node)
            except Trouble as e:
                if clock.steady() - since >= patience:
                    raise Stop(f"{node.name} didn't say what it is: {e}") from None
            clock.sleep(SETTLE_SECS)

    tips = {key: answered(node, SAMPLERS[key])[0] for key, node in nodes.items()}
    versions = {key: clean(answered(node, lambda n: want(n.rpc("getnetworkinfo"), "subversion", str)))
                for key, node in nodes.items()}
    if "trust-issues" in versions["core"]:
        raise Stop("--core points at a Trust Issues, so there would be nothing to compare with")
    return tips, versions


def record(out, nodes, slots, clock):
    tips, versions = identify(nodes, clock, patience=0)
    for key, tip in tips.items():
        if "gap" in tip:
            raise Stop(f"{NAMES[key]} isn't ready to record: {tip['gap']}")
    if any((parent / ".git").exists() for parent in out.resolve().parents):
        raise Stop(f"{out} is inside a git repository; choose a folder outside it")
    try:
        out.mkdir(mode=0o700, parents=True)
    except FileExistsError:
        raise Stop(f"{out} is already there; choose a new folder") from None
    start = clock.now()
    about = {"started": utc(start), "start": start, "every_secs": EVERY_SECS, "slots": slots, "versions": versions}
    (out / "start.json").write_text(json.dumps(about, indent=1) + "\n")
    say(f"recording {slots} samples into {out}, from {utc(start)}. Ctrl-C ends it early.")
    with open(out / "samples.jsonl", "ab", buffering=0) as samples:
        torn = False

        def write(line):
            # A full disk costs the samples it hits, not the rest of the run.
            nonlocal torn
            data = b"\n" * torn + json.dumps(line).encode() + b"\n"
            was_torn = torn
            try:
                torn = samples.write(data) != len(data)
            except OSError:
                torn = True
            if torn and not was_torn:
                say(f"{utc(clock.now())}: couldn't save a sample. Is the disk full? Still trying.")

        slot, began = 0, clock.steady()
        try:
            for slot in sample_every_slot(write, nodes, slots, clock, began):
                pass
        except KeyboardInterrupt:
            if not slot:
                raise
            # By the clock: the machine may have slept since the last sample.
            write({"stopped_at": max(slot, min(slots, int((clock.steady() - began) // EVERY_SECS)))})
            say("\nstopped early")


def sample_every_slot(write, nodes, slots, clock, start):
    """Write one line per slot, and yield how many slots are written."""
    late = {"gap": "the recorder was asleep or late"}
    with ThreadPoolExecutor(2) as pool:
        slot = 0
        while slot < slots:
            wait = start + slot * EVERY_SECS - clock.steady()
            if wait > 0:
                # Short sleeps, so a machine that slept is noticed at once.
                clock.sleep(min(wait, 1))
                continue
            due = min(int((clock.steady() - start) // EVERY_SECS), slots)
            for missed in range(slot, due):
                write({"slot": missed, "utc": None, "trust_issues": late, "core": late, "status": None})
            if due == slots:
                break
            at = utc(clock.now())
            asked = {key: pool.submit(attempt, key, node) for key, node in nodes.items()}
            (ours, status), (core, _) = (asked[key].result() for key in ("trust_issues", "core"))
            if clock.steady() > start + (due + 1) * EVERY_SECS:
                # The machine slept while we waited: these are later tips.
                ours, core, status = late, late, None
            write({"slot": due, "utc": at, "trust_issues": ours, "core": core, "status": status})
            slot = due + 1
            yield slot


def read_samples(out):
    try:
        about = json.loads((out / "start.json").read_text())
        lines = (out / "samples.jsonl").read_text().splitlines()
    except (OSError, ValueError):
        raise Stop(f"no recorded run in {out}") from None
    seen = {}
    for line in lines:
        # A line cut short by a crash is a gap like any other.
        with contextlib.suppress(ValueError):
            sample = json.loads(line)
            if "stopped_at" in sample:
                about |= {"planned": about["slots"], "slots": sample["stopped_at"]}
            else:
                seen[sample["slot"]] = sample
    return about, {slot: seen[slot] for slot in sorted(seen) if slot < about["slots"]}


def find_gaps(about, seen):
    """Every planned slot without both tips, with the reason."""
    gaps = {}
    for slot in range(about["slots"]):
        sample = seen.get(slot)
        if sample is None:
            gaps[slot] = "nothing was recorded"
            continue
        reasons = [f"{name}: {sample[key]['gap']}" for key, name in NAMES.items() if "gap" in sample[key]]
        if reasons:
            gaps[slot] = "; ".join(reasons)
    return gaps


def gap_lines(about, gaps):
    runs = []
    for slot, why in sorted(gaps.items()):
        if runs and runs[-1][1] == slot - 1 and runs[-1][2] == why:
            runs[-1][1] = slot
        else:
            runs.append([slot, slot, why])
    for first, last, why in runs:
        since, until = (utc(about["start"] + slot * about["every_secs"]) for slot in (first, last))
        yield f"  GAP {since} to {until}, {last - first + 1} samples. {why}"


def clock_change(about, seen):
    """How far the machine's own clock strayed from the schedule, in seconds."""
    read = lambda at: datetime.strptime(at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    strays = [abs(read(s["utc"]) - about["start"] - slot * about["every_secs"]) for slot, s in seen.items() if s["utc"]]
    return max(strays, default=0)


def tip_delays(about, seen):
    """Seconds from Bitcoin Core's sample with a new height to ours.

    Also how many heights we hadn't shown by the last sample, whose delay is the
    wait until then, and how many arrived at an unknown time and are left out.
    """
    arrived = {key: {} for key in NAMES}
    tops = {}
    for key, heights in arrived.items():
        top, blind = None, True
        for slot in range(about["slots"]):
            tip = seen.get(slot, {}).get(key, {})
            if "height" not in tip:
                blind = True
                continue
            for height in range(top + 1, tip["height"] + 1) if top is not None else ():
                heights[height] = None if blind else slot
            top, blind = max(top or 0, tip["height"]), False
        tops[key] = top
    delays, waiting, unknown = [], 0, 0
    for height, slot in arrived["core"].items():
        never = height > tops["trust_issues"]
        ours = about["slots"] - 1 if never else arrived["trust_issues"].get(height)
        if None in (slot, ours):
            unknown += 1
        else:
            delays.append((ours - slot) * about["every_secs"])
            waiting += never
    return sorted(delays), waiting, unknown


def status_lines(about, seen):
    """What /status said over the run."""
    delays, waiting, unknown = tip_delays(about, seen)
    if delays:
        yield (f"Tip delay behind Bitcoin Core, {len(delays)} blocks, to the nearest {about['every_secs']} s: "
               f"median {statistics.median(delays):g} s, 95th percentile "
               f"{delays[math.ceil(len(delays) * 0.95) - 1]} s, worst {delays[-1]} s")
    else:
        yield "Tip delay: no new block was seen arriving"
    if waiting:
        yield f"  {waiting} of them weren't shown by Trust Issues by the last sample; counted up to then"
    if unknown:
        yield f"  {unknown} more left out: they arrived during a gap or before the first sample"
    statuses = [s["status"] for s in seen.values() if s["status"]]
    share = lambda n: f"{100 * n / len(statuses):.1f}%"
    yield f"Of {len(statuses)} /status answers: synced in {share(sum(s['synced'] for s in statuses))}"
    healthy = {}
    for source in (source for status in statuses for source in status["sources"]):
        healthy[source["name"]] = healthy.get(source["name"], 0) + source["healthy"]
    yield from (f"  {clean(name)} healthy in {share(n)}" for name, n in healthy.items())


def stale_syncs(about, seen):
    """Samples that said synced with no block for 3 hours, by its clock or ours."""
    stale, tip, since = 0, None, 0
    for slot, status in ((slot, s["status"]) for slot, s in seen.items() if s["status"]):
        if not status["ready"]:
            # Still starting: its tip is a placeholder.
            continue
        if status["tip"]["hash"] != tip:
            tip, since = status["tip"]["hash"], slot
        waited = max(status["tip"]["age_secs"], (slot - since) * about["every_secs"])
        stale += status["synced"] and waited >= STALE_SECS
    return stale


def block_hash(node, height):
    """The hash, or None when the node says it has no such block."""
    try:
        digest = node.rpc("getblockhash", height, timeout=BLOCK_TIMEOUT)
    except Refused as e:
        if e.code == OUT_OF_RANGE:
            return None
        raise
    if not re.fullmatch("[0-9a-f]{64}", str(digest)):
        raise Trouble("a block hash that isn't one")
    return digest


def checksum(node, digest):
    raw = node.rpc("getblock", digest, 0, timeout=BLOCK_TIMEOUT, most=MAX_BLOCK_ANSWER)
    try:
        return hashlib.sha256(bytes.fromhex(raw)).hexdigest()
    except (TypeError, ValueError):
        raise Trouble("a block that isn't hex") from None


def compare_block(nodes, height):
    """What both nodes say about one height, and whether one didn't answer."""
    row = {"height": height, "result": "not compared"}
    try:
        for key, node in nodes.items():
            row[key] = block_hash(node, height)
        if None in (row["trust_issues"], row["core"]):
            row["result"] = "missing"
        elif row["trust_issues"] != row["core"]:
            row["result"] = "different hash"
        else:
            for key, node in nodes.items():
                row[f"{key}_sha256"] = checksum(node, row[key])
            same = row["trust_issues_sha256"] == row["core_sha256"]
            row["result"] = "same" if same else "different bytes"
    except Trouble as e:
        row["why"] = f"{node.name}: {e}"
        return row, isinstance(e, NoAnswer)
    return row, False


def replaced(nodes, rows):
    """Heights both nodes agreed on that a reorg has replaced since, from the top."""
    heights = []
    for height in sorted((h for h, row in rows.items() if row["result"] == "same"), reverse=True):
        try:
            if all(block_hash(node, height) == rows[height]["core"] for node in nodes.values()):
                break
        except Trouble:
            return heights + [height]
        heights.append(height)
    return heights


def compare_blocks(nodes, first, last, clock):
    """One row per height. A missing block or another hash gets time to settle.

    Other bytes under the same hash don't: no reorg explains those.
    """
    rows = {h: {"height": h, "result": "not compared", "why": "not reached"} for h in range(first, last + 1)}
    todo, done, rounds = list(rows), 0, 0
    progress = clock.steady()
    patient = lambda: clock.steady() - progress < PATIENCE_SECS
    try:
        while todo and patient():
            if rounds:
                clock.sleep(SETTLE_SECS)
            rounds += 1
            unsettled, unanswered = [], 0
            for place, height in enumerate(todo, 1):
                row, silent = compare_block(nodes, height)
                before, rows[height] = rows[height], row
                row["tries"] = before.get("tries", 0) + 1
                if "first_hashes" in before or before["result"] == "different hash":
                    row["first_hashes"] = before.get("first_hashes") or [before["trust_issues"], before["core"]]
                if row["result"] in ("same", "different bytes"):
                    done, progress = done + 1, clock.steady()
                    if done % 20 == 0:
                        say(f"  {done} of {len(rows)}")
                else:
                    unsettled.append(height)
                unanswered = unanswered + 1 if silent else 0
                if unanswered == UNANSWERED or not patient():
                    # The rest goes first next time.
                    unsettled = todo[place:] + unsettled
                    break
            giving_up = unanswered == UNANSWERED or not patient()
            todo = unsettled if giving_up else unsettled + replaced(nodes, rows)
    except KeyboardInterrupt:
        say("\nstopped comparing")
    return list(rows.values())


def fork_lines(tips, rows):
    """Sampled tips that didn't stay on the chain both nodes ended on."""
    final = {row["height"]: row["core"] for row in rows if row["result"] == "same"}
    shown = {key: {(t["height"], t["hash"]) for t in side} for key, side in tips.items()}
    left = {key: {tip for tip in side if final.get(tip[0], tip[1]) != tip[1]} for key, side in shown.items()}
    lines = [f"  FORK {height}: {NAMES[key]} once showed {digest}, "
             + ("and so did the other node" if (height, digest) in left["trust_issues"] & left["core"] else "the other node never did")
             for key, side in left.items() for height, digest in sorted(side)]
    return lines, left["trust_issues"] - left["core"]


def keep_earlier(out):
    """Number the last report, so that comparing again can't hide what it said."""
    number = len(list(out.glob("report-*.txt"))) + 1
    for name in ("blocks.jsonl", "report.txt"):
        if (out / name).exists():
            stem, _, kind = name.partition(".")
            (out / name).rename(out / f"{stem}-{number}.{kind}")
    reports = sorted(out.glob("report-*.txt"), key=lambda p: int(p.stem.partition("-")[2]))
    results = lambda text: next((l[8:] for l in text.splitlines() if l.startswith("Result: ")), "cut short")
    return [(p.name, results(p.read_text())) for p in reports]


def compare(out, nodes, clock):
    about, seen = read_samples(out)
    _, versions = identify(nodes, clock, PATIENCE_SECS)
    gaps = find_gaps(about, seen)
    tips = {key: [s[key] for s in seen.values() if "gap" not in s[key]] for key in nodes}
    if not all(tips.values()):
        raise Stop("one of the nodes never gave a tip, so there is nothing to compare")
    heights = [tip["height"] for side in tips.values() for tip in side]
    first, last = min(heights), max(heights)
    if last - first > MAX_BLOCKS:
        raise Stop(f"the samples go from block {first} to {last}, which no run can do; look for the wrong one")
    say(f"comparing blocks {first} to {last}. Ctrl-C ends it early.")
    rows = compare_blocks(nodes, first, last, clock)

    count = {r: sum(row["result"] == r for row in rows) for r in
             ("same", "missing", "different hash", "different bytes", "not compared")}
    complete = 1 - len(gaps) / about["slots"]
    stale = stale_syncs(about, seen)
    strayed = clock_change(about, seen)
    forks, ours_alone = fork_lines(tips, rows)
    lines = [f"Trust Issues signet run, started {about['started']}"]
    for key, version in versions.items():
        then = about["versions"][key]
        lines.append(f"{NAMES[key]}: {version}" + (f", but {then} when the run started" if then != version else ""))
    part = ""
    if "planned" in about:
        lines.append(f"Stopped early with Ctrl-C; {about['planned']} samples were planned")
        part = f" (stopped early, after {about['slots'] * EVERY_SECS / 3600:.1f} of {about['planned'] * EVERY_SECS / 3600:.1f} hours)"
    before = keep_earlier(out)
    lines += [f"Compared before, {name}: {result}" for name, result in before]
    lines += [
        "",
        f"Samples: {about['slots']} due, {about['slots'] - len(gaps)} complete ({100 * complete:.2f}%), {len(gaps)} with a gap",
        *gap_lines(about, gaps),
        *([f"  CLOCK changed by up to {strayed:.0f} s; the times above follow the start"] if strayed > 2 * EVERY_SECS else []),
        *status_lines(about, seen),
        f"Synced with no block for 3 hours or more: {f'{stale} samples' if stale else 'never'}",
        f"Blocks {first} to {last}: {len(rows)} heights, {count['same']} with the same hash and the same raw bytes",
    ]
    for row in rows:
        height, result = row["height"], row["result"]
        if result == "missing":
            absent = [name for key, name in NAMES.items() if row[key] is None]
            lines.append(f"  MISSING {height}: not in {' or '.join(absent)}")
        elif result == "different hash":
            lines.append(f"  DIFFERENT HASH {height}: Trust Issues {row['trust_issues']}, Bitcoin Core {row['core']}")
        elif result == "different bytes":
            lines.append(f"  DIFFERENT BYTES {height}: same hash {row['core']}, different checksum")
        elif result == "not compared":
            lines.append(f"  NOT COMPARED {height}: {row['why']}")
        elif "first_hashes" in row:
            ours, core = row["first_hashes"]
            lines.append(f"  SETTLED {height} on try {row['tries']}: at first Trust Issues had {ours}, Bitcoin Core {core}")
    lines += forks
    failed = [
        *([DIFFER] if len(rows) > count["same"] + count["not compared"] else []),
        *(["fewer than 99% of the samples"] if complete < SAMPLES_WANTED else []),
        *(["synced with no block for 3 hours"] if stale else []),
    ]
    look = [
        *(["some blocks weren't compared; run compare again"] if count["not compared"] else []),
        *(["Trust Issues showed a block that Bitcoin Core never did"] if ours_alone else []),
        *(["an earlier comparison found blocks that differ"] if any(DIFFER in result for _, result in before) else []),
    ]
    code, verdict = 0, "PASS: every block matches, enough samples, never synced on an old block"
    if look:
        code, verdict = 3, "LOOK: " + "; ".join(look)
    if failed:
        code, verdict = 1, "FAIL: " + "; ".join(failed + look)
    lines += ["", f"Result: {verdict}{part}",
              "No pass mark, so read them yourself: tip delay, time synced, explorer health.",
              "Not checked here: gettxout."]
    text = "\n".join(lines) + "\n"
    say(text)
    (out / "blocks.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    (out / "report.txt").write_text(text)
    return code


# ---- self-test: made-up answers from two local servers and a hand-set clock ----

PASSWORD = "made-up-password-for-the-self-test"
LOGIN = f"__cookie__:{PASSWORD}".encode()


class FakeClock:
    def __init__(self):
        self.start = self.t = 1_800_000_000.0
        self.set_by = 0
        self.ctrl_c_slot = None
        self.asleep = 0

    def now(self):
        return self.t + self.set_by

    def steady(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds
        if self.slot() == self.ctrl_c_slot:
            self.ctrl_c_slot = None
            self.t += self.asleep
            raise KeyboardInterrupt

    def slot(self):
        return int((self.t - self.start) // EVERY_SECS)


class FakeNode(http.server.ThreadingHTTPServer):
    """Blocks 100 to 104, a new one every 30 seconds, `lag` seconds late."""

    def __init__(self, clock, version, lag=0):
        super().__init__(("127.0.0.1", 0), FakeAnswers)
        self.clock, self.version, self.lag, self.network = clock, version, lag, "signet"
        self.wrong_hash = self.missing = self.wrong_bytes = self.broken_block = None
        self.wrong_bytes_left = self.broken_left = 99
        self.low_slots = range(0)
        self.fork_slots = range(0)
        self.age = 1
        # What to do once at a slot, and raw answers to give in turn from then.
        self.at, self.raw = {}, []
        # Methods it hangs up on.
        self.silent = set()
        self.asked = []
        threading.Thread(target=self.serve_forever, args=(0.01,), daemon=True).start()

    def tip(self):
        if self.clock.slot() in self.low_slots:
            return 98
        return min(100 + max(0, int((self.clock.t - self.clock.start - self.lag) // 30)), 104)

    def digest(self, height):
        wrong = height == self.wrong_hash or height == 104 and self.clock.slot() in self.fork_slots
        return hashlib.sha256(f"{height} wrong".encode() if wrong else str(height).encode()).hexdigest()

    def answer(self, method, params):
        if method == "/status":
            return {"network": self.network, "ready": True, "synced": True, "alarms": [],
                    "tip": {"height": self.tip(), "hash": self.digest(self.tip()), "age_secs": self.age},
                    "sources": [{"name": "one", "healthy": True}, {"name": "two", "healthy": False}]}
        if method == "getblockchaininfo":
            return {"chain": self.network, "blocks": self.tip(), "bestblockhash": self.digest(self.tip()),
                    "initialblockdownload": False}
        if method == "getnetworkinfo":
            return {"subversion": self.version}
        if method == "getblockhash":
            return None if params[0] > self.tip() or params[0] == self.missing else self.digest(params[0])
        height = next(h for h in range(98, 105) if self.digest(h) == params[0])
        wrong = height == self.wrong_bytes and self.wrong_bytes_left > 0
        self.wrong_bytes_left -= wrong
        return f"{height:08x}" + ("00" if wrong else "01")


class FakeAnswers(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, code, body):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def drip(self):
        """An answer that never ends, one byte at a time."""
        self.send_response(200)
        self.end_headers()
        with contextlib.suppress(OSError):
            for _ in range(200):
                self.wfile.write(b" ")
                time.sleep(0.02)

    def handle_one(self, method, params):
        node = self.server
        node.asked.append(method)
        if self.headers.get("Authorization") != "Basic " + base64.b64encode(LOGIN).decode():
            return self.reply(401, {})
        if method in ("/status", "getblockchaininfo"):
            node.at.pop(node.clock.slot(), lambda: None)()
            if node.raw:
                raw = node.raw.pop(0)
                return self.drip() if raw == "drip" else self.reply(200, raw)
        if method in node.silent:
            self.close_connection = True
            return None
        if method == "getblock" and params[0] == node.digest(node.broken_block or -1) and node.broken_left > 0:
            node.broken_left -= 1
            return self.reply(500, {"result": None, "error": {"code": -1, "message": "no source had it"}})
        result = node.answer(method, params)
        if method == "/status":
            return self.reply(200, result)
        if result is None:
            return self.reply(500, {"result": None, "error": {"code": -8, "message": "Block height out of range"}})
        return self.reply(200, {"result": result, "error": None})

    def do_GET(self):
        self.handle_one(self.path, [])

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.handle_one(body["method"], body["params"])


def self_test():
    ran = []

    def run(name, change=None, login=LOGIN, core_version="/Satoshi:28.0.0/", inside=None, then=None):
        """One 120-sample run. `change` comes before it, `then` before the comparison.

        Returns the exit code, everything it said, its files, and both servers.
        """
        clock = FakeClock()
        ours = FakeNode(clock, "/Satoshi:28.0.0/trust-issues:0.1.0/", lag=25)
        core = FakeNode(clock, core_version)
        if change:
            change(ours, core)
        said = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            cookie, out = Path(tmp, "cookie"), inside or Path(tmp, "run")
            cookie.write_bytes(login + b"\n")
            nodes = {"trust_issues": Node("trust_issues", f"127.0.0.1:{ours.server_port}", cookie),
                     "core": Node("core", f"127.0.0.1:{core.server_port}", cookie)}
            for node in nodes.values():
                node.sample_timeout = 1
            try:
                record(out, nodes, 120, clock)
                if then:
                    ours.asked, core.asked = [], []
                    then(ours, core, nodes)
                code = compare(out, nodes, clock)
            except Stop as e:
                code = 2
                print(e)
            files = {p.name: p.read_text() for p in out.iterdir()} if out.exists() else {}
            if files:
                modes = {p.stat().st_mode & 0o777 for p in out.iterdir()}
                assert (out.stat().st_mode & 0o777, modes) == (0o700, {0o600}), f"{name}: others can read the files"
        for server in (ours, core):
            server.shutdown()
            server.server_close()
        everything = said.getvalue() + "".join(files.values())
        for secret in (login.partition(b":")[2], base64.b64encode(login)):
            assert secret.decode() not in everything, f"{name}: the login leaked"
        # Spelled out here: the list in the program could be the mistake.
        assert set(ours.asked + core.asked) <= {
            "/status", "getblockchaininfo", "getnetworkinfo", "getblockhash", "getblock"}, f"{name}: asked for more"
        ran.append(name)
        return code, said.getvalue(), files, ours, core

    def samples(files):
        return [s for s in map(json.loads, files["samples.jsonl"].splitlines()) if "slot" in s]

    def flaws(text):
        marks = ("GAP", "CLOCK", "MISSING", "DIFFERENT", "NOT COMPARED", "SETTLED", "FORK")
        return [line.strip() for line in text.splitlines() if line.strip().startswith(marks)]

    def on(node_name, **settings):
        """A change that sets these on one of the two servers."""
        return lambda ours, core: [setattr({"ours": ours, "core": core}[node_name], k, v) for k, v in settings.items()]

    # The report as a whole.
    code, said, files, *_ = run("two honest nodes, one of them slower")
    assert code == 0 and flaws(said) == [] and "Result: PASS: every block matches" in said, said
    assert "Samples: 120 due, 120 complete (100.00%), 0 with a gap" in said, said
    assert "Blocks 100 to 104: 5 heights, 5 with the same hash" in said, said
    # Core has each block at 30, 60, 90 and 120 s, and ours 25 s later.
    assert "4 blocks, to the nearest 10 s: median 30 s, 95th percentile 30 s, worst 30 s\nOf 120" in said, said
    assert "synced in 100.0%\n  one healthy in 100.0%\n  two healthy in 0.0%\n" in said, said
    assert "3 hours or more: never" in said, said
    assert [s["slot"] for s in samples(files)] == list(range(120))
    assert all(s["status"]["alarms"] == [] for s in samples(files)), "the full /status is kept"
    assert files["report.txt"] in said

    # Blocks.
    code, said, *_ = run("one wrong hash", on("ours", wrong_hash=102))
    assert code == 1 and [f[:18] for f in flaws(said)] == ["DIFFERENT HASH 102"], said

    code, said, *_ = run("one missing block", on("ours", missing=103))
    assert code == 1 and flaws(said) == ["MISSING 103: not in Trust Issues"], said

    code, said, *_ = run("a block missing from Bitcoin Core", on("core", missing=101))
    assert code == 1 and flaws(said) == ["MISSING 101: not in Bitcoin Core"], said

    code, said, *_ = run("same hash, other bytes, only once", on("ours", wrong_bytes=101, wrong_bytes_left=1))
    assert code == 1 and [f[:19] for f in flaws(said)] == ["DIFFERENT BYTES 101"], said

    code, said, *_ = run("a block nobody can fetch", on("ours", broken_block=102))
    assert code == 3 and flaws(said) == ["NOT COMPARED 102: Trust Issues: error -1: no source had it"], said

    code, said, _, ours, _ = run("no more blocks from Trust Issues", then=lambda ours, core, _: ours.silent.add("getblock"))
    assert code == 3 and len(flaws(said)) == 5 and "NOT COMPARED 100: Trust Issues: no answer" in said, said
    assert 5 < ours.asked.count("getblock") < 120, "it gives up, but not at once"

    code, said, files, *_ = run("Ctrl-C while comparing", lambda ours, core: (
        setattr(ours, "broken_block", 102), setattr(ours.clock, "ctrl_c_slot", 125)))
    assert code == 3 and "stopped comparing" in said and len(flaws(said)) == 1 and "report.txt" in files, said

    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp, "run")
        code, said, files, *_ = run("compared again after a failure", on("ours", wrong_bytes=101, wrong_bytes_left=1),
                                    inside=out, then=lambda ours, core, nodes: compare(out, nodes, ours.clock))
    assert code == 3 and "Compared before, report-1.txt: FAIL: blocks differ" in files["report.txt"], said
    assert "DIFFERENT BYTES 101" in files["report-1.txt"] and "blocks-1.jsonl" in files, said

    # Forks.
    code, said, *_ = run("a fork only Trust Issues showed", on("ours", fork_slots=range(20, 60)))
    assert code == 3 and len(flaws(said)) == 1 and "the other node never did" in flaws(said)[0], said
    assert flaws(said)[0].startswith("FORK 104: Trust Issues once showed"), said

    code, said, *_ = run("a fork both nodes left", lambda ours, core: (
        setattr(ours, "fork_slots", range(20, 60)), setattr(core, "fork_slots", range(12, 50))))
    assert code == 0 and len(flaws(said)) == 2 and "never did" not in said, said

    code, said, *_ = run("a fork that settles late", on("ours", fork_slots=range(115, 124)))
    assert code == 3 and [f[:21] for f in flaws(said)] == ["SETTLED 104 on try 3:", "FORK 104: Trust Issue"], said

    code, said, files, *_ = run("a reorg while comparing", lambda ours, core: [
        (setattr(node, "fork_slots", range(119, 122)), setattr(node, "broken_block", 100), setattr(node, "broken_left", 1))
        for node in (ours, core)])
    rows = [json.loads(line) for line in files["blocks.jsonl"].splitlines()]
    assert rows[4]["core"] == hashlib.sha256(b"104").hexdigest(), "the block they left was kept"
    assert code == 0 and "5 with the same hash" in said and len(flaws(said)) == 2, said

    # Following the chain.
    code, said, *_ = run("Trust Issues back at an older block", on("ours", low_slots=range(20, 30)))
    assert code == 0 and "Blocks 98 to 104: 7 heights, 7 with the same hash" in said, said

    code, said, *_ = run("Trust Issues stuck until the end", on("ours", lag=1210))
    assert "4 blocks, to the nearest 10 s: median 1115 s, 95th percentile 1160 s, worst 1160 s\n  4 of them" in said, said
    assert code == 0 and "No pass mark, so read them yourself: tip delay" in said, said

    code, said, *_ = run("synced on an old block", on("ours", age=STALE_SECS))
    assert code == 1 and "3 hours or more: 120 samples" in said, said

    status = {"ready": True, "synced": True, "tip": {"hash": "a", "age_secs": 5}}
    still = {slot: {"status": status} for slot in range(1100)}
    still[500] = {"status": {"ready": False, "synced": False, "tip": {"hash": "genesis", "age_secs": 5}}}
    assert stale_syncs({"every_secs": 10}, still) == 1100 - 1080, "its own clock may be wrong"
    ran.append("synced on an old block, by a wrong clock")

    # Gaps.
    def one_gap(name, reason, raw):
        code, said, files, *_ = run(name, lambda ours, core: core.at.update({3: lambda: core.raw.append(raw)}))
        gap = samples(files)[3]
        assert set(gap["core"]) == {"gap"} and "height" in gap["trust_issues"], "a gap is never filled in"
        assert code == 0 and len(flaws(said)) == 1 and f"1 samples. Bitcoin Core: {reason}" in flaws(said)[0], said
        assert "119 complete (99.17%), 1 with a gap" in said, said
        # Core's block came in that gap, at a time nobody knows.
        assert "Tip delay behind Bitcoin Core, 3 blocks" in said and "\n  1 more left out" in said, said

    one_gap("an answer that never ends", "no whole answer in 1 s", "drip")
    one_gap("an answer of the wrong kind", "an answer without a usable chain", {"result": [1], "error": None})
    one_gap("an answer nested too deep", "an unreadable answer", b"[" * 200_000)
    one_gap("an answer far too big", "an answer that is far too big", b" " * (MAX_ANSWER + 1))
    one_gap("an answer that repeats the login", "an answer that repeats", {"error": {"code": -1, "message": PASSWORD}})
    one_gap("an answer that forges the report", "error -1: x??[2J?Result: PASS",
            {"error": {"code": -1, "message": "x\n\x1b[2J\ud800Result: PASS"}})

    bad = {"network": "signet", "ready": True, "synced": True, "tip": {"height": 1, "hash": "0" * 64, "age_secs": 1}}
    code, said, *_ = run("a /status without its explorers", lambda ours, core: ours.at.update({3: lambda: ours.raw.append(bad)}))
    assert code == 0 and "Trust Issues: an answer without a usable sources" in flaws(said)[0], said

    code, said, files, *_ = run("the machine slept", lambda ours, core: ours.at.update(
        {40: lambda: setattr(ours.clock, "t", ours.clock.t + 35)}))
    assert [s["slot"] for s in samples(files) if "gap" in s["core"]] == [40, 41, 42], said
    assert len(samples(files)) == 120 and "117 complete (97.50%), 3 with a gap" in said, said
    assert code == 1 and "FAIL: fewer than 99% of the samples" in said, said

    code, said, files, *_ = run("the clock was set back", lambda ours, core: ours.at.update(
        {50: lambda: setattr(ours.clock, "set_by", -300)}))
    assert code == 0 and len(samples(files)) == 120 and flaws(said)[0].startswith("CLOCK changed by up to 300 s"), said

    with tempfile.TemporaryDirectory() as tmp:
        out, limits = Path(tmp, "run"), resource.getrlimit(resource.RLIMIT_FSIZE)
        limit = lambda size: resource.setrlimit(resource.RLIMIT_FSIZE, (size, limits[1]))
        # Room for part of a line, then for nothing, then for everything.
        code, said, files, *_ = run("a full disk for a while", lambda ours, core: core.at.update({
            50: lambda: limit((out / "samples.jsonl").stat().st_size + 100), 53: lambda: limit(limits[0])}), inside=out)
    assert len(flaws(said)) == 1 and "3 samples. nothing was recorded" in flaws(said)[0], said
    assert said.count("couldn't save a sample") == 1 and "117 complete" in said, said

    assert abs(Clock.steady() - Clock.now()) > 86400, "the schedule must not follow the clock on the wall"

    # Ending.
    code, said, files, *_ = run("Ctrl-C", lambda ours, core: setattr(ours.clock, "ctrl_c_slot", 60))
    assert code == 0 and "Stopped early with Ctrl-C; 120 samples were planned" in said, said
    assert "Samples: 60 due, 60 complete" in said and len(samples(files)) == 60, said
    assert "never synced on an old block (stopped early, after 0.2 of 0.3 hours)" in said, said

    code, said, *_ = run("Ctrl-C right after a sleep", lambda ours, core: (
        setattr(ours.clock, "ctrl_c_slot", 60), setattr(ours.clock, "asleep", 300)))
    assert code == 1 and "Samples: 90 due, 60 complete" in said, said
    assert len(flaws(said)) == 1 and "30 samples. nothing was recorded" in flaws(said)[0], said

    about = {"start": 0, "slots": 4, "every_secs": 10}
    whole = {"trust_issues": {"height": 1}, "core": {"height": 1}}
    assert find_gaps(about, {0: whole, 1: whole}) == {2: "nothing was recorded", 3: "nothing was recorded"}
    ran.append("a recorder that died")

    # Which nodes it talks to.
    code, said, files, _, core = run("a mainnet Bitcoin Core", on("core", network="main"))
    assert code == 2 and "Bitcoin Core is on main, not signet" in said and not files, said
    assert core.asked == ["getblockchaininfo"], "a mainnet node gets one question"

    code, said, files, ours, core = run("a mainnet Trust Issues", on("ours", network="bitcoin"))
    assert code == 2 and "Trust Issues is on bitcoin, not signet" in said and not files, said
    assert ours.asked == ["/status"] and core.asked == [], "a mainnet node gets one question"

    code, said, _, ours, core = run("a node that turns mainnet", lambda ours, core: core.at.update(
        {7: lambda: setattr(core, "network", "main")}))
    assert code == 2 and "not signet" in said and core.asked.count("getblockchaininfo") == 9, said
    assert "getblockhash" not in core.asked + ours.asked, said

    starting = {"error": {"code": -28, "message": "Loading block index"}}
    code, said, _, _, core = run("a mainnet node, still starting, at compare", then=lambda ours, core, _: (
        core.raw.extend([starting, starting]), setattr(core, "network", "main")))
    assert code == 2 and core.asked == ["getblockchaininfo"] * 3, said

    code, said, *_ = run("no answer at compare", then=lambda ours, core, _: core.silent.add("getblockchaininfo"))
    assert code == 2 and "Bitcoin Core didn't say what it is: no answer" in said and "comparing" not in said, said

    itself = "/Satoshi:28.0.0/trust-issues:0.1.0/"
    code, said, files, *_ = run("Trust Issues compared with itself", core_version=itself)
    assert code == 2 and "nothing to compare with" in said and not files, said

    code, said, *_ = run("the same, only at compare", then=lambda ours, core, nodes: nodes.update(core=nodes["trust_issues"]))
    assert code == 2 and "nothing to compare with" in said and "comparing" not in said, said

    code, said, files, *_ = run("a wrong login", login=b"__cookie__:another-made-up-password")
    assert code == 2 and "login refused" in said and not files, said

    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "repo", ".git").mkdir(parents=True)
        Path(tmp, "repo", "sub").mkdir()
        Path(tmp, "link").symlink_to(Path(tmp, "repo", "sub"))
        for name in ("repo", "link"):
            code, said, files, *_ = run(f"a folder inside a repository, by its {name}", inside=Path(tmp, name, "a", "run"))
            assert code == 2 and "inside a git repository" in said and not files, said

    for address in ("8.8.8.8:38332", "example.com:38332", "127.0.0.1"):
        try:
            Node("core", address, "unused")
        except Stop:
            continue
        raise AssertionError(f"accepted {address}")
    ran.append("addresses off your own network")
    say(f"OK signet-watch self-test: {len(ran)} cases")
    for name in ran:
        say(f"  {name}")


def main():
    # Before any file is made: only you may read them.
    os.umask(0o077)
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    parser = argparse.ArgumentParser(prog="signet-watch.sh")
    parser.add_argument("what", choices=["record", "compare"])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--hours", type=float, default=24)
    for key in ("trust-issues", "core"):
        parser.add_argument(f"--{key}", metavar="HOST:PORT", required=True)
        parser.add_argument(f"--{key}-login", metavar="FILE", required=True)
    args = parser.parse_args()
    if not 0.01 <= args.hours <= 1000:
        parser.error("--hours must be between 0.01 and 1000")
    slots = round(args.hours * 3600 / EVERY_SECS)
    try:
        nodes = {"trust_issues": Node("trust_issues", args.trust_issues, args.trust_issues_login),
                 "core": Node("core", args.core, args.core_login)}
        if args.what == "record":
            record(args.out, nodes, slots, Clock)
        return compare(args.out, nodes, Clock)
    except Stop as e:
        print(f"signet-watch: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"signet-watch: {e}. Any samples are in {args.out}; run compare for the report.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print(f"\nsignet-watch: stopped. Any samples are in {args.out}; run compare for the report.", file=sys.stderr)
        return 130


sys.exit(main())
PY
