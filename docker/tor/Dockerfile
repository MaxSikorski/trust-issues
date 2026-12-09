# A minimal Tor client for Trust Issues, with optional onion service fragments.
#
# Tor package choice (2026-12-09): Debian trixie's own `tor`, pinned to the exact
# version, with trixie's OpenSSL 3.5. Bookworm's OpenSSL is 3.0, and Tor only
# offers the hybrid TLS group X25519MLKEM768 when it is built against OpenSSL
# 3.5 or newer (Tor 0.4.8.17 and later). With trixie, this client offers that
# group to its guard. What it protects: only the TLS link from this client to
# its guard, and only when that guard also supports the group (it falls back to
# classical P-256/X25519 otherwise). What stays classical: the circuit
# handshakes (ntor), relay identity keys (Ed25519, RSA) and onion service keys.
# Checked 2026-12-09: trixie and trixie-security carry tor 0.4.9.15-0+deb13u1
# and libssl3t64 3.5.10-1~deb13u1 at the snapshot below. Debian's archive means
# one signing key (Debian's, already in the base image) and no extra key to pin.
# If a version is superseded, apt can no longer fetch it and the build fails
# loudly; bump the pins, the snapshot timestamp and the base digest together.

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

LABEL org.opencontainers.image.title="Trust Issues: Tor client" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/MaxSikorski/trust-issues"

# Debian packages come from a dated snapshot, not the live archive, so a
# rebuild gets the same bytes. To bump: change SNAPSHOT (a timestamp from
# https://snapshot.debian.org/archive/debian/) and the base image digest
# together, and re-check the pinned versions still exist at that timestamp.
ARG SNAPSHOT=20261207T230214Z
RUN rm -f /etc/apt/sources.list.d/debian.sources \
 && printf '%s\n' \
    "deb http://snapshot.debian.org/archive/debian/${SNAPSHOT}/ trixie main" \
    "deb http://snapshot.debian.org/archive/debian/${SNAPSHOT}/ trixie-updates main" \
    "deb http://snapshot.debian.org/archive/debian-security/${SNAPSHOT}/ trixie-security main" \
    > /etc/apt/sources.list \
 && echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99snapshot

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
    tor=0.4.9.15-0+deb13u1 libssl3t64=3.5.10-1~deb13u1 \
 && dpkg-query -W -f='${Version}\n' libssl3t64 | grep -qE '^3\.([5-9]|[1-9][0-9]+)\.' \
 && rm -rf /var/lib/apt/lists/*
# Existing Tor data folders are owned by debian-tor as 100:101 (the wallet setup
# in examples/compose.override.example.yaml chowns to that). Bookworm's and trixie's
# packages both create it so; fail the build if a later package ever doesn't,
# instead of leaving a Linux install unable to read its onion keys.
RUN [ "$(id -u debian-tor):$(id -g debian-tor)" = "100:101" ]

COPY torrc /etc/tor/torrc
COPY healthcheck.sh /usr/local/bin/healthcheck.sh

# The package creates the unprivileged user debian-tor.
RUN install -d -m 0755 /etc/tor/torrc.d \
 && install -d -o debian-tor -g debian-tor -m 0700 /var/lib/tor
USER debian-tor
VOLUME /var/lib/tor
EXPOSE 9050

# Healthy only if Tor really answers a SOCKS5 greeting right now AND its own
# log (cleared at start, below) says it bootstrapped. See healthcheck.sh.
HEALTHCHECK --interval=15s --timeout=8s --start-period=120s --retries=5 \
  CMD ["bash", "/usr/local/bin/healthcheck.sh"]

# The log is removed first so an old "Bootstrapped 100%" cannot fake a healthy start.
ENTRYPOINT ["sh", "-c", "rm -f /var/lib/tor/notice.log; exec tor -f /etc/tor/torrc"]
