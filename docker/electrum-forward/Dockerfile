# A one-port TCP forwarder that puts Trust Issues' Electrum listener on the
# host's network without giving Trust Issues itself any route out.
#
# Trust Issues stays on the internal `backend` network only. This container
# sits on `backend` and on the publishing bridge, holds no secrets, and only
# relays TCP 50001 to 172.31.250.243:50001.
#
# The same pinning pattern as docker/tor/Dockerfile: the Debian base by digest,
# packages from a dated snapshot, socat at an exact version. Bump them together.
# (The Tor image moved to trixie on 2026-12-09 for OpenSSL 3.5; this one stays
# on bookworm.)

FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc

LABEL org.opencontainers.image.title="Trust Issues: Electrum port forwarder" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/MaxSikorski/trust-issues"

ARG SNAPSHOT=20261117T000000Z
RUN rm -f /etc/apt/sources.list.d/debian.sources \
 && printf '%s\n' \
    "deb http://snapshot.debian.org/archive/debian/${SNAPSHOT}/ bookworm main" \
    "deb http://snapshot.debian.org/archive/debian/${SNAPSHOT}/ bookworm-updates main" \
    "deb http://snapshot.debian.org/archive/debian-security/${SNAPSHOT}/ bookworm-security main" \
    > /etc/apt/sources.list \
 && echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99snapshot

RUN apt-get update \
 && apt-get install -y --no-install-recommends socat=1.7.4.4-2 \
 && rm -rf /var/lib/apt/lists/*

USER nobody
EXPOSE 50001

# At most 16 relayed connections, matching Trust Issues' own limit.
ENTRYPOINT ["socat", "TCP-LISTEN:50001,fork,reuseaddr,max-children=16", "TCP:172.31.250.243:50001"]
