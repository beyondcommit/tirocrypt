# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

WORKDIR /usr/src/strongbox

COPY Cargo.toml Cargo.lock ./
COPY proto ./proto
COPY crates ./crates
COPY config ./config

RUN cargo build --locked --release -p strongboxd -p strongbox-cli --bins

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 --system strongbox \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin strongbox \
    && mkdir -p /etc/strongbox /var/lib/strongbox /var/log/strongbox \
    && chown -R strongbox:strongbox /etc/strongbox /var/lib/strongbox /var/log/strongbox

COPY --from=builder /usr/src/strongbox/target/release/strongboxd /usr/local/bin/strongboxd
COPY --from=builder /usr/src/strongbox/target/release/strongbox-cli /usr/local/bin/strongbox-cli
COPY config/strongbox.example.toml /etc/strongbox/strongbox.example.toml

USER 10001:10001

EXPOSE 8200 8201

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -fsSk https://127.0.0.1:8200/v1/sys/health/live || curl -fsS http://127.0.0.1:8200/v1/sys/health/live

ENTRYPOINT ["/usr/local/bin/strongboxd"]
