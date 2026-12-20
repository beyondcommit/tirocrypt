# syntax=docker/dockerfile:1

FROM rust:1.100.1-bookworm AS builder

WORKDIR /usr/src/tirocrypt

COPY Cargo.toml Cargo.lock ./
COPY proto ./proto
COPY crates ./crates
COPY config ./config

RUN cargo build --locked --release -p vault-server -p vault-cli --bins

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 --system tirocrypt \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin tirocrypt \
    && mkdir -p /etc/tirocrypt /var/lib/tirocrypt /var/log/tirocrypt \
    && chown -R tirocrypt:tirocrypt /etc/tirocrypt /var/lib/tirocrypt /var/log/tirocrypt

COPY --from=builder /usr/src/tirocrypt/target/release/tirocryptd /usr/local/bin/tirocryptd
COPY --from=builder /usr/src/tirocrypt/target/release/tirocrypt-cli /usr/local/bin/tirocrypt-cli
COPY --from=builder /usr/src/tirocrypt/target/release/tirocrypt-kms /usr/local/bin/tirocrypt-kms
COPY config/tirocrypt.example.toml /etc/tirocrypt/tirocrypt.example.toml

USER 10001:10001

EXPOSE 8200 8201

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -fsSk https://127.0.0.1:8200/v1/sys/health/live || curl -fsS http://127.0.0.1:8200/v1/sys/health/live

ENTRYPOINT ["/usr/local/bin/tirocryptd"]
