# syntax=docker/dockerfile:1.7

# ---- Stage 1: Release Builder ----
FROM rust:1.85-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked --bin kvox --bin kvoxutl

# ---- Stage 2: Minimal Distroless Target (`docker build --target distroless`) ----
FROM gcr.io/distroless/cc-debian12:nonroot AS distroless

COPY --from=builder /src/target/release/kvox /usr/local/bin/kvox
COPY --from=builder /src/target/release/kvoxutl /usr/local/bin/kvoxutl

EXPOSE 2379 2380 9091
VOLUME ["/var/lib/kvox"]
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/kvox", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/kvox"]

# ---- Stage 3: Default Production Runtime (debian:bookworm-slim, non-root, healthcheck-ready) ----
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 kvox \
    && useradd --uid 10001 --gid kvox --home-dir /var/lib/kvox --shell /usr/sbin/nologin kvox \
    && mkdir -p /var/lib/kvox \
    && chown -R kvox:kvox /var/lib/kvox

COPY --from=builder /src/target/release/kvox /usr/local/bin/kvox
COPY --from=builder /src/target/release/kvoxutl /usr/local/bin/kvoxutl

USER kvox
WORKDIR /var/lib/kvox

EXPOSE 2379 2380 9091
VOLUME ["/var/lib/kvox"]

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/kvox", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/kvox"]
