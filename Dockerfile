# syntax=docker/dockerfile:1.7

# ---- Stage 1: Release Builder ----
FROM rust:1.85-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked --bin retcd --bin retcdutl

# ---- Stage 2: Minimal Distroless Target (`docker build --target distroless`) ----
FROM gcr.io/distroless/cc-debian12:nonroot AS distroless

COPY --from=builder /src/target/release/retcd /usr/local/bin/retcd
COPY --from=builder /src/target/release/retcdutl /usr/local/bin/retcdutl

EXPOSE 2379 2380 9091
VOLUME ["/var/lib/retcd"]
ENTRYPOINT ["/usr/local/bin/retcd"]

# ---- Stage 3: Default Production Runtime (debian:bookworm-slim, non-root, healthcheck-ready) ----
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 retcd \
    && useradd --uid 10001 --gid retcd --home-dir /var/lib/retcd --shell /usr/sbin/nologin retcd \
    && mkdir -p /var/lib/retcd \
    && chown -R retcd:retcd /var/lib/retcd

COPY --from=builder /src/target/release/retcd /usr/local/bin/retcd
COPY --from=builder /src/target/release/retcdutl /usr/local/bin/retcdutl

USER retcd
WORKDIR /var/lib/retcd

EXPOSE 2379 2380 9091
VOLUME ["/var/lib/retcd"]

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -sf http://127.0.0.1:9091/health || exit 1

ENTRYPOINT ["/usr/local/bin/retcd"]
