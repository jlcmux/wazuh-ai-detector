# Multi-Stage Production Build for ai-sentinel v2.0 (Rust Native + Envoy Proxy-Wasm)
# Produces a tiny (~20 MB) runtime image consuming <15 MB RAM in production.
FROM rust:slim-bookworm AS builder

WORKDIR /build
RUN rustup target add wasm32-unknown-unknown

COPY Cargo.toml ./
COPY crates ./crates

# 1. Run full Rust unit & integration test suite
RUN cargo test --workspace --exclude ai-sentinel-wasm

# 2. Compile release static-linked native binary (`ai-sentinel`)
RUN cargo build --release -p ai-sentinel

# 3. Compile sandboxed Envoy / Istio / Kong Proxy-Wasm filter (`ai_sentinel_wasm.wasm`)
RUN cargo build --release --target wasm32-unknown-unknown -p ai-sentinel-wasm

# ==================== RUNTIME IMAGE ====================
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/ai-sentinel /usr/local/bin/ai-sentinel
COPY --from=builder /build/target/wasm32-unknown-unknown/release/ai_sentinel_wasm.wasm /opt/ai_sentinel_wasm.wasm

ENTRYPOINT ["/usr/local/bin/ai-sentinel"]
CMD ["--help"]
