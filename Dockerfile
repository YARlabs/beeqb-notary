FROM rustlang/rust:nightly-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
COPY skills ./skills
# A workspace member: cargo needs its manifest even when building only the server.
COPY sdk/rust ./sdk/rust

RUN cargo build --release --locked --bin notary-server --bin notary

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 10001 notary

WORKDIR /app
COPY --from=builder /app/target/release/notary-server /usr/local/bin/notary-server
COPY --from=builder /app/target/release/notary /usr/local/bin/notary

RUN mkdir -p /data/log /data/evidence && chown -R notary:notary /data
USER notary

ENV NOTARY_BIND_ADDR=0.0.0.0:8080 \
    NOTARY_LOG_DIR=/data/log \
    NOTARY_EVIDENCE_DIR=/data/evidence

# The log is the only original: without a volume it would go away with the container.
VOLUME /data
EXPOSE 8080
# A start on a large log takes seconds: it is read and checked in full.
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=4 CMD curl -sf http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["notary-server"]
