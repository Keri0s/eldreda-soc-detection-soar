# Multi-stage Pure Rust Production Build (Eldreda v3.0)
FROM rust:1-slim-bookworm AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /build/target/release/eldreda /usr/local/bin/eldreda
ENV ELDREDA_HOST=0.0.0.0
EXPOSE 8002
CMD ["eldreda", "serve", "8002"]
