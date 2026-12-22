# Multi-stage Pure Rust Production Build (Eldreda v3.0)
FROM rust:1-slim-bookworm AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# --locked: build đúng phiên bản dependency trong Cargo.lock, giống CI
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 eldreda \
    && useradd --system --uid 10001 --gid eldreda --no-create-home --shell /usr/sbin/nologin eldreda
WORKDIR /app
COPY --from=builder /build/target/release/eldreda /usr/local/bin/eldreda
# Bind trên mọi interface bên trong container; cổng chỉ publish ra 127.0.0.1 ở compose.
ENV ELDREDA_HOST=0.0.0.0
EXPOSE 8002
# Không chạy bằng root. Thư mục ./data mount vào /app/data phải ghi được bởi UID 10001.
USER 10001:10001
CMD ["eldreda", "serve", "8002"]
