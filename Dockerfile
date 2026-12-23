# syntax=docker/dockerfile:1
FROM rust:1.88-bookworm AS builder

WORKDIR /src
COPY Cargo.toml VERSION ./
COPY migrations ./migrations
COPY crates ./crates

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release -p auth-server \
    && cp /src/target/release/cangling-auth /usr/local/bin/cangling-auth

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /app --create-home app \
    && mkdir -p /app/data \
    && chown -R app:app /app

COPY --from=builder /usr/local/bin/cangling-auth /usr/local/bin/cangling-auth

ENV AUTH_LISTEN_ADDR=0.0.0.0:7608 \
    AUTH_DB_PATH=/app/data/cangling-auth.db

USER app
WORKDIR /app
VOLUME ["/app/data"]
EXPOSE 7608

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["cangling-auth", "healthcheck"]

ENTRYPOINT ["cangling-auth"]
CMD []
