# syntax=docker/dockerfile:1

######################################################################################
# Build the Rust bot
######################################################################################
FROM rust:1-bookworm AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY db ./db
COPY vendor ./vendor
RUN cargo build --release --locked

######################################################################################
# Runtime: only the binary, run as an unprivileged user
######################################################################################
FROM debian:bookworm-slim AS runtime
LABEL org.opencontainers.image.title="Cryvie" \
      org.opencontainers.image.description="Multi-server Discord security bot: anti-raid, anti-spam, link and word filters" \
      org.opencontainers.image.authors="DarkZmaj" \
      org.opencontainers.image.source="https://github.com/darkzmaj/Cryvie-Discord-Bot" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="1.0.0"
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && groupadd --system cryvie && useradd --system --gid cryvie --home /app cryvie

COPY --from=build /app/target/release/cryvie /usr/local/bin/cryvie

RUN mkdir -p /app/data && chown -R cryvie:cryvie /app

USER cryvie

VOLUME ["/app/data"]

# Cryvie only connects out to the Discord gateway; no port is exposed.
CMD ["cryvie"]
