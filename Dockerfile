# Multi-stage build: dashboard, then a static-assets-embedded release binary, then a minimal runtime.
FROM node:20-bookworm-slim AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM rust:1.95-bookworm AS build
RUN apt-get update -q && apt-get install -y -q clang cmake libclang-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY crates crates
COPY config config
COPY tests tests
COPY --from=web /src/web/dist web/dist
RUN cargo build --release --locked -p rust-irrd && mkdir -p /data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/rust-irrd /usr/local/bin/rust-irrd
COPY LICENSE THIRD-PARTY-NOTICES.md /usr/share/doc/rust-irrd/
# The image runs as nonroot (65532): the data directory, and so a fresh named volume, must belong to it.
COPY --from=build --chown=65532:65532 /data /var/lib/rust-irrd
# Port 43 is below 1024: inside the container, bind 4343 and publish it as 43.
ENV RUST_IRRD__SERVER__WHOIS_LISTEN="[::]:4343" RUST_IRRD__STORAGE__PATH=/var/lib/rust-irrd
VOLUME /var/lib/rust-irrd
EXPOSE 4343 8080
ENTRYPOINT ["/usr/local/bin/rust-irrd", "--config", "/etc/rust-irrd/config.toml"]
