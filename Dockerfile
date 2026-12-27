# Builds the fileport container image:
#   1. the admin UI (Svelte) is built with Node,
#   2. the server is built with Rust and embeds the UI,
#   3. the result is copied into a distroless image without shell or
#      package manager, running as an unprivileged user.

FROM node:26-alpine AS web
WORKDIR /src/web/admin
COPY web/admin/package.json web/admin/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/admin/ ./
RUN npm run build

FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY --from=web /src/web/admin/dist ./web/admin/dist
RUN cargo build --release --locked -p fileport-server \
    && install -D target/release/fileport /out/fileport

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/fileport /usr/local/bin/fileport
USER 65532:65532
# public (shares), admin, ops (health and metrics)
EXPOSE 8080 8081 9090
ENTRYPOINT ["/usr/local/bin/fileport"]
CMD ["--config", "/etc/fileport/config.toml"]
