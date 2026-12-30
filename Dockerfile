# Static x86_64 musl build of ppcurl, shipped on scratch.
#   docker build --platform linux/amd64 -t ppcurl .
#   docker run --rm ppcurl https://example.com --no-proxy-header
#
# scratch has no /etc/ssl, so the image is built with `bundled-roots` (Mozilla roots
# compiled in, in addition to any OS store). Mount your own CA with --cacert if needed.
FROM --platform=linux/amd64 rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --target x86_64-unknown-linux-musl --features bundled-roots

FROM scratch
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/ppcurl /ppcurl
ENTRYPOINT ["/ppcurl"]
