FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
RUN --mount=type=cache,target=/usr/local/cargo/registry mkdir src && touch src/lib.rs && cargo fetch --locked
COPY src/ src/
COPY dashboard/ dashboard/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --offline --locked --release --bin bunny-hole-host --bin bunny-hole --bin bunny-hole-controller && \
    cp target/release/bunny-hole-host /bunny-hole-host && \
    cp target/release/bunny-hole-controller /bunny-hole-controller && \
    cp target/release/bunny-hole /bunny-hole

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS connector
COPY --from=build /bunny-hole-controller /usr/local/bin/bunny-hole-controller
COPY --from=build /bunny-hole /usr/local/bin/bunny-hole
COPY third_party/webpki-roots.LICENSE /usr/share/licenses/webpki-roots/LICENSE
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/bunny-hole"]

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS host
COPY --from=build /bunny-hole-host /usr/local/bin/bunny-hole-host
COPY third_party/webpki-roots.LICENSE /usr/share/licenses/webpki-roots/LICENSE
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/bunny-hole-host"]
