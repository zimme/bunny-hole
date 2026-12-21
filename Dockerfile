FROM rust:1.93.1-slim-bookworm@sha256:5b9332190bb3b9ece73b810cd1f1e9f06343b294ce184bcb067f0747d7d333ea AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
RUN --mount=type=cache,target=/usr/local/cargo/registry mkdir src && touch src/lib.rs && cargo fetch --locked
COPY src/ src/
COPY dashboard/ dashboard/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --offline --locked --release --bin carrothole-host --bin carrothole --bin carrothole-controller && \
    cp target/release/carrothole-host /carrothole-host && \
    cp target/release/carrothole-controller /carrothole-controller && \
    cp target/release/carrothole /carrothole

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS connector
COPY --from=build /carrothole-controller /usr/local/bin/carrothole-controller
COPY --from=build /carrothole /usr/local/bin/carrothole
COPY third_party/webpki-roots.LICENSE /usr/share/licenses/webpki-roots/LICENSE
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/carrothole"]

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS host
COPY --from=build /carrothole-host /usr/local/bin/carrothole-host
COPY third_party/webpki-roots.LICENSE /usr/share/licenses/webpki-roots/LICENSE
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/carrothole-host"]
