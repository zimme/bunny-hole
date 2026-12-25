FROM rust:1.100.1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS build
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

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS runtime-base
COPY third_party/webpki-roots.LICENSE /usr/share/licenses/webpki-roots/LICENSE
USER 65532:65532

FROM runtime-base AS connector
COPY --from=build /carrothole-controller /usr/local/bin/carrothole-controller
COPY --from=build /carrothole /usr/local/bin/carrothole
ENTRYPOINT ["/usr/local/bin/carrothole"]

FROM runtime-base AS host
COPY --from=build /carrothole-host /usr/local/bin/carrothole-host
ENTRYPOINT ["/usr/local/bin/carrothole-host"]
