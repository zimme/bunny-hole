FROM rust:1.93.1-slim-bookworm@sha256:5b9332190bb3b9ece73b810cd1f1e9f06343b294ce184bcb067f0747d7d333ea

ENV CARGO_HOME=/cargo-home \
    CARGO_TARGET_DIR=/workspaces/bunny-hole/target \
    PATH=/cargo-home/bin:/usr/local/cargo/bin:${PATH}

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates git shellcheck ripgrep \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 vscode \
    && useradd --uid 1000 --gid vscode --create-home --shell /bin/bash vscode \
    && install -d -o vscode -g vscode /cargo-home /workspaces/bunny-hole/target

RUN rustup component add clippy rustfmt
COPY entrypoint.sh /usr/local/bin/bunny-hole-development-entrypoint
RUN chmod 0755 /usr/local/bin/bunny-hole-development-entrypoint

WORKDIR /workspaces/bunny-hole
ENTRYPOINT ["/usr/local/bin/bunny-hole-development-entrypoint"]
CMD ["sleep", "infinity"]
