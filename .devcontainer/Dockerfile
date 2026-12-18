FROM rust:1.100.0-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126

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
