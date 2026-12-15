#!/usr/bin/env bash
set -euo pipefail

install -d -o vscode -g vscode /cargo-home /workspaces/bunny-hole/target
exec setpriv --reuid=vscode --regid=vscode --init-groups "$@"
