---
name: tunnel-protocol
description: Modify or review Bunny Hole control API, wire format, host, connector, routing, and security behavior.
---

# Tunnel protocol work

Read `AGENTS.md`, `docs/protocol.md`, and `docs/threat-model.md` completely.

Validate every frame, header, URL, identity, grant and state transition. Preserve
bounded reads, admission binding, cancellation and cleanup. Check both transports and
listener separation. Map changes to behavior tests and mutation witnesses in
scripts/check-rust.sh. Run that gate and sh scripts/check-image.sh.
