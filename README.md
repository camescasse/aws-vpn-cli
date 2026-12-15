# aws-vpn-cli

A standalone, zero-dependency, single-binary **AWS Client VPN** replacement in Go for **Linux and macOS**.

- **Pure-Go OpenVPN client core** tailored for AWS Client VPN (no external `openvpn` binary, no C patches).
- **Full AWS Client VPN compatibility:** SAML 2.0 (`auth-federate` / `CRV1`), Active Directory (`auth-user-pass` + RADIUS MFA), Mutual TLS (`<cert>`/`<key>`), combined auth modes, UDP & TCP, IPv4 & IPv6, split-tunnel & full-tunnel, `AES-256-GCM` / `AES-128-GCM` / `CHACHA20-POLY1305`, `P_DATA_V2`, and `P_CONTROL_SOFT_RESET_V1` key renegotiation.
- **Root daemon + unprivileged CLI** over a Unix domain socket (`systemd` on Linux, `launchd` on macOS) with streaming `GET /v1/events` (NDJSON / SSE) for Waybar and macOS menu bar clients.
- **Crash-proof networking:** interface-scoped routes + pinned `/32` host-route reaper, `systemd-resolved` per-link D-Bus DNS on Linux, and session-bound `SCDynamicStore` DNS on macOS.

> Status: Under active development (Milestone 1 — pure-Go OpenVPN protocol core).
