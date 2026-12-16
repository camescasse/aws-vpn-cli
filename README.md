# aws-vpn-cli

A standalone, zero-dependency, single-binary **AWS Client VPN** replacement in Go for **Linux and macOS**.

- **Pure-Go OpenVPN client core** tailored for AWS Client VPN — no external `openvpn` binary, no C patches.
- **Root daemon + unprivileged CLI** over a Unix domain socket (`systemd` on Linux, `launchd` on macOS).
- **Zero-polling event stream** (`GET /v1/events` over NDJSON or SSE) built for **Waybar** on Linux and native **macOS SwiftUI `MenuBarExtra`** clients.
- **Crash-proof networking:** interface-scoped routes + pinned `/32`/`/128` endpoint host-route reaper, `systemd-resolved` per-link D-Bus DNS on Linux, and session-bound `SCDynamicStore` DNS on macOS.

## Supported AWS Client VPN Features

- **Authentication:** SAML 2.0 federated auth (`auth-federate` / `CRV1` + loopback ACS), Active Directory (`auth-user-pass` + interactive RADIUS MFA), Mutual TLS (`<cert>` / `<key>`), and combined mTLS + SAML/AD modes.
- **Transports & IP:** UDP and TCP (`proto udp/udp4/udp6/tcp/tcp4/tcp6`), `remote-random-hostname`, IPv4 and IPv6 tunnels, split-tunnel and full-tunnel (`redirect-gateway`).
- **Cryptography & Protocol:** TLS 1.2/1.3, `AES-256-GCM`, `AES-128-GCM`, `CHACHA20-POLY1305`, `P_DATA_V2` (`peer-id`), `tls-ekm` and PRF key derivation, TCP MSS clamping (`mssfix`), keepalives, and `P_CONTROL_SOFT_RESET_V1` key renegotiation.
- **Client-side profile safety:** unprivileged CLI reads `~/.vpn/<name>.ovpn`, inlines external `ca`/`cert`/`key` files, rejects script execution directives (`up`, `down`, `plugin`, etc.), and validates configs before sending them to the daemon.

## Installation

### Build from Source

Requires Go 1.26+.

```bash
# Linux (static pure-Go binary)
CGO_ENABLED=0 go build -trimpath -o aws-vpn-cli ./cmd/aws-vpn-cli
sudo install -Dm755 aws-vpn-cli /usr/local/bin/aws-vpn-cli

# macOS (CGO enabled for SystemConfiguration & IOKit frameworks)
CGO_ENABLED=1 go build -trimpath -o aws-vpn-cli ./cmd/aws-vpn-cli
sudo install -d -m 0755 /usr/local/bin
sudo install -m 755 aws-vpn-cli /usr/local/bin/aws-vpn-cli
```

### Arch Linux (AUR)

A PKGBUILD is provided in [packaging/aur/PKGBUILD](packaging/aur/PKGBUILD):

```bash
cd packaging/aur && makepkg -si
sudo systemctl enable --now aws-vpn-cli.service
```

### macOS (Homebrew)

```bash
# CLI + root daemon
brew install camescasse/tap/aws-vpn-cli
sudo brew services start aws-vpn-cli
# or install the LaunchDaemon directly:
sudo aws-vpn-cli service install --group staff

# Native SwiftUI Menu Bar app (signed & notarized)
brew install --cask camescasse/tap/aws-vpn-menubar
```

### Self-Update

Check for or apply SHA-256-verified GitHub Releases atomically:

```bash
aws-vpn-cli update --check
sudo aws-vpn-cli update
```

`update` only installs a release whose `checksums.txt` carries a valid Ed25519 signature (`checksums.txt.sig`) from the project's release key, and it only downloads over HTTPS. The public key is built into the binary (`internal/updater/updater.go`); the private key is the `RELEASE_SIGNING_KEY` secret of the release workflow.

After updating, restart the background daemon (`sudo systemctl restart aws-vpn-cli.service` on Linux or `sudo launchctl kickstart -k system/dev.awsvpncli.daemon` on macOS).

## Daemon Service Setup

Install and start the privileged system daemon (pointing at the current `aws-vpn-cli` binary):

```bash
# Linux (writes /etc/systemd/system/aws-vpn-cli.service & /etc/tmpfiles.d/aws-vpn-cli.conf)
sudo aws-vpn-cli service install --group wheel

# macOS (writes /Library/LaunchDaemons/dev.awsvpncli.daemon.plist)
sudo aws-vpn-cli service install --group staff

# Inspect or remove the service
aws-vpn-cli service status
sudo aws-vpn-cli service uninstall
```

Pass `--group <group>` so unprivileged users in that group can control the VPN without `sudo`. You can also run the daemon directly in the foreground for debugging:

```bash
sudo aws-vpn-cli daemon --group wheel --verbose
```

## Security Model

The daemon runs as root and applies the routes and DNS servers a VPN server sends, so it is strict about which servers it will talk to and what happens when the tunnel goes away.

### Approved profiles

A user without root can only connect to a profile an administrator has approved. Review the profile, then approve it once:

```bash
sudo aws-vpn-cli trust add prod          # or a path: sudo aws-vpn-cli trust add ./corp.ovpn
aws-vpn-cli trust list
aws-vpn-cli trust show prod              # print the fingerprint without approving
sudo aws-vpn-cli trust remove prod
```

The approval is stored in `/etc/aws-vpn-cli/trusted-profiles.json` and covers the profile's remotes, CA, `verify-x509-name`, and any local routing or DNS directives. Changing one of those requires a new approval; client certificates, keys, and tuning options do not. Root is always allowed to connect. On a single-user machine you can turn the check off with `aws-vpn-cli daemon --allow-untrusted-profiles`.

### Server identity

- `remote-cert-tls server` is always enforced, with or without the directive: the server certificate must carry the TLS server EKU, so a client certificate from the same CA cannot impersonate the endpoint.
- A profile must contain `verify-x509-name`. Profiles exported by AWS always do; a profile without it is rejected, because the CA alone (often a public Amazon CA) does not identify your endpoint.
- Directives the client cannot honor are rejected instead of silently ignored: `pull-filter`, `route-nopull`, `route-noexec`, `redirect-private`, `tls-cipher`, `tls-ciphersuites`, `tls-groups`, `tls-version-max`, `verify-hash`, `peer-fingerprint`, `crl-verify`, `remote-cert-eku`, `remote-cert-ku`, `ns-cert-type`.
- Local `route`, `route-ipv6`, `redirect-gateway`, `ifconfig-ipv6`, `route-gateway`, `dhcp-option`, and `tls-version-min` directives are applied alongside whatever the server pushes.

### Kill switch

On Linux, VPN routes live in a dedicated routing table (16727) that is consulted before the main table, backed by `unreachable` routes for the same prefixes:

- A more specific route handed out by the local network (DHCP option 121, "TunnelVision") cannot pull VPN traffic out of the tunnel.
- If the tunnel drops or the machine sleeps, VPN destinations become unreachable instead of falling back to the local network. In full-tunnel mode that is all traffic. After a daemon crash the block holds until the daemon starts again.
- A full IPv4 tunnel also blocks global IPv6, so dual-stack destinations cannot bypass the VPN.
- The block is lifted by `aws-vpn-cli down`, by the next `aws-vpn-cli up` (signing in needs normal network access), or when the daemon stops. `aws-vpn-cli status` shows `Kill Switch: active` while it is in force.
- In full-tunnel mode the local network of the uplink interface is not reachable while connected. Networks on other interfaces (container bridges, VM networks, other VPNs) stay reachable.

Pass `--no-kill-switch` to `up`, or save it with `aws-vpn-cli config set <profile> --no-kill-switch`, to release the routes when the tunnel stops unexpectedly.

macOS has one routing table, so the kill switch there is a `pf` packet filter anchor (`com.apple/aws-vpn-cli`) instead. It gives the same guarantees with these differences:

- Packets to a VPN destination are rejected on every interface except the tunnel. A hostile, more specific route cannot leak traffic, but it does cut that destination off until the route goes away.
- The daemon enables `pf` with its own reference (`pfctl -E`) and releases it on disconnect. Your main ruleset in `/etc/pf.conf` is not modified. A custom main ruleset must keep the stock `anchor "com.apple/*"` line.
- In full-tunnel mode, software that binds its sockets to the physical interface (for example Tailscale) loses connectivity while the VPN is up. Use `--no-kill-switch` for that profile if you need both.

## CLI Usage

Place `.ovpn` files in `~/.vpn/` (e.g. `~/.vpn/prod.ovpn`) to reference them by short name, or pass any explicit path (`./my.ovpn`, `~/corp.ovpn`, `/etc/vpn/corp.ovpn`).

```bash
# List available profiles in ~/.vpn
aws-vpn-cli profiles [--dir <path>] [--json]

# Connect (opens your default browser for SAML or prompts for AD/MFA credentials)
aws-vpn-cli up prod
aws-vpn-cli up ./corp.ovpn --replace --dns-domain corp.internal
aws-vpn-cli up prod --no-dns              # keep host DNS untouched
aws-vpn-cli up prod --no-browser          # print SAML URL without launching browser
aws-vpn-cli up prod --detach              # return immediately after starting session

# Per-profile defaults (~/.config/aws-vpn-cli/config.json)
aws-vpn-cli config show [prod]
aws-vpn-cli config set prod --dns-domain corp.internal --dns-domain prod.aws
aws-vpn-cli config set prod --no-dns=true
aws-vpn-cli config unset prod --dns-domains

# Show status (human-readable or JSON)
aws-vpn-cli status
aws-vpn-cli status --json

# Stream live status updates (human, raw NDJSON, or Waybar JSON)
aws-vpn-cli watch
aws-vpn-cli watch --json
aws-vpn-cli watch --waybar --stats-interval 2s

# Disconnect
aws-vpn-cli down

# Probe an AWS Client VPN endpoint handshake without configuring TUN/routes
aws-vpn-cli probe prod --timeout 20s

# Check/apply updates and show version
aws-vpn-cli update [--check]
aws-vpn-cli version
```

Environment variables:

- `AWS_VPN_CLI_SOCKET`: override the daemon Unix socket path (defaults to `/run/aws-vpn-cli/daemon.sock` on Linux, `/var/run/aws-vpn-cli/daemon.sock` on macOS).
- `AWS_VPN_CLI_BROWSER`: override the browser command launched for SAML authentication (defaults to `xdg-open` on Linux, `open` on macOS).

## Waybar Integration

`aws-vpn-cli watch --waybar` streams zero-polling JSON lines directly from `GET /v1/events` and automatically emits an `offline` state + reconnects with bounded backoff across daemon restarts (`systemctl restart aws-vpn-cli`).

[`linux/waybar/`](linux/waybar/) contains the `custom/vpn` module, its styles, and a native GTK 3 layer-shell popover panel for Hyprland (live telemetry, SAML and credential prompts, profile switching):

```bash
cd linux/waybar
./install.sh          # links aws-vpn-panel into ~/.config/waybar/scripts
python3 -m unittest discover -s tests
```

Left click opens the panel, right click toggles the VPN, and middle click copies the tunnel IP. See [linux/waybar/README.md](linux/waybar/README.md) for the module snippet and the details.

CSS classes emitted by `watch --waybar`: `connected`, `connected-full`, `connecting`, `awaiting-auth`, `reconnecting`, `disconnected`, and `offline`. The `tooltip` field is Pango markup with escaped values, so leave the module option `"escape"` unset.

## macOS Menu Bar App (SwiftUI)

A zero-dependency native macOS 13+ SwiftUI `MenuBarExtra` app lives in `macos/AWSVPNMenuBar/`. It connects directly to `/var/run/aws-vpn-cli/daemon.sock` over HTTP/1.1 NDJSON (no FFI, no `NEPacketTunnelProvider`), dynamically discovers `~/.vpn/*.ovpn`, automatically opens SAML `auth_url` in your browser, and shows live state, tunnel mode, and rx/tx counters.

```bash
cd macos/AWSVPNMenuBar
swift test
./scripts/build-app.sh --install   # builds & installs ~/Applications/AWSVPNMenuBar.app
open ~/Applications/AWSVPNMenuBar.app
```

## Testing

```bash
# Unit & full-matrix mock-server test suite
go test -race -count=1 ./...

# Real upstream OpenVPN server interop suite (requires `openvpn` in PATH, runs unprivileged with `--dev null`)
go test -tags=interop -race -count=1 -v ./internal/ovpn

# Kill-switch tests against the real kernel routing tables, in a throwaway network namespace
go test -c -o /tmp/netcfg.test ./internal/netcfg
AWS_VPN_CLI_NETNS_TEST=1 unshare -rn /tmp/netcfg.test -test.run Kernel -test.v

# macOS: kill-switch tests against the real pf packet filter (root; touches only RFC 5737 test addresses)
sudo env AWS_VPN_CLI_PF_TEST=1 /tmp/netcfg.test -test.run Kernel -test.v
# Full-tunnel variant: cuts all network traffic on the Mac for a few seconds
sudo env AWS_VPN_CLI_PF_TEST=1 AWS_VPN_CLI_PF_FULL_TEST=1 /tmp/netcfg.test -test.run TestDarwinGuardFullTunnel -test.v
```

## Unix Socket IPC Contract (`/v1/*`)

The daemon exposes an HTTP/1.1 JSON API over a Unix domain socket (`/run/aws-vpn-cli/daemon.sock` on Linux, `/var/run/aws-vpn-cli/daemon.sock` on macOS) designed for the CLI, Waybar, and macOS SwiftUI `MenuBarExtra` clients.

Mutating endpoints (`POST`) enforce kernel-verified Unix peer credentials (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS) in addition to socket file permissions (`--socket-mode`, `--group`, `--allowed-uids`, `--read-only-open`).

| Method & Path | Description |
| --- | --- |
| `GET /v1/health` | Returns daemon `{version, pid, os, arch}`. |
| `GET /v1/status` | Returns the current `Status` JSON snapshot. |
| `GET /v1/events` | Streams live `Status` snapshots. Supports `?format=ndjson` (default, `application/x-ndjson`) and `?format=sse` (`text/event-stream`, ideal for SwiftUI/URLSession clients), plus `?stats_interval=2s` (`0` disables periodic byte-counter ticks). Immediately emits the current snapshot on subscribe. |
| `POST /v1/connect` | Starts a VPN session from `{profile, config, auth?, options?}` (`202 Accepted` with `{session_id, status}`). Returns `409 already_connected` unless `options.replace=true`. |
| `POST /v1/auth` | Submits interactive `{session_id, username?, password?, key_passphrase?, saml_response?}` when state is `awaiting_credentials` / `awaiting_auth`. |
| `POST /v1/disconnect` | Gracefully tears down the active session and returns the updated `Status`. |

### `Status` Lifecycle States

`disconnected` → `connecting` → (`awaiting_auth` | `awaiting_credentials` → `authenticating`) → `configuring` → `connected` (↔ `reconnecting`) → `disconnecting` → `disconnected`.

Each `Status` event carries monotonic `seq`, `timestamp`, `session_id`, `state`, `profile`, `auth_mode`, `server_ip`, `server_port`, `proto`, `tun_iface`, `tunnel_ip`, `tunnel_ipv6`, `tunnel_mode` (`"split"` or `"full"`), `routes`, `dns_servers`, `dns_domains`, `banners`, `connected_since`, `rx_bytes`, `tx_bytes`, `auth_url`, `challenge_prompt`, `challenge_echo`, `last_error`, and `kill_switch_active` (true while the tunnel is down and the kill switch blocks the VPN routes).
