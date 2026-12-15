# aws-vpn-cli for Waybar

A bar indicator and a native popover panel for the `aws-vpn-cli` daemon on Hyprland.

- **Bar indicator:** `aws-vpn-cli watch --waybar` drives a `custom/vpn` module. One shield glyph shows the state, and the tooltip shows the tunnel details.
- **Panel:** a GTK 3 layer-shell popover that follows `GET /v1/events` live. It shows the connection, handles SAML and credential prompts, and lists the profiles in `~/.vpn`.

Nothing polls. The bar and the panel both read the daemon event stream.

## Requirements

| Part | Package (Arch Linux) |
| --- | --- |
| Daemon and CLI | `aws-vpn-cli`, with your user in the socket group |
| Bar and compositor | `waybar`, `hyprland` |
| Panel | `python` 3.10+, `python-gobject`, `gtk3`, `gtk-layer-shell` |
| Copy and notifications (optional) | `wl-clipboard`, `libnotify` |
| Fonts | `TX-02` or another monospace font, and `ttf-nerd-fonts-symbols` |

## Install

```bash
./install.sh
```

The script checks the requirements and links `aws-vpn-panel` into `~/.config/waybar/scripts/`. Then:

1. Copy the module from [`waybar/module.jsonc`](waybar/module.jsonc) into `~/.config/waybar/config.jsonc` and add `"custom/vpn"` to a modules list.
2. Copy the rules from [`waybar/style.css`](waybar/style.css) into `~/.config/waybar/style.css`.
3. Reload Waybar: `pkill -SIGUSR2 waybar`.

The tooltip is Pango markup, so do not set `"escape": true` on the module.

## Use

| Input | Action |
| --- | --- |
| Left click | Open or close the panel |
| Right click | Disconnect. If there is no session, connect the usual profile in the panel |
| Middle click | Copy the tunnel IP |
| `Esc`, click outside | Close the panel |
| `Enter` in a field | Go to the next field, then submit |

The usual profile is the last profile that you connected from the panel. With only one profile, that profile is used.

The panel opens the SAML sign-in page one time for each sign-in URL, and only for a connection that you started in the panel. A connection from `aws-vpn-cli up` in a terminal opens its own browser tab.

### Bar states

| Class | Glyph | Look |
| --- | --- | --- |
| `connected` | shield with check | amber |
| `connected-full` | shield with lock | amber |
| `connecting`, `reconnecting` | shield with arrows, outline | bright, slow pulse |
| `awaiting-auth` | shield with key, outline | amber, slow pulse |
| `disconnected` | shield, outline | muted |
| `offline` | shield with slash, outline | muted, dimmed |

### Commands

```
aws-vpn-panel [toggle|show|quick-toggle|disconnect|copy-ip]
              [--socket PATH] [--monitor NAME] [--connect PROFILE]
```

The commands also work from a key binding:

```
bind = SUPER, V, exec, ~/.config/waybar/scripts/aws-vpn-panel
```

Environment variables: `AWS_VPN_CLI_SOCKET`, `AWS_VPN_CLI_CONFIG`, `AWS_VPN_CLI_BROWSER`, and `AWS_VPN_CLI_BIN` (path of the CLI binary).

## Theme

The panel uses the Starsend palette. The frame is the signal: amber while the tunnel is up, coral for a fault, a hairline otherwise. The placement agrees with mako and the peripheral battery panel.

To change colors, create `~/.config/aws-vpn-cli/panel.css` and redefine the names from [`awsvpn_panel/vpn-panel.css`](awsvpn_panel/vpn-panel.css):

```css
@define-color vpn_accent #7fd4c1;
@define-color vpn_bg rgba(10, 10, 14, 0.96);
```

## Architecture

```
aws-vpn-panel            launcher (Waybar calls it through a symbolic link)
awsvpn_panel/
  cli.py                 commands, single-instance toggle
  ipc.py                 HTTP/1.1 client on the Unix socket, NDJSON event stream thread
  models.py              Status snapshot
  profiles.py            ~/.vpn discovery, config.json reader
  viewstate.py           status -> what the panel shows, rate meter, sign-in guard
  formatting.py          bytes, rates, uptime, endpoints, route order
  actions.py             CLI connect, browser, clipboard, notifications
  hypr.py                monitor and placement from hyprctl
  instance.py            flock with the process ID
  watchdog.py            stops the process if the main loop stops
  vpn-panel.css          stylesheet
  ui/
    app.py               controller: stream -> view state -> widgets
    shell.py             layer-shell backdrops and panel host
    content.py           section order, fixed width
    header.py  notices.py  telemetry.py  profile_list.py  widgets.py
waybar/                  module and style snippets
tests/                   unit tests and a fake daemon
```

Only `ui/` imports GTK. The reader thread sends each event to the GTK main loop with `GLib.idle_add`. Slow work (the CLI, `POST` calls, the profile scan) runs in worker threads.

The panel starts a connection with `aws-vpn-cli up <profile> --detach`, so the CLI inlines the certificates and applies the per-profile config. Disconnect and credentials go directly to the socket.

## Development

```bash
# Unit tests (no display necessary; the widget tests skip without one)
python3 -m unittest discover -s linux/waybar/tests -v

# Also start the real panel on this desktop against the fake daemon
AWSVPN_PANEL_E2E=1 python3 -m unittest discover -s linux/waybar/tests -v
```

Look at each state without the real daemon:

```bash
python3 tests/fake_daemon.py --socket /tmp/fake-vpn.sock --scenario saml --traffic &
./aws-vpn-panel --socket /tmp/fake-vpn.sock
```

Scenarios: `disconnected`, `error`, `connecting`, `saml`, `credentials`, `mfa`, `connected`, `full`, `reconnecting`.

`--passive` shows the panel without keyboard focus or click backdrop, and `--exit-after SECONDS` closes it. Use them for screenshots:

```bash
./aws-vpn-panel show --passive --exit-after 5 & sleep 2; grim panel.png
```
