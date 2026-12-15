#!/usr/bin/env bash
# Link the panel launcher into the Waybar scripts directory.
# This script does not change config.jsonc or style.css.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
waybar_dir="${XDG_CONFIG_HOME:-$HOME/.config}/waybar"
target="$waybar_dir/scripts/aws-vpn-panel"

missing=0
check() {
  if ! "$@" >/dev/null 2>&1; then
    echo "missing: $check_name" >&2
    missing=1
  fi
}

check_name="python3 3.10 or later"
check python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'
check_name="python-gobject with GTK 3 and gtk-layer-shell"
check python3 -c 'import gi
gi.require_version("Gtk", "3.0")
gi.require_version("GtkLayerShell", "0.1")
from gi.repository import Gtk, GtkLayerShell'
check_name="aws-vpn-cli in PATH"
check command -v aws-vpn-cli
check_name="hyprctl (Hyprland)"
check command -v hyprctl
if [ "$missing" -ne 0 ]; then
  echo "Install the missing parts, then run this script again." >&2
  exit 1
fi
for optional in wl-copy notify-send; do
  command -v "$optional" >/dev/null 2>&1 || echo "optional tool not found: $optional"
done

mkdir -p "$waybar_dir/scripts"
ln -sfn "$here/aws-vpn-panel" "$target"
echo "linked $target -> $here/aws-vpn-panel"

cat <<NEXT

Next steps:
  1. Add the module from $here/waybar/module.jsonc to $waybar_dir/config.jsonc
     and put "custom/vpn" in a modules list.
  2. Add the rules from $here/waybar/style.css to $waybar_dir/style.css.
  3. Reload Waybar: pkill -SIGUSR2 waybar
NEXT
