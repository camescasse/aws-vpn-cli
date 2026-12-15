"""Connection telemetry: addresses, routes, DNS, and the traffic counters."""

from __future__ import annotations

from typing import Callable

from gi.repository import Gtk, Pango

from .. import glyphs
from ..formatting import format_bytes, format_endpoint, format_rate, sort_routes
from ..models import Status
from .notices import CopyButton
from .widgets import Button, add_classes, box, glyph, set_text, text, toggle_class

LABEL_WIDTH = 92
ROUTE_COLUMNS = 3
ROUTES_MAX_HEIGHT = 136


class _TrafficCell(Gtk.Box):
    def __init__(self, icon: str, label: str) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        add_classes(self, "traffic-cell")
        head = box(False, 6)
        head.pack_start(glyph(icon), False, False, 0)
        head.pack_start(text(label, "field-label"), False, False, 0)
        self._total = text("", "traffic-total")
        self._rate = text("", "traffic-rate")
        self.pack_start(head, False, False, 0)
        self.pack_start(self._total, False, False, 1)
        self.pack_start(self._rate, False, False, 0)

    def update(self, total: int, rate: float | None) -> None:
        set_text(self._total, format_bytes(total))
        set_text(self._rate, "—" if rate is None else format_rate(rate))
        toggle_class(self._rate, "live", bool(rate))


class Telemetry(Gtk.Box):
    def __init__(self, on_copy: Callable[[str], bool]) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        add_classes(self, "telemetry")
        self._grid = Gtk.Grid(row_spacing=9, column_spacing=14)
        self._rows: dict[str, tuple[Gtk.Widget, Gtk.Widget]] = {}
        self._next_row = 0
        self._routes: tuple[str, ...] | None = None

        # Tunnel IP with the copy button.
        self._ip = text("", "value", "strong", ellipsize=Pango.EllipsizeMode.END)
        self._ip_extra = text("", "value-note", ellipsize=Pango.EllipsizeMode.END)
        self._copy = CopyButton(on_copy, tooltip="Copy tunnel IP")
        add_classes(self._copy, "compact")
        ip_line = box(False, 8)
        ip_line.pack_start(self._ip, True, True, 0)
        ip_line.pack_start(self._copy, False, False, 0)
        ip_box = box(True, 1)
        ip_box.pack_start(ip_line, False, False, 0)
        ip_box.pack_start(self._ip_extra, False, False, 0)
        self._add_row("ip", "TUNNEL IP", ip_box, offset=5)

        self._server = text("", "value", ellipsize=Pango.EllipsizeMode.MIDDLE)
        self._proto = text("", "value-note")
        server_box = box(False, 8)
        server_box.pack_start(self._server, False, False, 0)
        server_box.pack_start(self._proto, False, False, 0)
        self._add_row("server", "SERVER", server_box)

        self._iface = text("", "value")
        self._add_row("iface", "INTERFACE", self._iface)

        self._dns = text("", "value", ellipsize=Pango.EllipsizeMode.END)
        self._domains = text("", "value-note", ellipsize=Pango.EllipsizeMode.END)
        dns_box = box(True, 2)
        dns_box.pack_start(self._dns, False, False, 0)
        dns_box.pack_start(self._domains, False, False, 0)
        self._add_row("dns", "DNS", dns_box)

        self._routes_toggle = Button(
            "", "disclosure", icon=glyphs.CHEVRON_RIGHT, icon_last=True, on_click=self._toggle_routes
        )
        self._routes_toggle.set_halign(Gtk.Align.START)
        self._add_row("routes", "ROUTES", self._routes_toggle, offset=6)

        self._route_grid = Gtk.Grid(row_spacing=5, column_spacing=10, column_homogeneous=True)
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_max_content_height(ROUTES_MAX_HEIGHT)
        scroller.set_propagate_natural_height(True)
        scroller.set_overlay_scrolling(False)
        scroller.add(self._route_grid)
        routes_box = box(False, 0, "routes")
        routes_box.pack_start(scroller, True, True, 0)
        self._revealer = Gtk.Revealer()
        self._revealer.set_transition_type(Gtk.RevealerTransitionType.SLIDE_DOWN)
        self._revealer.set_transition_duration(160)
        self._revealer.add(routes_box)
        self._grid.attach(self._revealer, 0, self._next_row, 2, 1)
        self._next_row += 1

        self._banner = text("", "value-note", wrap=True)
        self._add_row("banner", "BANNER", self._banner)

        self._rx = _TrafficCell(glyphs.ARROW_DOWN, "RECEIVED")
        self._tx = _TrafficCell(glyphs.ARROW_UP, "SENT")
        add_classes(self._tx, "divided")
        traffic = box(False, 0, "traffic")
        traffic.set_homogeneous(True)
        traffic.pack_start(self._rx, True, True, 0)
        traffic.pack_start(self._tx, True, True, 0)

        self.pack_start(self._grid, False, False, 0)
        self.pack_start(traffic, False, False, 0)
        self._status: Status | None = None

    def _add_row(self, key: str, label: str, value: Gtk.Widget, offset: int = 3) -> None:
        """Add a caption and a value. `offset` puts the caption on the value baseline."""
        caption = text(label, "field-label")
        caption.set_size_request(LABEL_WIDTH, -1)
        caption.set_valign(Gtk.Align.START)
        caption.set_margin_top(offset)
        value.set_hexpand(True)
        self._grid.attach(caption, 0, self._next_row, 1, 1)
        self._grid.attach(value, 1, self._next_row, 1, 1)
        self._rows[key] = (caption, value)
        self._next_row += 1

    def _show_row(self, key: str, visible: bool) -> None:
        for widget in self._rows[key]:
            widget.set_visible(visible)

    def _toggle_routes(self) -> None:
        opened = not self._revealer.get_reveal_child()
        self._revealer.set_reveal_child(opened)
        self._routes_toggle.set_content(icon=glyphs.CHEVRON_DOWN if opened else glyphs.CHEVRON_RIGHT)

    def _fill_routes(self, routes: tuple[str, ...]) -> None:
        if routes == self._routes:
            return
        self._routes = routes
        for child in self._route_grid.get_children():
            child.destroy()
        for index, route in enumerate(sort_routes(routes)):
            label = text(route, "route")
            self._route_grid.attach(label, index % ROUTE_COLUMNS, index // ROUTE_COLUMNS, 1, 1)
        self._route_grid.show_all()
        count = len(routes)
        self._routes_toggle.set_content(f"{count} pushed")
        if not count:
            self._revealer.set_reveal_child(False)
            self._routes_toggle.set_content(icon=glyphs.CHEVRON_RIGHT)

    def update(self, status: Status) -> None:
        self._status = status
        primary = status.tunnel_ip or status.tunnel_ipv6
        set_text(self._ip, primary or "—")
        self._copy.set_value(primary)
        self._copy.set_visible(bool(primary))
        extra = status.tunnel_ipv6 if status.tunnel_ip else ""
        set_text(self._ip_extra, extra)
        self._ip_extra.set_visible(bool(extra))

        set_text(self._server, format_endpoint(status.server_ip, status.server_port))
        set_text(self._proto, status.proto.upper())
        self._show_row("server", bool(status.server_ip))

        set_text(self._iface, status.tun_iface)
        self._show_row("iface", bool(status.tun_iface))

        set_text(self._dns, ", ".join(status.dns_servers) or "Not applied")
        set_text(self._domains, ", ".join(status.dns_domains))
        self._domains.set_visible(bool(status.dns_domains))
        self._show_row("dns", bool(status.dns_servers or status.dns_domains))

        self._fill_routes(status.routes)
        self._show_row("routes", bool(status.routes))
        self._revealer.set_visible(bool(status.routes))

        banner = " ".join(status.banners)
        set_text(self._banner, banner)
        self._show_row("banner", bool(banner))

    def set_rates(self, rates: tuple[float, float] | None) -> None:
        if self._status is None:
            return
        rx_rate, tx_rate = rates if rates is not None else (None, None)
        self._rx.update(self._status.rx_bytes, rx_rate)
        self._tx.update(self._status.tx_bytes, tx_rate)
