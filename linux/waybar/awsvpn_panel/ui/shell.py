"""Layer-shell windows: one transparent backdrop for each monitor.

The backdrop on the selected monitor contains the panel. A click on a
backdrop closes the panel. This is the same structure that the peripheral
battery panel uses.
"""

from __future__ import annotations

from typing import Callable

import cairo
import gi

gi.require_version("GtkLayerShell", "0.1")
from gi.repository import Gdk, Gtk, GtkLayerShell  # noqa: E402

from ..hypr import Placement  # noqa: E402

NAMESPACE = "aws-vpn-panel"
_EDGES = (
    GtkLayerShell.Edge.TOP, GtkLayerShell.Edge.BOTTOM,
    GtkLayerShell.Edge.LEFT, GtkLayerShell.Edge.RIGHT,
)


def find_monitor(display: Gdk.Display, placement: Placement) -> Gdk.Monitor | None:
    """Find the GDK monitor with the origin that Hyprland reported."""
    monitors = [display.get_monitor(index) for index in range(display.get_n_monitors())]
    if placement.monitor_x is not None and placement.monitor_y is not None:
        for monitor in monitors:
            geometry = monitor.get_geometry()
            if (geometry.x, geometry.y) == (placement.monitor_x, placement.monitor_y):
                return monitor
    return display.get_primary_monitor() or (monitors[0] if monitors else None)


class PanelShell:
    def __init__(
        self,
        content: Gtk.Widget,
        placement: Placement,
        passive: bool,
        on_dismiss: Callable[[], None],
        on_interact: Callable[[], None],
    ) -> None:
        self._on_dismiss = on_dismiss
        self._on_interact = on_interact
        self._passive = passive
        self.windows: list[Gtk.Window] = []
        self.panel_window: Gtk.Window | None = None

        display = Gdk.Display.get_default()
        target = find_monitor(display, placement)
        for index in range(display.get_n_monitors()):
            monitor = display.get_monitor(index)
            is_target = monitor == target
            if passive and not is_target:
                continue
            window = self._backdrop(monitor, keyboard=is_target and not passive)
            if is_target:
                self._attach_panel(window, content, placement)
                self.panel_window = window
            self.windows.append(window)

    def _backdrop(self, monitor: Gdk.Monitor, keyboard: bool) -> Gtk.Window:
        window = Gtk.Window(type=Gtk.WindowType.TOPLEVEL)
        window.set_name("vpn-backdrop")
        window.set_visual(window.get_screen().get_rgba_visual())
        GtkLayerShell.init_for_window(window)
        GtkLayerShell.set_namespace(window, NAMESPACE)
        GtkLayerShell.set_monitor(window, monitor)
        GtkLayerShell.set_layer(window, GtkLayerShell.Layer.OVERLAY)
        # Cover the bar and the desktop. Reserve no screen space.
        GtkLayerShell.set_exclusive_zone(window, -1)
        for edge in _EDGES:
            GtkLayerShell.set_anchor(window, edge, True)
        GtkLayerShell.set_keyboard_mode(
            window,
            GtkLayerShell.KeyboardMode.EXCLUSIVE if keyboard else GtkLayerShell.KeyboardMode.NONE,
        )
        window.connect("key-press-event", self._on_key)

        overlay = Gtk.Overlay()
        backdrop = Gtk.EventBox()
        backdrop.connect("button-press-event", self._on_backdrop_press)
        overlay.add(backdrop)
        window.add(overlay)
        overlay.show_all()
        return window

    def _attach_panel(self, window: Gtk.Window, content: Gtk.Widget, placement: Placement) -> None:
        host = Gtk.EventBox()
        host.set_halign(Gtk.Align.END)
        host.set_valign(Gtk.Align.START)
        host.set_margin_top(placement.margin_top)
        host.set_margin_end(placement.margin_end)
        # Keep a click in the panel away from the backdrop.
        host.connect("button-press-event", self._on_panel_press)
        host.add(content)
        host.show()
        window.get_child().add_overlay(host)

    def _on_key(self, _window: Gtk.Window, event: Gdk.EventKey) -> bool:
        if event.keyval == Gdk.KEY_Escape:
            self._on_dismiss()
            return True
        self._on_interact()
        return False

    def _on_backdrop_press(self, *_args) -> bool:
        self._on_dismiss()
        return True

    def _on_panel_press(self, *_args) -> bool:
        self._on_interact()
        if self.panel_window is not None:
            focused = self.panel_window.get_focus()
            # A click on an empty area removes the focus from a field.
            if focused is not None and not isinstance(focused, Gtk.Entry):
                self.panel_window.set_focus(None)
        return True

    def present(self) -> None:
        for window in self.windows:
            window.show()
            if self._passive:
                # Let the pointer events go through the window.
                window.input_shape_combine_region(cairo.Region())
        if self.panel_window is not None and not isinstance(self.panel_window.get_focus(), Gtk.Entry):
            # Do not put the focus on a button. Enter must not disconnect.
            self.panel_window.set_focus(None)

    def destroy(self) -> None:
        for window in self.windows:
            window.destroy()
        self.windows = []
        self.panel_window = None
