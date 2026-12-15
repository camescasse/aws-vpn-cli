"""Profile list with one action for each profile."""

from __future__ import annotations

from typing import Callable

from gi.repository import Gtk, Pango

from .. import glyphs
from ..viewstate import (
    ACTION_CANCEL, ACTION_CONNECT, ACTION_DISCONNECT, ACTION_SWITCH, ProfileRowView,
)
from .widgets import Button, add_classes, box, set_text, set_variant, text

LIST_MAX_HEIGHT = 252
_ACTION_CLASS = {
    ACTION_CONNECT: "go", ACTION_SWITCH: "go", ACTION_DISCONNECT: "danger", ACTION_CANCEL: "danger",
}


class _ProfileRow(Gtk.Box):
    def __init__(self, view: ProfileRowView, on_action: Callable[[str, str], None]) -> None:
        super().__init__(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        add_classes(self, "profile-row")
        self._view = view
        self._on_action = on_action
        self.layout_key = (view.name, view.badges, view.endpoint, view.summary, view.tooltip)

        self._marker = box(False, 0, "marker")
        self._marker.set_valign(Gtk.Align.START)
        self._marker.set_halign(Gtk.Align.CENTER)
        self._marker.set_margin_top(5)

        name_line = box(False, 8)
        name_line.pack_start(text(view.name, "profile-name", ellipsize=Pango.EllipsizeMode.END), False, False, 0)
        for badge in view.badges:
            pill = text(badge.text, "pill")
            set_variant(pill, "tone-", badge.tone if badge.tone != "muted" else "")
            name_line.pack_start(pill, False, False, 0)

        details = box(True, 3)
        details.set_valign(Gtk.Align.CENTER)
        details.pack_start(name_line, False, False, 0)
        if view.endpoint:
            details.pack_start(text(view.endpoint, "profile-meta", ellipsize=Pango.EllipsizeMode.END), False, False, 0)
        if view.summary:
            details.pack_start(
                text(view.summary, "profile-meta", "config", ellipsize=Pango.EllipsizeMode.END), False, False, 0
            )
        if view.tooltip:
            details.pack_start(text(view.tooltip, "profile-meta", ellipsize=Pango.EllipsizeMode.END), False, False, 0)
            self.set_tooltip_text(view.tooltip)

        self._button = Button("", on_click=self._clicked)
        self.pack_start(self._marker, False, False, 0)
        self.pack_start(details, True, True, 0)
        self.pack_start(self._button, False, False, 0)
        self.show_all()
        self.update(view)

    def _clicked(self) -> None:
        if self._view.action:
            self._on_action(self._view.action, self._view.name)

    def update(self, view: ProfileRowView) -> None:
        self._view = view
        context = self._marker.get_style_context()
        for name in ("on", "pending", "off", "invalid"):
            context.remove_class(name)
        context.add_class(view.marker)
        if view.marker == "pending":
            context.add_class("pulsing")
        else:
            context.remove_class("pulsing")

        self._button.set_content(view.action_label)
        button_context = self._button.get_style_context()
        for name in ("go", "danger"):
            button_context.remove_class(name)
        if view.action in _ACTION_CLASS:
            button_context.add_class(_ACTION_CLASS[view.action])
        self._button.set_sensitive(view.enabled)


class ProfileList(Gtk.Box):
    def __init__(self, on_action: Callable[[str, str], None], on_refresh: Callable[[], None]) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        add_classes(self, "profiles")
        self._on_action = on_action
        self._rows: list[_ProfileRow] = []

        head = box(False, 8, "section-head")
        head.pack_start(text("PROFILES", "field-label"), True, True, 0)
        self._refresh = Button("", "ghost", icon=glyphs.REFRESH, tooltip="Reload profiles", on_click=on_refresh)
        head.pack_start(self._refresh, False, False, 0)

        self._list = box(True, 0)
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_max_content_height(LIST_MAX_HEIGHT)
        scroller.set_propagate_natural_height(True)
        scroller.add(self._list)

        self._empty = text("", "empty", wrap=True)
        self._warning = text("", "warning", wrap=True)

        self.pack_start(head, False, False, 0)
        self.pack_start(scroller, False, False, 0)
        self.pack_start(self._empty, False, False, 0)
        self.pack_start(self._warning, False, False, 0)
        self._scroller = scroller

    def update(
        self, rows: tuple[ProfileRowView, ...], directory: str, warning: str, loading: bool
    ) -> None:
        keys = [(r.name, r.badges, r.endpoint, r.summary, r.tooltip) for r in rows]
        if keys != [row.layout_key for row in self._rows]:
            for row in self._rows:
                row.destroy()
            self._rows = [_ProfileRow(view, self._on_action) for view in rows]
            for row in self._rows:
                self._list.pack_start(row, False, False, 0)
        else:
            for row, view in zip(self._rows, rows):
                row.update(view)

        self._scroller.set_visible(bool(rows))
        self._refresh.set_sensitive(not loading)
        if rows or loading:
            self._empty.set_visible(False)
        else:
            set_text(self._empty, f"No .ovpn profiles in {directory}")
            self._empty.set_visible(True)
        set_text(self._warning, warning)
        self._warning.set_visible(bool(warning))
