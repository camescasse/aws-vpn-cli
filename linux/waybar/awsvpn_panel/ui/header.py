"""Header: status glyph, state title, profile, uptime, and the main action."""

from __future__ import annotations

from typing import Callable

from gi.repository import Gtk, Pango

from ..viewstate import ACTION_DISCONNECT, TONE_ACCENT, HeaderView
from .widgets import Button, add_classes, box, glyph, set_text, set_variant, text, toggle_class

_ACTION_LABELS = {ACTION_DISCONNECT: "Disconnect"}


class Header(Gtk.Box):
    def __init__(self, on_action: Callable[[], None]) -> None:
        super().__init__(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        add_classes(self, "header")

        self._glyph = glyph("", "status-glyph")
        self._title = text("", "title", ellipsize=Pango.EllipsizeMode.END)
        self._profile = text("", "profile", ellipsize=Pango.EllipsizeMode.END)
        self._dot = text("·", "dot")
        self._uptime = text("", "uptime")
        self._detail = text("", "detail")
        self._pill = text("", "pill")
        self._pill.set_valign(Gtk.Align.CENTER)

        self._subtitle = box(False, 8, "subtitle")
        for child in (self._profile, self._dot, self._uptime, self._detail, self._pill):
            self._subtitle.pack_start(child, False, False, 0)

        titles = box(True, 5)
        titles.set_valign(Gtk.Align.CENTER)
        titles.pack_start(self._title, False, False, 0)
        titles.pack_start(self._subtitle, False, False, 0)

        self._action = Button("", "danger", on_click=on_action)

        self.pack_start(self._glyph, False, False, 0)
        self.pack_start(titles, True, True, 0)
        self.pack_start(self._action, False, False, 0)
        self._show_uptime = False

    def update(self, view: HeaderView) -> None:
        set_text(self._glyph, view.glyph)
        set_variant(self._glyph, "tone-", view.tone)
        toggle_class(self._glyph, "pulsing", view.pulsing)
        set_text(self._title, view.title)

        self._show_uptime = view.show_uptime
        set_text(self._profile, view.profile)
        set_text(self._detail, view.detail)
        set_text(self._pill, view.mode)
        set_variant(self._pill, "tone-", TONE_ACCENT if view.mode == "FULL" else "")
        self._profile.set_visible(bool(view.profile))
        self._uptime.set_visible(view.show_uptime)
        self._detail.set_visible(bool(view.detail) and not view.show_uptime)
        self._dot.set_visible(bool(view.profile) and (view.show_uptime or bool(view.detail)))
        self._pill.set_visible(bool(view.mode))
        self._subtitle.set_visible(bool(view.profile or view.detail or view.mode or view.show_uptime))

        self._action.set_content(_ACTION_LABELS.get(view.action, "Cancel"))
        self._action.set_visible(bool(view.action))

    def set_uptime(self, value: str) -> None:
        if self._show_uptime:
            set_text(self._uptime, value)

    def set_busy(self, busy: bool) -> None:
        self._action.set_sensitive(not busy)
