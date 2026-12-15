"""Contextual cards: error, daemon offline, browser sign-in, credentials."""

from __future__ import annotations

from typing import Callable, Mapping

from gi.repository import GLib, Gtk, Pango

from .. import glyphs
from ..viewstate import CredentialForm, OfflineView, PanelView, auth_request_ready
from .widgets import Button, add_classes, box, glyph, set_text, text


class CopyButton(Button):
    """Ghost button that copies a text and confirms the copy for a moment."""

    def __init__(self, on_copy: Callable[[str], bool], label: str = "Copy", tooltip: str = "") -> None:
        super().__init__(label, "ghost", icon=glyphs.COPY, tooltip=tooltip, on_click=self._copy)
        self._on_copy = on_copy
        self._idle_label = label
        self._value = ""
        self._timer = 0
        self.connect("destroy", lambda _widget: self._cancel_timer())

    def set_value(self, value: str) -> None:
        self._value = value

    def _copy(self) -> None:
        if not self._value or not self._on_copy(self._value):
            return
        self.set_content("Copied" if self._idle_label else "", glyphs.CHECK)
        self.get_style_context().add_class("confirmed")
        self._cancel_timer()
        self._timer = GLib.timeout_add(1500, self._restore)

    def _restore(self) -> bool:
        self._timer = 0
        self.set_content(self._idle_label, glyphs.COPY)
        self.get_style_context().remove_class("confirmed")
        return GLib.SOURCE_REMOVE

    def _cancel_timer(self) -> None:
        if self._timer:
            GLib.source_remove(self._timer)
            self._timer = 0


class ErrorBanner(Gtk.Box):
    def __init__(self, on_dismiss: Callable[[], None]) -> None:
        super().__init__(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        add_classes(self, "notice", "error")
        icon = glyph(glyphs.ALERT)
        icon.set_valign(Gtk.Align.START)
        self._text = text("", "notice-text", wrap=True, selectable=True)
        close = Button("", "ghost", icon=glyphs.CLOSE, tooltip="Dismiss", on_click=on_dismiss)
        close.set_valign(Gtk.Align.START)
        self.pack_start(icon, False, False, 0)
        self.pack_start(self._text, True, True, 0)
        self.pack_start(close, False, False, 0)

    def update(self, message: str) -> None:
        set_text(self._text, message)
        self.set_visible(bool(message))


class OfflineCard(Gtk.Box):
    def __init__(self, on_copy: Callable[[str], bool]) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        add_classes(self, "notice", "offline")
        self._detail = text("", "notice-title", wrap=True)
        self._socket = text("", "notice-sub", ellipsize=Pango.EllipsizeMode.MIDDLE, selectable=True)
        self._command = text("", "code", ellipsize=Pango.EllipsizeMode.END, selectable=True)
        self._copy = CopyButton(on_copy, label="", tooltip="Copy command")
        command = box(False, 6, "command")
        command.pack_start(self._command, True, True, 0)
        command.pack_start(self._copy, False, False, 0)
        self.pack_start(self._detail, False, False, 0)
        self.pack_start(self._socket, False, False, 0)
        self.pack_start(command, False, False, 2)

    def update(self, view: OfflineView | None) -> None:
        self.set_visible(view is not None)
        if view is None:
            return
        set_text(self._detail, view.detail)
        set_text(self._socket, view.socket_path)
        set_text(self._command, view.hint_command)
        self._copy.set_value(view.hint_command)


class SamlCard(Gtk.Box):
    def __init__(self, on_open: Callable[[], None]) -> None:
        super().__init__(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        add_classes(self, "notice", "auth")
        self._host = text("", "notice-sub", ellipsize=Pango.EllipsizeMode.MIDDLE)
        labels = box(True, 3)
        labels.set_valign(Gtk.Align.CENTER)
        labels.pack_start(text("Continue in your browser", "notice-title", ellipsize=Pango.EllipsizeMode.END), False, False, 0)
        labels.pack_start(self._host, False, False, 0)
        self._open = Button("Open SSO Sign-In", "primary", icon=glyphs.OPEN_EXTERNAL, on_click=on_open)
        self.pack_start(labels, True, True, 0)
        self.pack_start(self._open, False, False, 0)

    def update(self, host: str | None, has_url: bool) -> None:
        self.set_visible(host is not None)
        if host is None:
            return
        set_text(self._host, host)
        self._host.set_visible(bool(host))
        self._open.set_sensitive(has_url)


class CredentialCard(Gtk.Box):
    """Inline form for a user name and password, or one challenge response."""

    def __init__(self, on_submit: Callable[[Mapping[str, str]], None]) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        add_classes(self, "notice", "auth")
        self._on_submit = on_submit
        self._form: CredentialForm | None = None
        self._entries: dict[str, Gtk.Entry] = {}
        self._title = text("", "notice-title", wrap=True)
        self._fields = box(True, 10)
        self._submit = Button("", "primary", on_click=self._send)
        self._submit.set_halign(Gtk.Align.END)
        self.pack_start(self._title, False, False, 0)
        self.pack_start(self._fields, False, False, 0)
        self.pack_start(self._submit, False, False, 0)

    def update(self, form: CredentialForm | None, busy: bool) -> None:
        if form is None:
            self._clear()
            self.set_visible(False)
            return
        if self._form is None or self._form.key != form.key:
            self._build(form)
        self.set_visible(True)
        self._fields.set_sensitive(not busy)
        self._refresh_submit(busy)

    def _clear(self) -> None:
        # Do not keep a secret in a hidden widget.
        for entry in self._entries.values():
            entry.set_text("")
        for child in self._fields.get_children():
            child.destroy()
        self._entries = {}
        self._form = None

    def _build(self, form: CredentialForm) -> None:
        self._clear()
        self._form = form
        set_text(self._title, form.title)
        self._title.set_visible(bool(form.title))
        self._submit.set_content(form.submit_label)
        labelled = len(form.fields) > 1
        for field in form.fields:
            entry = Gtk.Entry()
            entry.set_hexpand(True)
            entry.set_activates_default(False)
            entry.connect("changed", lambda _entry: self._refresh_submit(False))
            entry.connect("activate", self._on_activate)
            row = box(False, 4)
            row.pack_start(entry, True, True, 0)
            if field.secret:
                entry.set_visibility(False)
                entry.set_invisible_char("•")
                entry.set_input_purpose(Gtk.InputPurpose.PASSWORD)
                row.pack_start(self._reveal_button(entry), False, False, 0)
            group = box(True, 5)
            if labelled:
                group.pack_start(text(field.label.upper(), "field-label"), False, False, 0)
            group.pack_start(row, False, False, 0)
            self._fields.pack_start(group, False, False, 0)
            self._entries[field.key] = entry
        self._fields.show_all()
        first = next(iter(self._entries.values()), None)
        if first is not None:
            GLib.idle_add(self._focus, first)

    @staticmethod
    def _focus(entry: Gtk.Entry) -> bool:
        if entry.get_mapped():
            entry.grab_focus()
        return GLib.SOURCE_REMOVE

    @staticmethod
    def _reveal_button(entry: Gtk.Entry) -> Button:
        button = Button("", "ghost", icon=glyphs.EYE, tooltip="Show")

        def toggle(_button: Gtk.Button) -> None:
            visible = not entry.get_visibility()
            entry.set_visibility(visible)
            button.set_content(icon=glyphs.EYE_OFF if visible else glyphs.EYE)
            button.set_tooltip_text("Hide" if visible else "Show")

        button.connect("clicked", toggle)
        return button

    def _values(self) -> dict[str, str]:
        return {key: entry.get_text() for key, entry in self._entries.items()}

    def _refresh_submit(self, busy: bool) -> None:
        ready = self._form is not None and auth_request_ready(self._form, self._values())
        self._submit.set_sensitive(ready and not busy and self._fields.get_sensitive())

    def _on_activate(self, entry: Gtk.Entry) -> None:
        entries = list(self._entries.values())
        position = entries.index(entry)
        # Enter moves to the next empty field, then sends the form.
        for following in entries[position + 1:]:
            if not following.get_text():
                following.grab_focus()
                return
        self._send()

    def _send(self) -> None:
        if self._form is None or not auth_request_ready(self._form, self._values()):
            return
        self._on_submit(self._values())


class Notices(Gtk.Box):
    """Stack of the cards that apply to the current state."""

    def __init__(
        self,
        on_dismiss_error: Callable[[], None],
        on_open_sso: Callable[[], None],
        on_submit: Callable[[Mapping[str, str]], None],
        on_copy: Callable[[str], bool],
    ) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        add_classes(self, "notices")
        self.error = ErrorBanner(on_dismiss_error)
        self.offline = OfflineCard(on_copy)
        self.saml = SamlCard(on_open_sso)
        self.credentials = CredentialCard(on_submit)
        for card in (self.error, self.offline, self.saml, self.credentials):
            self.pack_start(card, False, False, 0)

    def update(self, view: PanelView, has_auth_url: bool, busy: bool) -> None:
        self.error.update(view.error)
        self.offline.update(view.offline)
        self.saml.update(view.saml_host, has_auth_url)
        self.credentials.update(view.credentials, busy)
        self.set_visible(bool(
            view.error or view.offline or view.saml_host is not None or view.credentials
        ))
