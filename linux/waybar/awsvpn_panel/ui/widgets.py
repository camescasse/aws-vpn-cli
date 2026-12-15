"""Small GTK helpers that the panel sections share."""

from __future__ import annotations

from typing import Callable

from gi.repository import Gdk, Gtk, Pango


def add_classes(widget: Gtk.Widget, *names: str) -> Gtk.Widget:
    context = widget.get_style_context()
    for name in names:
        if name:
            context.add_class(name)
    return widget


def toggle_class(widget: Gtk.Widget, name: str, enabled: bool) -> None:
    context = widget.get_style_context()
    if enabled:
        context.add_class(name)
    else:
        context.remove_class(name)


def set_variant(widget: Gtk.Widget, prefix: str, value: str) -> None:
    """Keep one class with this prefix on the widget."""
    context = widget.get_style_context()
    wanted = f"{prefix}{value}" if value else ""
    for name in context.list_classes():
        if name.startswith(prefix) and name != wanted:
            context.remove_class(name)
    if wanted:
        context.add_class(wanted)


def set_text(label: Gtk.Label, text: str) -> None:
    """Set the label text only if it is different. This prevents redraws."""
    if label.get_text() != text:
        label.set_text(text)


# GTK measures two lines for a letter-spaced label that contains a space.
# A no-break space prevents this.
_LETTER_SPACED = frozenset({"pill", "field-label"})


def text(
    value: str = "",
    *classes: str,
    xalign: float = 0.0,
    wrap: bool = False,
    ellipsize: Pango.EllipsizeMode | None = None,
    selectable: bool = False,
) -> Gtk.Label:
    if _LETTER_SPACED.intersection(classes):
        value = value.replace(" ", "\u00a0")
    label = Gtk.Label(label=value, xalign=xalign)
    label.set_valign(Gtk.Align.CENTER)
    if wrap:
        label.set_line_wrap(True)
        label.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        # A small request lets the fixed panel width control the wrap.
        label.set_width_chars(1)
        label.set_max_width_chars(1)
    if ellipsize is not None:
        label.set_ellipsize(ellipsize)
    if selectable:
        label.set_selectable(True)
        label.set_can_focus(False)
    return add_classes(label, *classes)


def glyph(char: str, *classes: str) -> Gtk.Label:
    label = Gtk.Label(label=char)
    label.set_valign(Gtk.Align.CENTER)
    return add_classes(label, "glyph", *classes)


def box(vertical: bool = False, spacing: int = 0, *classes: str) -> Gtk.Box:
    orientation = Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL
    return add_classes(Gtk.Box(orientation=orientation, spacing=spacing), *classes)


def rule() -> Gtk.Box:
    return box(False, 0, "rule")


def _use_pointer_cursor(button: Gtk.Button) -> None:
    window = button.get_event_window()
    if window is not None:
        window.set_cursor(Gdk.Cursor.new_from_name(button.get_display(), "pointer"))


class Button(Gtk.Button):
    """Button with an optional glyph and an optional text."""

    def __init__(
        self,
        label: str = "",
        *classes: str,
        icon: str = "",
        tooltip: str = "",
        icon_last: bool = False,
        on_click: Callable[[], None] | None = None,
    ) -> None:
        super().__init__()
        self._icon = glyph(icon)
        self._label = Gtk.Label(label=label)
        content = box(False, 7)
        content.set_halign(Gtk.Align.CENTER)
        order = (self._label, self._icon) if icon_last else (self._icon, self._label)
        for child in order:
            content.pack_start(child, False, False, 0)
        self.add(content)
        content.show()
        self._icon.set_no_show_all(True)
        self._label.set_no_show_all(True)
        self.set_content(label, icon)
        self.set_valign(Gtk.Align.CENTER)
        add_classes(self, *classes)
        if tooltip:
            self.set_tooltip_text(tooltip)
        if on_click is not None:
            self.connect("clicked", lambda _button: on_click())
        self.connect("realize", _use_pointer_cursor)

    def set_content(self, label: str | None = None, icon: str | None = None) -> None:
        if label is not None:
            set_text(self._label, label)
            self._label.set_visible(bool(label))
        if icon is not None:
            set_text(self._icon, icon)
            self._icon.set_visible(bool(icon))
