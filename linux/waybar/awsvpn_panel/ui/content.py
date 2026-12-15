"""Panel body: the sections in their order, with a fixed width."""

from __future__ import annotations

from typing import Mapping, Protocol

from gi.repository import Gtk

from ..models import Status
from ..profiles import ProfileSet
from ..viewstate import PanelView, ProfileRowView
from .header import Header
from .notices import Notices
from .profile_list import ProfileList
from .telemetry import Telemetry
from .widgets import rule, set_variant

PANEL_WIDTH = 460


class PanelHandlers(Protocol):
    """Callbacks from the widgets to the application."""

    def on_header_action(self) -> None: ...
    def on_dismiss_error(self) -> None: ...
    def on_open_sso(self) -> None: ...
    def on_submit_credentials(self, values: Mapping[str, str]) -> None: ...
    def on_copy(self, value: str) -> bool: ...
    def on_profile_action(self, action: str, name: str) -> None: ...
    def on_refresh_profiles(self) -> None: ...


class PanelContent(Gtk.Box):
    def __init__(self, handlers: PanelHandlers) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        self.set_name("vpn-panel")
        self.header = Header(handlers.on_header_action)
        self.notices = Notices(
            handlers.on_dismiss_error, handlers.on_open_sso,
            handlers.on_submit_credentials, handlers.on_copy,
        )
        self.telemetry = Telemetry(handlers.on_copy)
        self.profiles = ProfileList(handlers.on_profile_action, handlers.on_refresh_profiles)
        self._telemetry_rule = rule()

        self.pack_start(self.header, False, False, 0)
        self.pack_start(self.notices, False, False, 0)
        self.pack_start(self._telemetry_rule, False, False, 0)
        self.pack_start(self.telemetry, False, False, 0)
        self.pack_start(rule(), False, False, 0)
        self.pack_start(self.profiles, False, False, 0)
        self.show_all()

    def do_get_preferred_width(self) -> tuple[int, int]:
        # A long value must not make the panel wider. The labels shorten.
        return PANEL_WIDTH, PANEL_WIDTH

    def render(
        self,
        view: PanelView,
        status: Status | None,
        rows: tuple[ProfileRowView, ...],
        profiles: ProfileSet,
        busy: bool,
        loading: bool,
    ) -> None:
        set_variant(self, "frame-", view.frame)
        self.header.update(view.header)
        self.header.set_busy(busy)
        self.notices.update(view, bool(status and status.auth_url), busy)
        self._telemetry_rule.set_visible(view.show_telemetry)
        self.telemetry.set_visible(view.show_telemetry)
        if view.show_telemetry and status is not None:
            self.telemetry.update(status)
        self.profiles.update(rows, profiles.directory, profiles.warning, loading)

    def tick(self, uptime: str, rates: tuple[float, float] | None) -> None:
        self.header.set_uptime(uptime)
        self.telemetry.set_rates(rates)
