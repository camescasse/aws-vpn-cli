"""Build the panel widgets off-screen. Skip when no display is available."""

import support  # noqa: F401  (sets sys.path)

import unittest
import warnings

try:
    import gi

    gi.require_version("Gtk", "3.0")
    gi.require_version("GtkLayerShell", "0.1")
    from gi.repository import Gtk

    HAVE_DISPLAY = bool(Gtk.init_check([])[0])
except (ImportError, ValueError):
    HAVE_DISPLAY = False

from awsvpn_panel import ipc
from awsvpn_panel.models import Status
from awsvpn_panel.profiles import Profile, ProfileConfig, ProfileSet
from awsvpn_panel.viewstate import ACTION_CONNECT, derive_view, profile_rows
from fake_daemon import SCENARIOS

PROFILES = ProfileSet(
    profiles=(
        Profile("corp", auth_mode="user-pass", remote="vpn.corp.example:1194", proto="tcp",
                config=ProfileConfig(no_dns=True)),
        Profile("manta", auth_mode="saml", proto="udp",
                remote="cvpn-endpoint-0f3d26f0b43dd1c7e.prod.clientvpn.us-west-2.amazonaws.com:443"),
    ),
    directory="/home/ana/.vpn",
)


class Handlers:
    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def on_header_action(self) -> None:
        self.calls.append(("header",))

    def on_dismiss_error(self) -> None:
        self.calls.append(("dismiss",))

    def on_open_sso(self) -> None:
        self.calls.append(("sso",))

    def on_submit_credentials(self, values) -> None:
        self.calls.append(("submit", dict(values)))

    def on_copy(self, value: str) -> bool:
        self.calls.append(("copy", value))
        return True

    def on_profile_action(self, action: str, name: str) -> None:
        self.calls.append(("profile", action, name))

    def on_refresh_profiles(self) -> None:
        self.calls.append(("refresh",))


def pump() -> None:
    # PyGObject uses a deprecated asyncio call on new Python versions.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        while Gtk.events_pending():
            Gtk.main_iteration()


@unittest.skipUnless(HAVE_DISPLAY, "GTK 3, gtk-layer-shell, and a display are necessary")
class PanelContentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from awsvpn_panel.ui import app

        cls.style_errors = app.load_styles()

    def setUp(self) -> None:
        from awsvpn_panel.ui.content import PanelContent

        self.handlers = Handlers()
        self.content = PanelContent(self.handlers)
        self.window = Gtk.OffscreenWindow()
        self.window.add(self.content)
        self.window.show()
        self.addCleanup(self.window.destroy)

    def show(self, scenario: str | None, offline=None, profiles: ProfileSet = PROFILES, **kwargs) -> Status | None:
        status = None
        if scenario:
            status = Status.from_json({"connected_since": "2026-06-01T12:00:00Z", **SCENARIOS[scenario]})
        view = derive_view(status, offline, "/run/aws-vpn-cli/daemon.sock", **kwargs)
        rows = profile_rows(profiles.profiles, None if offline else status, offline=offline is not None)
        self.content.render(view, status, rows, profiles, busy=False, loading=False)
        pump()
        return status

    def test_stylesheet_has_no_errors(self) -> None:
        self.assertEqual(self.style_errors, [])

    def test_width_is_fixed(self) -> None:
        from awsvpn_panel.ui.content import PANEL_WIDTH

        long_name = Profile("a-very-long-profile-name-" * 6, remote="host-" * 40 + ":443")
        self.show("connected", profiles=ProfileSet(profiles=(long_name,), directory="/x"))
        self.assertEqual(self.content.get_preferred_width(), (PANEL_WIDTH, PANEL_WIDTH))

    def test_connected_shows_telemetry(self) -> None:
        self.show("connected")
        self.content.tick("1h 02m 03s", (2048.0, 0.0))
        telemetry = self.content.telemetry
        self.assertTrue(telemetry.get_visible())
        self.assertEqual(telemetry._ip.get_text(), "10.101.0.168")
        self.assertEqual(telemetry._server.get_text(), "34.218.202.238:443")
        self.assertEqual(telemetry._routes_toggle._label.get_text(), "11 pushed")
        self.assertEqual(len(telemetry._route_grid.get_children()), 11)
        self.assertEqual(telemetry._rx._rate.get_text(), "2.0 KiB/s")
        self.assertEqual(telemetry._tx._rate.get_text(), "0 B/s")
        self.assertEqual(self.content.header._uptime.get_text(), "1h 02m 03s")
        self.assertTrue(self.content.get_style_context().has_class("frame-connected"))
        self.assertFalse(self.content.notices.get_visible())

    def test_routes_disclosure_and_copy(self) -> None:
        self.show("connected")
        telemetry = self.content.telemetry
        self.assertFalse(telemetry._revealer.get_reveal_child())
        telemetry._routes_toggle.clicked()
        self.assertTrue(telemetry._revealer.get_reveal_child())
        telemetry._copy.clicked()
        self.assertIn(("copy", "10.101.0.168"), self.handlers.calls)
        self.assertEqual(telemetry._copy._label.get_text(), "Copied")

    def test_disconnected_hides_telemetry_and_offers_connect(self) -> None:
        self.show("disconnected")
        self.assertFalse(self.content.telemetry.get_visible())
        self.assertFalse(self.content.header._action.get_visible())
        rows = self.content.profiles._rows
        self.assertEqual([row._button._label.get_text() for row in rows], ["Connect", "Connect"])
        rows[1]._button.clicked()
        self.assertIn(("profile", ACTION_CONNECT, "manta"), self.handlers.calls)

    def test_saml_card(self) -> None:
        self.show("saml")
        notices = self.content.notices
        self.assertTrue(notices.saml.get_visible())
        self.assertEqual(notices.saml._host.get_text(), "portal.sso.us-west-2.amazonaws.com")
        notices.saml._open.clicked()
        self.assertIn(("sso",), self.handlers.calls)
        self.assertFalse(notices.credentials.get_visible())

    def test_credentials_form_submits_on_enter(self) -> None:
        self.show("credentials")
        card = self.content.notices.credentials
        self.assertTrue(card.get_visible())
        self.assertEqual(list(card._entries), ["username", "password"])
        self.assertFalse(card._entries["password"].get_visibility())
        self.assertFalse(card._submit.get_sensitive())

        card._entries["username"].set_text("ana")
        card._entries["username"].activate()
        self.assertEqual(self.handlers.calls, [])
        card._entries["password"].set_text("s3cret")
        self.assertTrue(card._submit.get_sensitive())
        card._entries["password"].activate()
        self.assertEqual(self.handlers.calls, [("submit", {"username": "ana", "password": "s3cret"})])

    def test_challenge_form_and_secret_removal(self) -> None:
        self.show("mfa")
        card = self.content.notices.credentials
        self.assertEqual(list(card._entries), ["response"])
        self.assertTrue(card._entries["response"].get_visibility())
        self.assertEqual(card._title.get_text(), "Enter MFA code")
        entry = card._entries["response"]
        entry.set_text("123456")

        self.show("connected")
        self.assertFalse(card.get_visible())
        self.assertEqual(card._entries, {})

    def test_error_banner_and_dismiss(self) -> None:
        self.show("error")
        banner = self.content.notices.error
        self.assertTrue(banner.get_visible())
        self.assertEqual(banner._text.get_text(), "SAML authentication timed out after 120s")
        self.assertTrue(self.content.get_style_context().has_class("frame-error"))
        self.show("error", dismissed_error="SAML authentication timed out after 120s")
        self.assertFalse(banner.get_visible())
        self.assertFalse(self.content.get_style_context().has_class("frame-error"))

    def test_offline_card_disables_profiles(self) -> None:
        self.show(None, offline=ipc.DaemonOffline(ipc.NOT_RUNNING))
        card = self.content.notices.offline
        self.assertTrue(card.get_visible())
        self.assertEqual(card._socket.get_text(), "/run/aws-vpn-cli/daemon.sock")
        self.assertEqual(card._command.get_text(), "sudo systemctl start aws-vpn-cli.service")
        self.assertFalse(any(row._button.get_sensitive() for row in self.content.profiles._rows))

    def test_empty_profile_list(self) -> None:
        self.show("disconnected", profiles=ProfileSet(directory="/home/ana/.vpn"))
        self.assertTrue(self.content.profiles._empty.get_visible())
        self.assertEqual(self.content.profiles._empty.get_text(), "No .ovpn profiles in /home/ana/.vpn")

    def test_rows_update_in_place(self) -> None:
        self.show("disconnected")
        before = list(self.content.profiles._rows)
        self.show("connected")
        self.assertEqual(self.content.profiles._rows, before)
        labels = [row._button._label.get_text() for row in before]
        self.assertEqual(labels, ["Switch", "Disconnect"])


if __name__ == "__main__":
    unittest.main()
