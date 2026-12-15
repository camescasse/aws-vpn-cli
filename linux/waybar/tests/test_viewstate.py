import support  # noqa: F401  (sets sys.path)

import unittest
from datetime import datetime, timezone

from awsvpn_panel import glyphs, ipc, viewstate as vs
from awsvpn_panel.ipc import DaemonOffline
from awsvpn_panel.models import Status
from awsvpn_panel.profiles import Profile, ProfileConfig

SINCE = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
SOCKET = "/run/aws-vpn-cli/daemon.sock"


def connected(**overrides) -> Status:
    values = dict(
        state="connected", session_id="s1", profile="manta", auth_mode="saml",
        tunnel_ip="10.101.0.168", tunnel_mode="split", connected_since=SINCE,
    )
    values.update(overrides)
    return Status(**values)


class DeriveViewTests(unittest.TestCase):
    def test_connected_split(self) -> None:
        view = vs.derive_view(connected())
        self.assertEqual(view.frame, vs.FRAME_CONNECTED)
        self.assertEqual(view.header.title, "Connected")
        self.assertEqual(view.header.glyph, glyphs.SHIELD_CHECK)
        self.assertEqual(view.header.tone, vs.TONE_ACCENT)
        self.assertFalse(view.header.pulsing)
        self.assertEqual(view.header.profile, "manta")
        self.assertEqual(view.header.mode, "SPLIT")
        self.assertTrue(view.header.show_uptime)
        self.assertEqual(view.header.action, vs.ACTION_DISCONNECT)
        self.assertTrue(view.show_telemetry)
        self.assertIsNone(view.saml_host)
        self.assertIsNone(view.credentials)
        self.assertIsNone(view.offline)

    def test_connected_full_uses_lock_glyph(self) -> None:
        view = vs.derive_view(connected(tunnel_mode="full"))
        self.assertEqual(view.header.glyph, glyphs.SHIELD_LOCK)
        self.assertEqual(view.header.mode, "FULL")

    def test_disconnected_is_quiet(self) -> None:
        view = vs.derive_view(Status())
        self.assertEqual(view.frame, vs.FRAME_IDLE)
        self.assertEqual(view.header.title, "Disconnected")
        self.assertEqual(view.header.tone, vs.TONE_MUTED)
        self.assertEqual(view.header.action, "")
        self.assertEqual(view.header.profile, "")
        self.assertFalse(view.show_telemetry)
        self.assertEqual(view.error, "")

    def test_disconnected_hides_stale_profile(self) -> None:
        view = vs.derive_view(Status(state="disconnected", profile="manta"))
        self.assertEqual(view.header.profile, "")

    def test_transitional_states(self) -> None:
        expected = {
            "connecting": ("Connecting…", vs.ACTION_CANCEL, False),
            "authenticating": ("Authenticating…", vs.ACTION_CANCEL, False),
            "configuring": ("Configuring tunnel…", vs.ACTION_CANCEL, True),
            "reconnecting": ("Reconnecting…", vs.ACTION_DISCONNECT, True),
            "disconnecting": ("Disconnecting…", "", False),
        }
        for state, (title, action, telemetry) in expected.items():
            view = vs.derive_view(Status(state=state, profile="manta", session_id="s1"))
            self.assertEqual(view.header.title, title, state)
            self.assertEqual(view.header.action, action, state)
            self.assertTrue(view.header.pulsing, state)
            self.assertEqual(view.show_telemetry, telemetry, state)
            self.assertFalse(view.header.show_uptime, state)
            self.assertEqual(view.frame, vs.FRAME_IDLE, state)

    def test_awaiting_auth_shows_saml_card(self) -> None:
        view = vs.derive_view(Status(
            state="awaiting_auth", session_id="s1", profile="manta", auth_mode="saml",
            auth_url="https://portal.sso.us-west-2.amazonaws.com/saml?x=1&y=2",
        ))
        self.assertEqual(view.header.title, "Sign-in required")
        self.assertEqual(view.header.detail, "SAML")
        self.assertEqual(view.saml_host, "portal.sso.us-west-2.amazonaws.com")
        self.assertIsNone(view.credentials)

    def test_awaiting_auth_without_url_still_shows_card(self) -> None:
        view = vs.derive_view(Status(state="awaiting_auth", session_id="s1", profile="manta"))
        self.assertEqual(view.saml_host, "")

    def test_unknown_state_falls_back_to_disconnected(self) -> None:
        self.assertEqual(vs.derive_view(Status(state="warp")).header.title, "Disconnected")

    def test_error_banner_and_dismissal(self) -> None:
        failed = Status(state="disconnected", last_error="SAML timed out")
        view = vs.derive_view(failed)
        self.assertEqual(view.error, "SAML timed out")
        self.assertEqual(view.frame, vs.FRAME_ERROR)

        dismissed = vs.derive_view(failed, dismissed_error="SAML timed out")
        self.assertEqual(dismissed.error, "")
        self.assertEqual(dismissed.frame, vs.FRAME_IDLE)

        again = vs.derive_view(Status(last_error="auth failed"), dismissed_error="SAML timed out")
        self.assertEqual(again.error, "auth failed")

    def test_action_error_has_priority(self) -> None:
        view = vs.derive_view(Status(last_error="old"), action_error="profile not found")
        self.assertEqual(view.error, "profile not found")

    def test_connected_keeps_accent_frame_with_error(self) -> None:
        view = vs.derive_view(connected(last_error="renegotiation was slow"))
        self.assertEqual(view.frame, vs.FRAME_CONNECTED)
        self.assertEqual(view.error, "renegotiation was slow")


class OfflineTests(unittest.TestCase):
    def test_not_running(self) -> None:
        view = vs.derive_view(None, DaemonOffline(ipc.NOT_RUNNING), socket_path=SOCKET)
        self.assertEqual(view.header.title, "Daemon offline")
        self.assertEqual(view.header.tone, vs.TONE_RED)
        self.assertEqual(view.frame, vs.FRAME_ERROR)
        self.assertEqual(view.offline.socket_path, SOCKET)
        self.assertEqual(view.offline.hint_command, "sudo systemctl start aws-vpn-cli.service")
        self.assertFalse(view.show_telemetry)

    def test_permission_hint_names_the_group_install(self) -> None:
        view = vs.offline_view(DaemonOffline(ipc.PERMISSION), SOCKET)
        self.assertIn("cannot open", view.detail)
        self.assertIn("service install --group", view.hint_command)

    def test_other_failure_uses_detail(self) -> None:
        view = vs.offline_view(DaemonOffline(ipc.FAILED, "HTTP 503"), SOCKET)
        self.assertEqual(view.detail, "HTTP 503")
        self.assertEqual(view.hint_command, "systemctl status aws-vpn-cli.service")
        self.assertIn("time", vs.offline_view(DaemonOffline(ipc.TIMEOUT), SOCKET).detail)

    def test_offline_overrides_a_stale_status(self) -> None:
        view = vs.derive_view(connected(), DaemonOffline(ipc.CLOSED), socket_path=SOCKET)
        self.assertIsNotNone(view.offline)
        self.assertFalse(view.show_telemetry)

    def test_no_data_is_offline(self) -> None:
        self.assertIsNotNone(vs.derive_view(None).offline)


class CredentialTests(unittest.TestCase):
    def test_username_and_password_form(self) -> None:
        status = Status(state="awaiting_credentials", session_id="s1", profile="corp")
        form = vs.credential_form(status)
        self.assertEqual(form.title, "")
        self.assertEqual([(f.key, f.secret) for f in form.fields], [("username", False), ("password", True)])
        self.assertEqual(form.submit_label, "Sign In")

        request = vs.build_auth_request(status, {"username": "ana", "password": "s3cret"})
        self.assertEqual(request, {"session_id": "s1", "username": "ana", "password": "s3cret"})

    def test_mfa_challenge_with_echo(self) -> None:
        status = Status(
            state="awaiting_credentials", session_id="s1", profile="corp",
            challenge_prompt="Enter MFA code: ", challenge_echo=True,
        )
        form = vs.credential_form(status)
        self.assertEqual(form.title, "Enter MFA code")
        self.assertEqual(len(form.fields), 1)
        self.assertFalse(form.fields[0].secret)
        self.assertEqual(vs.build_auth_request(status, {"response": "123456"}), {"session_id": "s1", "password": "123456"})

    def test_challenge_without_echo_is_masked(self) -> None:
        status = Status(state="awaiting_credentials", session_id="s1", challenge_prompt="PIN")
        self.assertTrue(vs.credential_form(status).fields[0].secret)

    def test_key_passphrase_goes_in_both_fields(self) -> None:
        status = Status(state="awaiting_credentials", session_id="s1", challenge_prompt="Private key passphrase")
        request = vs.build_auth_request(status, {"response": "open sesame"})
        self.assertEqual(request, {"session_id": "s1", "password": "open sesame", "key_passphrase": "open sesame"})

    def test_form_key_changes_with_prompt(self) -> None:
        first = vs.credential_form(Status(state="awaiting_credentials", session_id="s1"))
        second = vs.credential_form(Status(state="awaiting_credentials", session_id="s1", challenge_prompt="MFA"))
        self.assertNotEqual(first.key, second.key)

    def test_no_form_in_other_states(self) -> None:
        self.assertIsNone(vs.credential_form(connected()))

    def test_ready_needs_all_fields(self) -> None:
        form = vs.credential_form(Status(state="awaiting_credentials", session_id="s1"))
        self.assertFalse(vs.auth_request_ready(form, {"username": "ana", "password": ""}))
        self.assertTrue(vs.auth_request_ready(form, {"username": "ana", "password": " "}))


class ProfileRowTests(unittest.TestCase):
    PROFILES = (
        Profile("corp", auth_mode="user-pass", remote="vpn.corp.example:1194", proto="tcp",
                config=ProfileConfig(no_dns=True, saml_port=35002)),
        Profile("manta", auth_mode="saml", proto="udp",
                remote="cvpn-endpoint-0f3d26f0b43dd1c7e.prod.clientvpn.us-west-2.amazonaws.com:443",
                config=ProfileConfig(dns_domains=("corp.internal", "prod.aws", "x.dev"), timeout_sec=90)),
        Profile("broken", error="invalid profile: no remote"),
    )

    def rows(self, status, **kwargs) -> dict:
        return {row.name: row for row in vs.profile_rows(self.PROFILES, status, **kwargs)}

    def test_idle_rows_offer_connect(self) -> None:
        rows = self.rows(Status())
        self.assertEqual((rows["manta"].action, rows["manta"].action_label), (vs.ACTION_CONNECT, "Connect"))
        self.assertTrue(rows["manta"].enabled)
        self.assertEqual(rows["manta"].marker, vs.MARKER_OFF)

    def test_connected_row_and_switch(self) -> None:
        rows = self.rows(connected())
        self.assertEqual(rows["manta"].marker, vs.MARKER_ON)
        self.assertEqual(rows["manta"].action, vs.ACTION_DISCONNECT)
        self.assertEqual((rows["corp"].action, rows["corp"].action_label), (vs.ACTION_SWITCH, "Switch"))
        self.assertTrue(rows["corp"].enabled)

    def test_pending_row_offers_cancel(self) -> None:
        rows = self.rows(Status(state="awaiting_auth", profile="manta", session_id="s1"))
        self.assertEqual(rows["manta"].marker, vs.MARKER_PENDING)
        self.assertEqual((rows["manta"].action, rows["manta"].action_label), (vs.ACTION_CANCEL, "Cancel"))

    def test_disconnecting_blocks_all_actions(self) -> None:
        rows = self.rows(Status(state="disconnecting", profile="manta", session_id="s1"))
        self.assertEqual(rows["manta"].action_label, "Stopping…")
        self.assertFalse(rows["manta"].enabled)
        self.assertFalse(rows["corp"].enabled)

    def test_invalid_profile_cannot_connect(self) -> None:
        row = self.rows(Status())["broken"]
        self.assertEqual(row.marker, vs.MARKER_INVALID)
        self.assertFalse(row.enabled)
        self.assertEqual(row.badges, (vs.Badge("INVALID", vs.TONE_RED),))
        self.assertEqual(row.tooltip, "invalid profile: no remote")

    def test_offline_and_busy_disable_actions(self) -> None:
        self.assertFalse(self.rows(None, offline=True)["manta"].enabled)
        self.assertFalse(self.rows(Status(), busy=True)["manta"].enabled)

    def test_badges_and_summaries(self) -> None:
        rows = self.rows(Status())
        self.assertEqual([b.text for b in rows["manta"].badges], ["SAML", "SPLIT DNS"])
        self.assertEqual([b.text for b in rows["corp"].badges], ["AD", "DNS OFF"])
        self.assertEqual(rows["manta"].endpoint, "udp · us-west-2 · cvpn-endpoint-0f3d26f0b43dd1c7e")
        self.assertEqual(rows["corp"].endpoint, "tcp · vpn.corp.example:1194")
        self.assertEqual(rows["manta"].summary, "dns corp.internal, prod.aws +1 · timeout 90s")
        self.assertEqual(rows["corp"].summary, "saml port 35002")

    def test_describe_remote_with_random_hostname_prefix(self) -> None:
        remote = "abc123.cvpn-endpoint-0aa.prod.clientvpn.eu-central-1.amazonaws.com:443"
        self.assertEqual(vs.describe_remote(remote), "eu-central-1 · cvpn-endpoint-0aa")
        self.assertEqual(vs.describe_remote(""), "")

    def test_auth_mode_labels(self) -> None:
        self.assertEqual(vs.auth_mode_label("mutual-tls+saml"), "MTLS + SAML")
        self.assertEqual(vs.auth_mode_label("custom"), "CUSTOM")
        self.assertEqual(vs.auth_mode_label(""), "")


class RateMeterTests(unittest.TestCase):
    def test_first_sample_has_no_rate(self) -> None:
        meter = vs.RateMeter()
        self.assertIsNone(meter.rates(0.0))
        meter.update("s1", 1000, 500, 10.0)
        self.assertIsNone(meter.rates(10.5))

    def test_rate_from_two_samples(self) -> None:
        meter = vs.RateMeter()
        meter.update("s1", 1000, 500, 10.0)
        meter.update("s1", 5000, 1500, 12.0)
        self.assertEqual(meter.rates(12.1), (2000.0, 500.0))

    def test_same_counters_keep_the_last_rate(self) -> None:
        meter = vs.RateMeter()
        meter.update("s1", 1000, 500, 10.0)
        meter.update("s1", 5000, 1500, 12.0)
        meter.update("s1", 5000, 1500, 13.0)
        self.assertEqual(meter.rates(13.0), (2000.0, 500.0))

    def test_rate_is_zero_when_no_event_comes(self) -> None:
        meter = vs.RateMeter(stale_after=5.0)
        meter.update("s1", 1000, 500, 10.0)
        meter.update("s1", 5000, 1500, 12.0)
        self.assertEqual(meter.rates(17.5), (0.0, 0.0))

    def test_idle_time_counts_in_the_next_rate(self) -> None:
        meter = vs.RateMeter()
        meter.update("s1", 0, 0, 0.0)
        meter.update("s1", 1000, 0, 2.0)
        meter.update("s1", 3000, 0, 12.0)
        self.assertEqual(meter.rates(12.0), (200.0, 0.0))

    def test_new_session_or_smaller_counter_resets(self) -> None:
        meter = vs.RateMeter()
        meter.update("s1", 1000, 500, 10.0)
        meter.update("s1", 5000, 1500, 12.0)
        meter.update("s2", 100, 100, 13.0)
        self.assertIsNone(meter.rates(13.0))
        meter.update("s2", 300, 100, 14.0)
        self.assertEqual(meter.rates(14.0), (200.0, 0.0))
        meter.update("s2", 10, 100, 15.0)
        self.assertIsNone(meter.rates(15.0))


class AuthOpenGuardTests(unittest.TestCase):
    AWAITING = Status(state="awaiting_auth", session_id="s1", profile="manta", auth_url="https://idp/a")

    def test_no_open_when_not_armed(self) -> None:
        guard = vs.AuthOpenGuard()
        self.assertFalse(guard.should_open(self.AWAITING, 1.0))

    def test_opens_one_time_for_each_url(self) -> None:
        guard = vs.AuthOpenGuard()
        guard.arm("manta", 0.0)
        self.assertTrue(guard.should_open(self.AWAITING, 1.0))
        self.assertFalse(guard.should_open(self.AWAITING, 2.0))

        new_url = Status(state="awaiting_auth", session_id="s1", profile="manta", auth_url="https://idp/b")
        self.assertTrue(guard.should_open(new_url, 3.0))

    def test_new_session_with_same_url_opens_again(self) -> None:
        guard = vs.AuthOpenGuard()
        guard.arm("manta", 0.0)
        self.assertTrue(guard.should_open(self.AWAITING, 1.0))
        retry = Status(state="awaiting_auth", session_id="s2", profile="manta", auth_url="https://idp/a")
        self.assertTrue(guard.should_open(retry, 2.0))

    def test_other_profile_and_other_states_do_not_open(self) -> None:
        guard = vs.AuthOpenGuard()
        guard.arm("corp", 0.0)
        self.assertFalse(guard.should_open(self.AWAITING, 1.0))
        guard.arm("manta", 0.0)
        self.assertFalse(guard.should_open(Status(state="connecting", profile="manta"), 1.0))
        self.assertFalse(guard.should_open(Status(state="awaiting_auth", profile="manta"), 1.0))

    def test_switch_keeps_the_guard_armed_through_disconnect(self) -> None:
        guard = vs.AuthOpenGuard()
        guard.arm("manta", 0.0)
        self.assertFalse(guard.should_open(Status(state="disconnecting", profile="corp"), 1.0))
        self.assertFalse(guard.should_open(Status(state="disconnected"), 2.0))
        self.assertTrue(guard.should_open(self.AWAITING, 3.0))

    def test_connected_disarms(self) -> None:
        guard = vs.AuthOpenGuard()
        guard.arm("manta", 0.0)
        self.assertFalse(guard.should_open(connected(), 1.0))
        self.assertEqual(guard.armed_profile, "")
        self.assertFalse(guard.should_open(self.AWAITING, 2.0))

    def test_armed_time_ends(self) -> None:
        guard = vs.AuthOpenGuard(armed_seconds=10.0)
        guard.arm("manta", 0.0)
        self.assertFalse(guard.should_open(self.AWAITING, 11.0))

    def test_manual_open_prevents_a_second_tab(self) -> None:
        guard = vs.AuthOpenGuard()
        guard.mark_opened(self.AWAITING)
        guard.arm("manta", 0.0)
        self.assertFalse(guard.should_open(self.AWAITING, 1.0))


if __name__ == "__main__":
    unittest.main()
