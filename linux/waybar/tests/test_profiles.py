import support  # noqa: F401  (sets sys.path)

import json
import subprocess
import types
import unittest
from pathlib import Path

from awsvpn_panel import profiles as pr
from support import TempDirTestCase

SAML_PROFILE = """\
client
dev tun
proto udp
remote cvpn-endpoint-0f3d.prod.clientvpn.us-west-2.amazonaws.com 443
remote-random-hostname
auth-federate
# auth-user-pass is a comment here
<ca>
-----BEGIN CERTIFICATE-----
remote ignored.example 1
-----END CERTIFICATE-----
</ca>
"""

MUTUAL_AD_PROFILE = """\
remote vpn.corp.example 1194 tcp
proto udp
auth-user-pass
cert client.crt
<key>
-----BEGIN PRIVATE KEY-----
</key>
"""


class PathTests(unittest.TestCase):
    def test_config_path_priority(self) -> None:
        home = {"HOME": "/home/ana"}
        self.assertEqual(pr.user_config_path(home), Path("/home/ana/.config/aws-vpn-cli/config.json"))
        self.assertEqual(
            pr.user_config_path({**home, "XDG_CONFIG_HOME": "/x"}), Path("/x/aws-vpn-cli/config.json")
        )
        self.assertEqual(
            pr.user_config_path({**home, "XDG_CONFIG_HOME": "/x", "AWS_VPN_CLI_CONFIG": "/etc/c.json"}),
            Path("/etc/c.json"),
        )

    def test_profiles_dir(self) -> None:
        self.assertEqual(pr.profiles_dir({"HOME": "/home/ana"}), Path("/home/ana/.vpn"))


class UserConfigTests(TempDirTestCase):
    def test_missing_and_empty_files(self) -> None:
        self.assertEqual(pr.read_user_config(self.tmp / "none.json"), {})
        empty = self.tmp / "empty.json"
        empty.write_text("  \n")
        self.assertEqual(pr.read_user_config(empty), {})

    def test_reads_profile_settings(self) -> None:
        path = self.tmp / "config.json"
        path.write_text(json.dumps({"profiles": {
            "manta": {"dns_domains": ["corp.internal", " prod.aws ", ""], "timeout_sec": 90},
            "corp": {"no_dns": True, "saml_port": 35002},
            "odd": {"dns_domains": "corp", "saml_port": "x", "timeout_sec": -1, "no_dns": "true"},
            "skipped": "not an object",
        }}))

        config = pr.read_user_config(path)

        self.assertEqual(config["manta"], pr.ProfileConfig(dns_domains=("corp.internal", "prod.aws"), timeout_sec=90))
        self.assertEqual(config["corp"], pr.ProfileConfig(no_dns=True, saml_port=35002))
        self.assertTrue(config["odd"].is_empty)
        self.assertNotIn("skipped", config)

    def test_profiles_key_with_wrong_type(self) -> None:
        path = self.tmp / "config.json"
        path.write_text('{"profiles": []}')
        self.assertEqual(pr.read_user_config(path), {})
        path.write_text("[]")
        self.assertEqual(pr.read_user_config(path), {})

    def test_invalid_json_raises(self) -> None:
        path = self.tmp / "config.json"
        path.write_text("{broken")
        with self.assertRaises(ValueError) as caught:
            pr.read_user_config(path)
        self.assertIn("invalid JSON", str(caught.exception))


class OvpnSummaryTests(unittest.TestCase):
    def test_saml_profile(self) -> None:
        self.assertEqual(
            pr.parse_ovpn_summary(SAML_PROFILE),
            ("saml", "cvpn-endpoint-0f3d.prod.clientvpn.us-west-2.amazonaws.com:443", "udp"),
        )

    def test_mutual_tls_with_user_pass_and_remote_proto(self) -> None:
        self.assertEqual(
            pr.parse_ovpn_summary(MUTUAL_AD_PROFILE), ("mutual-tls+user-pass", "vpn.corp.example:1194", "tcp")
        )

    def test_modes(self) -> None:
        self.assertEqual(pr.parse_ovpn_summary("auth-user-pass\n")[0], "user-pass")
        self.assertEqual(pr.parse_ovpn_summary("cert a\nkey b\nauth-federate\n")[0], "mutual-tls+saml")
        self.assertEqual(pr.parse_ovpn_summary("remote host\n"), ("mutual-tls", "host:1194", ""))
        self.assertEqual(pr.parse_ovpn_summary("; auth-federate\n")[0], "mutual-tls")


class ScanTests(TempDirTestCase):
    def test_scan_finds_only_ovpn_files(self) -> None:
        (self.tmp / "manta.ovpn").write_text(SAML_PROFILE)
        (self.tmp / "Corp.OVPN").write_text(MUTUAL_AD_PROFILE)
        (self.tmp / "notes.txt").write_text("remote x 1")
        (self.tmp / "dir.ovpn").mkdir()

        found = pr.scan_profiles(self.tmp)

        self.assertEqual([p.name for p in found], ["Corp", "manta"])
        self.assertEqual(found[1].auth_mode, "saml")
        self.assertEqual(found[1].path, str(self.tmp / "manta.ovpn"))

    def test_scan_of_missing_directory(self) -> None:
        self.assertEqual(pr.scan_profiles(self.tmp / "none"), [])


class CliJsonTests(unittest.TestCase):
    def test_decodes_cli_output(self) -> None:
        text = json.dumps([
            {"name": "manta", "path": "/h/.vpn/manta.ovpn", "auth_mode": "saml", "remote": "h:443", "proto": "udp"},
            {"name": "bad", "path": "/h/.vpn/bad.ovpn", "error": "invalid profile"},
            {"path": "no-name"},
            "junk",
        ])
        found = pr.profiles_from_cli_json(text)
        self.assertEqual([p.name for p in found], ["bad", "manta"])
        self.assertEqual(found[0].error, "invalid profile")
        self.assertEqual(found[1].remote, "h:443")

    def test_rejects_other_json(self) -> None:
        with self.assertRaises(ValueError):
            pr.profiles_from_cli_json("{}")
        self.assertEqual(pr.profiles_from_cli_json("[]"), [])


class ProfileStoreTests(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.vpn_dir = self.tmp / ".vpn"
        self.vpn_dir.mkdir()
        (self.vpn_dir / "manta.ovpn").write_text(SAML_PROFILE)
        self.config = self.tmp / "config.json"
        self.config.write_text(json.dumps({"profiles": {"manta": {"dns_domains": ["corp.internal"]}}}))
        self.calls: list[list[str]] = []

    def runner(self, stdout: str = "[]", returncode: int = 0, error: Exception | None = None):
        def run(command, **_kwargs):
            self.calls.append(command)
            if error:
                raise error
            return types.SimpleNamespace(returncode=returncode, stdout=stdout, stderr="")
        return run

    def test_cli_result_is_merged_with_config(self) -> None:
        stdout = json.dumps([{"name": "manta", "path": "p", "auth_mode": "saml", "remote": "r:443", "proto": "udp"}])
        store = pr.ProfileStore(self.vpn_dir, self.config, cli=["aws-vpn-cli"], runner=self.runner(stdout))

        result = store.load()

        self.assertEqual(self.calls, [["aws-vpn-cli", "profiles", "--json", "--dir", str(self.vpn_dir)]])
        self.assertEqual(result.directory, str(self.vpn_dir))
        self.assertEqual(result.warning, "")
        self.assertEqual(result.profiles[0].remote, "r:443")
        self.assertEqual(result.profiles[0].config.dns_domains, ("corp.internal",))

    def test_falls_back_to_scan_when_cli_fails(self) -> None:
        failures = [
            self.runner(returncode=1),
            self.runner(stdout="not json"),
            self.runner(error=FileNotFoundError("aws-vpn-cli")),
            self.runner(error=subprocess.TimeoutExpired("aws-vpn-cli", 5)),
        ]
        for runner in failures:
            store = pr.ProfileStore(self.vpn_dir, self.config, cli=["aws-vpn-cli"], runner=runner)
            result = store.load()
            self.assertEqual([p.name for p in result.profiles], ["manta"])
            self.assertEqual(result.profiles[0].auth_mode, "saml")

    def test_no_cli_uses_scan(self) -> None:
        store = pr.ProfileStore(self.vpn_dir, self.config, cli=None, runner=self.runner())
        self.assertEqual([p.name for p in store.load().profiles], ["manta"])
        self.assertEqual(self.calls, [])

    def test_invalid_config_gives_warning_and_profiles(self) -> None:
        self.config.write_text("{broken")
        result = pr.ProfileStore(self.vpn_dir, self.config).load()
        self.assertEqual([p.name for p in result.profiles], ["manta"])
        self.assertTrue(result.profiles[0].config.is_empty)
        self.assertIn("invalid JSON", result.warning)

    def test_empty_directory(self) -> None:
        result = pr.ProfileStore(self.tmp / "empty", self.config).load()
        self.assertEqual(result.profiles, ())


if __name__ == "__main__":
    unittest.main()
