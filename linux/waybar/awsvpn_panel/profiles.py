"""Profile discovery in ~/.vpn and the per-profile user configuration."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

ENV_CONFIG = "AWS_VPN_CLI_CONFIG"


@dataclass(frozen=True)
class ProfileConfig:
    """Saved defaults for one profile in config.json."""

    dns_domains: tuple[str, ...] = ()
    no_dns: bool = False
    saml_port: int = 0
    timeout_sec: int = 0

    @classmethod
    def from_json(cls, data: Any) -> "ProfileConfig":
        if not isinstance(data, Mapping):
            return cls()
        domains = data.get("dns_domains")
        port = data.get("saml_port")
        timeout = data.get("timeout_sec")
        return cls(
            dns_domains=tuple(
                item.strip() for item in domains if isinstance(item, str) and item.strip()
            ) if isinstance(domains, list) else (),
            no_dns=data.get("no_dns") is True,
            saml_port=port if isinstance(port, int) and not isinstance(port, bool) and port > 0 else 0,
            timeout_sec=(
                timeout if isinstance(timeout, int) and not isinstance(timeout, bool) and timeout > 0 else 0
            ),
        )

    @property
    def is_empty(self) -> bool:
        return not (self.dns_domains or self.no_dns or self.saml_port or self.timeout_sec)


@dataclass(frozen=True)
class Profile:
    """One .ovpn profile with its saved configuration."""

    name: str
    path: str = ""
    auth_mode: str = ""
    remote: str = ""
    proto: str = ""
    error: str = ""
    config: ProfileConfig = field(default_factory=ProfileConfig)


@dataclass(frozen=True)
class ProfileSet:
    """Result of a profile load."""

    profiles: tuple[Profile, ...] = ()
    directory: str = ""
    warning: str = ""


def home_dir(environ: Mapping[str, str] | None = None) -> Path:
    environ = os.environ if environ is None else environ
    home = environ.get("HOME", "").strip()
    return Path(home) if home else Path.home()


def profiles_dir(environ: Mapping[str, str] | None = None) -> Path:
    """Return the default profile directory (~/.vpn)."""
    return home_dir(environ) / ".vpn"


def user_config_path(environ: Mapping[str, str] | None = None) -> Path:
    """Return the config.json path. The rules agree with the Go CLI."""
    environ = os.environ if environ is None else environ
    explicit = environ.get(ENV_CONFIG, "").strip()
    if explicit:
        return Path(explicit)
    xdg = environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg) if xdg else home_dir(environ) / ".config"
    return base / "aws-vpn-cli" / "config.json"


def read_user_config(path: Path) -> dict[str, ProfileConfig]:
    """Read config.json. A missing file gives an empty result.

    Raise ValueError if the file content is not valid.
    """
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc.strerror or exc}") from exc
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"invalid JSON in {path}: {exc}") from exc
    profiles = data.get("profiles") if isinstance(data, dict) else None
    if not isinstance(profiles, dict):
        return {}
    return {
        str(name): ProfileConfig.from_json(value)
        for name, value in profiles.items()
        if isinstance(value, dict)
    }


def _strip_extension(filename: str) -> str:
    return filename[:-5] if len(filename) > 5 and filename.lower().endswith(".ovpn") else filename


def parse_ovpn_summary(text: str) -> tuple[str, str, str]:
    """Read the auth mode, the first remote, and the protocol from a profile.

    This is a light parser for the fallback path. The Go CLI is the authority.
    """
    federate = user_pass = False
    has_cert = has_key = False
    default_proto = ""
    remote = remote_proto = ""
    block = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if block:
            if line.lower() == f"</{block}>":
                block = ""
            continue
        if line.startswith("<") and line.endswith(">") and not line.startswith("</"):
            block = line[1:-1].strip().lower()
            has_cert = has_cert or block == "cert"
            has_key = has_key or block == "key"
            continue
        parts = line.split()
        directive = parts[0].lower()
        if directive == "auth-federate":
            federate = True
        elif directive == "auth-user-pass":
            user_pass = True
        elif directive == "cert":
            has_cert = True
        elif directive == "key":
            has_key = True
        elif directive == "proto" and len(parts) > 1:
            default_proto = parts[1].lower()
        elif directive == "remote" and len(parts) > 1 and not remote:
            port = parts[2] if len(parts) > 2 else "1194"
            remote = f"{parts[1]}:{port}"
            if len(parts) > 3:
                remote_proto = parts[3].lower()

    mutual = has_cert and has_key
    if mutual and federate:
        mode = "mutual-tls+saml"
    elif mutual and user_pass:
        mode = "mutual-tls+user-pass"
    elif federate:
        mode = "saml"
    elif user_pass:
        mode = "user-pass"
    else:
        mode = "mutual-tls"
    return mode, remote, remote_proto or default_proto


def scan_profiles(directory: Path) -> list[Profile]:
    """Find the .ovpn files in a directory without the CLI."""
    try:
        entries = sorted(Path(directory).iterdir(), key=lambda item: item.name)
    except OSError:
        return []
    found = []
    for entry in entries:
        if not entry.name.lower().endswith(".ovpn") or not entry.is_file():
            continue
        name = _strip_extension(entry.name)
        try:
            mode, remote, proto = parse_ovpn_summary(entry.read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            found.append(Profile(name=name, path=str(entry), error=exc.strerror or str(exc)))
            continue
        found.append(Profile(name=name, path=str(entry), auth_mode=mode, remote=remote, proto=proto))
    return sorted(found, key=lambda profile: profile.name)


def profiles_from_cli_json(text: str) -> list[Profile]:
    """Decode the output of `aws-vpn-cli profiles --json`."""
    data = json.loads(text)
    if not isinstance(data, list):
        raise ValueError("the profile list is not a JSON array")
    found = []
    for item in data:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
            continue
        found.append(Profile(
            name=item["name"],
            path=str(item.get("path") or ""),
            auth_mode=str(item.get("auth_mode") or ""),
            remote=str(item.get("remote") or ""),
            proto=str(item.get("proto") or ""),
            error=str(item.get("error") or ""),
        ))
    return sorted(found, key=lambda profile: profile.name)


class ProfileStore:
    """Load the profiles and attach the saved configuration to each one."""

    def __init__(
        self,
        directory: Path | None = None,
        config_path: Path | None = None,
        cli: Sequence[str] | None = None,
        runner: Callable[..., Any] = subprocess.run,
    ) -> None:
        self.directory = Path(directory) if directory else profiles_dir()
        self.config_path = Path(config_path) if config_path else user_config_path()
        self._cli = list(cli) if cli else None
        self._runner = runner

    def _from_cli(self) -> list[Profile] | None:
        if not self._cli:
            return None
        try:
            result = self._runner(
                [*self._cli, "profiles", "--json", "--dir", str(self.directory)],
                capture_output=True, text=True, timeout=5, check=False,
            )
            if result.returncode != 0:
                return None
            return profiles_from_cli_json(result.stdout)
        except (OSError, subprocess.SubprocessError, ValueError):
            return None

    def load(self) -> ProfileSet:
        """Load the profiles. Use the CLI first, then the built-in scan."""
        profiles = self._from_cli()
        if profiles is None:
            profiles = scan_profiles(self.directory)
        warning = ""
        try:
            configs = read_user_config(self.config_path)
        except ValueError as exc:
            configs, warning = {}, str(exc)
        merged = tuple(
            Profile(
                name=profile.name, path=profile.path, auth_mode=profile.auth_mode,
                remote=profile.remote, proto=profile.proto, error=profile.error,
                config=configs.get(profile.name, ProfileConfig()),
            )
            for profile in profiles
        )
        return ProfileSet(profiles=merged, directory=str(self.directory), warning=warning)
