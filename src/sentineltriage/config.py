"""Settings, read from a YAML file (see config.example.yaml)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_INTERNAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128"]
DEFAULT_PRIVILEGED_GROUPS = [
    "Administrators", "Domain Admins", "Enterprise Admins", "Schema Admins",
    "Account Operators", "Backup Operators", "Remote Desktop Users",
]
DEFAULT_IGNORED_USERS = ["-", "system", "anonymous logon", "local service", "network service"]


@dataclass
class Input:
    type: str  # suricata | windows | sentinelauth | generic
    path: Path
    # For inputs that describe one protected system (SentinelAuth): the asset it runs on.
    asset: str | None = None


@dataclass
class Asset:
    name: str
    ips: list[str] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    criticality: str = "low"  # low | medium | high


@dataclass
class SuppressRule:
    """Alerts matching every given field are dropped before correlation (known benign activity)."""

    name: str
    source: str | None = None
    rule_id: str | None = None
    signature: str | None = None  # regular expression on the alert name
    src_ip: str | None = None  # IP or CIDR
    dst_ip: str | None = None
    user: str | None = None


@dataclass
class Correlation:
    dedup_window_minutes: int = 15  # repeats closer than this merge into one group
    link_window_minutes: int = 60  # groups sharing an entity closer than this join one incident
    pivot_window_hours: int = 2  # after a compromise, activity from that host joins for this long
    pivot_lookback_minutes: int = 30  # ...and activity from it shortly before the first sign
    hub_degree: int = 25  # entities linked to more partners than this are "hubs" (see correlate.py)


@dataclass
class Scoring:
    noisy_rule_share: float = 0.03  # a rule producing at least this share of all groups...
    noisy_min_sources: int = 10  # ...from at least this many different sources counts as noisy
    p1: int = 70
    p2: int = 45
    p3: int = 20


@dataclass
class WindowsRules:
    brute_force_threshold: int = 5  # failed logons from one IP or for one user...
    brute_force_window_minutes: int = 10  # ...within this time
    success_after_failure_minutes: int = 30  # a successful logon this soon after a brute force is a compromise
    privileged_groups: list[str] = field(default_factory=lambda: list(DEFAULT_PRIVILEGED_GROUPS))


@dataclass
class Config:
    inputs: list[Input] = field(default_factory=list)
    internal_networks: list[str] = field(default_factory=lambda: list(DEFAULT_INTERNAL))
    assets: list[Asset] = field(default_factory=list)
    threat_intel: list[Path] = field(default_factory=list)
    suppress: list[SuppressRule] = field(default_factory=list)
    ignored_users: list[str] = field(default_factory=lambda: list(DEFAULT_IGNORED_USERS))
    correlation: Correlation = field(default_factory=Correlation)
    scoring: Scoring = field(default_factory=Scoring)
    windows: WindowsRules = field(default_factory=WindowsRules)
    database: Path = Path("triage.db")

    def __post_init__(self) -> None:
        self._networks = [ipaddress.ip_network(n, strict=False) for n in self.internal_networks]

    def is_internal(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in net for net in self._networks)


class ConfigError(ValueError):
    pass


INPUT_TYPES = {"suricata", "windows", "sentinelauth", "generic"}


def _section(cls, data: dict | None, name: str):
    data = data or {}
    allowed = set(cls.__dataclass_fields__)
    unknown = set(data) - allowed
    if unknown:
        raise ConfigError(f"Unknown setting(s) in '{name}': {', '.join(sorted(unknown))}")
    return cls(**data)


def load_config(path: str | Path) -> Config:
    """Read a YAML config. Relative paths inside it are relative to the config file."""
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except FileNotFoundError as exc:
        raise ConfigError(f"Config file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"Config file is not valid YAML: {exc}") from exc
    base = path.resolve().parent
    return config_from_dict(data, base)


def config_from_dict(data: dict, base: Path | None = None) -> Config:
    base = base or Path.cwd()

    def resolve(p: str) -> Path:
        candidate = Path(p).expanduser()
        return candidate if candidate.is_absolute() else base / candidate

    inputs = []
    for item in data.get("inputs", []):
        if item.get("type") not in INPUT_TYPES:
            raise ConfigError(f"Input type must be one of {sorted(INPUT_TYPES)}, got {item.get('type')!r}")
        if not item.get("path"):
            raise ConfigError("Every input needs a 'path'")
        inputs.append(Input(type=item["type"], path=resolve(item["path"]), asset=item.get("asset")))

    assets = []
    for item in data.get("assets", []):
        asset = _section(Asset, item, "assets")
        if asset.criticality not in {"low", "medium", "high"}:
            raise ConfigError(f"Asset {asset.name}: criticality must be low, medium or high")
        assets.append(asset)

    try:
        networks = [str(n) for n in data.get("internal_networks", DEFAULT_INTERNAL)]
        for net in networks:
            ipaddress.ip_network(net, strict=False)
    except ValueError as exc:
        raise ConfigError(f"internal_networks: {exc}") from exc

    config = Config(
        inputs=inputs,
        internal_networks=networks,
        assets=assets,
        threat_intel=[resolve(p) for p in data.get("threat_intel", [])],
        suppress=[_section(SuppressRule, item, "suppress") for item in data.get("suppress", [])],
        ignored_users=[u.lower() for u in data.get("ignored_users", DEFAULT_IGNORED_USERS)],
        correlation=_section(Correlation, data.get("correlation"), "correlation"),
        scoring=_section(Scoring, data.get("scoring"), "scoring"),
        windows=_section(WindowsRules, data.get("windows"), "windows"),
        database=resolve(data.get("database", "triage.db")),
    )
    return config
