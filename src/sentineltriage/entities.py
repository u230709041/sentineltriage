"""Which entities (IPs, assets, users, hosts) each alert is about.

Assets from the config give one name to a machine that appears under different labels: Suricata
reports it by IP (10.0.0.10), Windows by host name (WEB-01). Both become "asset:web-01", so alerts
from the two sources can be linked.
"""

from __future__ import annotations

from .config import Config
from .models import Alert, Category, Entity


class AssetIndex:
    def __init__(self, config: Config):
        self.config = config
        self.by_ip: dict[str, str] = {}
        self.by_host: dict[str, str] = {}
        self.criticality: dict[str, str] = {}
        for asset in config.assets:
            name = asset.name.lower()
            self.criticality[name] = asset.criticality
            for ip in asset.ips:
                self.by_ip[ip] = name
            for host in [asset.name, *asset.hostnames]:
                self.by_host[host.split(".")[0].lower()] = name

    def ip_entity(self, ip: str, role: str) -> Entity:
        if ip in self.by_ip:
            return Entity("asset", self.by_ip[ip], role)
        return Entity("ip", ip, role)

    def host_entity(self, host: str, role: str) -> Entity:
        name = host.split(".")[0].lower()
        if name in self.by_host:
            return Entity("asset", self.by_host[name], role)
        return Entity("host", name, role)

    def is_internal(self, entity: Entity) -> bool:
        """Assets and host names are always ours; plain IPs depend on internal_networks."""
        return entity.kind in ("asset", "host") or (entity.kind == "ip" and self.config.is_internal(entity.value))


def entities_of(alert: Alert, assets: AssetIndex) -> frozenset[Entity]:
    found = set()
    if alert.src_ip:
        found.add(assets.ip_entity(alert.src_ip, "src"))
    for ip in alert.related_ips:
        found.add(assets.ip_entity(ip, "src"))
    if alert.dst_ip:
        found.add(assets.ip_entity(alert.dst_ip, "dst"))
    if alert.host:
        found.add(assets.host_entity(alert.host, "host"))
    if alert.user:
        found.add(Entity("user", alert.user.lower(), "user"))
    return frozenset(found)


def mark_compromise(alert: Alert, assets: AssetIndex) -> None:
    """Command-and-control traffic *from* one of our machines means that machine is infected."""
    if alert.category == Category.COMMAND_AND_CONTROL and alert.src_ip:
        if assets.is_internal(assets.ip_entity(alert.src_ip, "src")):
            alert.compromise = True
