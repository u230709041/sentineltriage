"""Correlation: groups that belong to the same attack become one incident.

The idea is a graph. Every group is a node; two groups are connected when they share an entity
(the same attacker IP, the same user, the same host) and happened close together in time
(`link_window_minutes`). Each connected cluster of groups is one incident.

Two problems have to be solved for this to work on real traffic:

1. Hubs. A web server that the whole internet scans appears in thousands of unrelated alerts.
   Linking through it would merge every scanner in the world into one giant "incident".
   Entities connected to more than `hub_degree` different partners are therefore hubs and are
   not used for linking.

2. But the hub is exactly where a real attack continues: once the attacker is in, the next
   alerts come *from* the compromised server (data leaving it, a cleared log on it). So after a
   compromise alert (see Alert.compromise) on a machine, or after lateral movement to it,
   activity *originating* on that machine is attached to the incident: for
   `pivot_window_hours` afterwards, and `pivot_lookback_minutes` before (the first sign is often
   not the first step). This is the "pivot" step. Only alerts in an attack stage are attached;
   policy and info alerts (a routine software update from the same server) are left alone.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from .config import Correlation
from .entities import AssetIndex
from .models import STAGE, Category, Group


class _UnionFind:
    def __init__(self, n: int):
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> bool:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return False
        self.parent[max(ra, rb)] = min(ra, rb)
        return True


def find_hubs(groups: list[Group], hub_degree: int) -> set[str]:
    """Entities that co-occur with more than `hub_degree` different other entities."""
    partners: dict[str, set[str]] = defaultdict(set)
    for group in groups:
        keys = {e.key for e in group.entities}
        for key in keys:
            partners[key] |= keys - {key}
    return {key for key, others in partners.items() if len(others) > hub_degree}


def _originates_on(group: Group, entity_key: str, assets: AssetIndex) -> bool:
    """Did this group's activity come from the machine, rather than target it?"""
    for entity in group.entities:
        if entity.key != entity_key:
            continue
        if entity.role == "src":
            return True
        if entity.role == "host":
            # An event logged on the host counts only if nobody outside started it
            # (a new admin account: yes; yet another bot's failed logon: no).
            return not any(e.role == "src" and not assets.is_internal(e) for e in group.entities)
    return False


def correlate(groups: list[Group], settings: Correlation, assets: AssetIndex) -> tuple[list[list[Group]], set[str]]:
    """Returns (clusters of groups, hub entity keys)."""
    if not groups:
        return [], set()
    uf = _UnionFind(len(groups))
    hubs = find_hubs(groups, settings.hub_degree)
    link_window = timedelta(minutes=settings.link_window_minutes)

    # 1) Link groups that share a non-hub entity and are close in time. For each entity, walk its
    #    groups in time order and connect each one to the previous if the gap is short enough.
    by_entity: dict[str, list[Group]] = defaultdict(list)
    for group in groups:
        for key in {e.key for e in group.entities} - hubs:
            by_entity[key].append(group)
    for members in by_entity.values():
        members.sort(key=lambda g: g.start)
        latest_end = members[0].end
        for prev, current in zip(members, members[1:], strict=False):
            if current.start - latest_end <= link_window:
                uf.union(prev.id, current.id)
            latest_end = max(latest_end, current.end)

    # 2) Pivot: after a compromise on one of our machines, attach what originates from it.
    pivot_window = timedelta(hours=settings.pivot_window_hours)
    lookback = timedelta(minutes=settings.pivot_lookback_minutes)
    compromised: list[tuple[str, Group]] = []
    for group in groups:
        if group.compromise:
            for entity in group.entities:
                if entity.kind != "user" and assets.is_internal(entity):
                    compromised.append((entity.key, group))
        elif group.category == Category.LATERAL_MOVEMENT:
            # The machine an attacker moved *to* is the next one to watch.
            for entity in group.entities:
                if entity.role == "dst" and assets.is_internal(entity):
                    compromised.append((entity.key, group))
    by_any_entity: dict[str, list[Group]] = defaultdict(list)
    for group in groups:
        for key in {e.key for e in group.entities}:
            by_any_entity[key].append(group)
    for entity_key, origin in compromised:
        for group in by_any_entity[entity_key]:
            if (
                origin.start - lookback <= group.start <= origin.start + pivot_window
                and STAGE[group.category] > 0
                and _originates_on(group, entity_key, assets)
            ):
                uf.union(origin.id, group.id)

    clusters: dict[int, list[Group]] = defaultdict(list)
    for group in groups:
        clusters[uf.find(group.id)].append(group)
    return [sorted(c, key=lambda g: (g.start, g.id)) for c in clusters.values()], hubs

