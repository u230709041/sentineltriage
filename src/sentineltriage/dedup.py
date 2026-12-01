"""Deduplication: the same rule firing again and again between the same parties becomes one group.

A port scan can set off the same rule 500 times in a minute. For the analyst that is one event
with a count of 500, not 500 events. Alerts are merged when they have the same rule and the
same entities, and each follows the previous one within `dedup_window_minutes`. A longer pause
starts a new group, so an attack that comes back hours later is not hidden inside an old one.
"""

from __future__ import annotations

from datetime import timedelta

from .models import Alert, Entity, Group


def deduplicate(
    alerts: list[Alert], entities: dict[str, frozenset[Entity]], window_minutes: int
) -> list[Group]:
    """`alerts` must be sorted by time. `entities` maps alert id -> its entities."""
    window = timedelta(minutes=window_minutes)
    open_groups: dict[tuple, Group] = {}
    groups: list[Group] = []
    for alert in alerts:
        ents = entities[alert.id]
        key = (alert.rule_key, ents)
        group = open_groups.get(key)
        if group is not None and alert.ts - group.end <= window:
            group.alerts.append(alert)
        else:
            group = Group(id=len(groups), alerts=[alert], entities=ents)
            groups.append(group)
            open_groups[key] = group
    return groups
