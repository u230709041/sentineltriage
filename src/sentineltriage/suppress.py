"""Suppression: drop alerts that are known to be harmless before they reach the analyst.

Example: the company's own vulnerability scanner sets off scan alerts every night. Those alerts
are correct, but nobody needs to look at them. A suppression rule describes them, and every
suppressed alert is still counted, so the report shows how much each rule hides.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter

from .config import SuppressRule
from .models import Alert


class _Matcher:
    def __init__(self, rule: SuppressRule):
        self.rule = rule
        self.signature = re.compile(rule.signature, re.I) if rule.signature else None
        self.src = ipaddress.ip_network(rule.src_ip, strict=False) if rule.src_ip else None
        self.dst = ipaddress.ip_network(rule.dst_ip, strict=False) if rule.dst_ip else None

    @staticmethod
    def _in(ip: str | None, network) -> bool:
        if not ip:
            return False
        try:
            return ipaddress.ip_address(ip) in network
        except ValueError:
            return False

    def matches(self, alert: Alert) -> bool:
        rule = self.rule
        if rule.source and alert.source != rule.source:
            return False
        if rule.rule_id and alert.rule_id != str(rule.rule_id):
            return False
        if self.signature and not self.signature.search(alert.name):
            return False
        if self.src and not self._in(alert.src_ip, self.src):
            return False
        if self.dst and not self._in(alert.dst_ip, self.dst):
            return False
        if rule.user and (alert.user or "") != rule.user.lower():
            return False
        return True


def apply(alerts: list[Alert], rules: list[SuppressRule]) -> tuple[list[Alert], Counter]:
    """Returns (alerts to keep, number of alerts hidden by each rule)."""
    matchers = [_Matcher(rule) for rule in rules]
    kept, hidden = [], Counter()
    for alert in alerts:
        matcher = next((m for m in matchers if m.matches(alert)), None)
        if matcher:
            hidden[matcher.rule.name] += alert.count
        else:
            kept.append(alert)
    return kept, hidden
