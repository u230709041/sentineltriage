"""Input adapters: each one reads one kind of file and returns normalised `Alert`s."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

from ..config import Config, Input


class InputError(ValueError):
    pass


def parse_ts(value: str) -> datetime:
    """ISO 8601 timestamps in the variants the sources write, always returned in UTC.

    Suricata writes "2026-11-13T12:00:00.123456+0000", PowerShell "2026-11-13T12:00:00.0000000Z",
    Python "2026-11-13T12:00:00+00:00". Timestamps without a zone are taken as UTC.
    """
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    if len(text) > 5 and text[-5] in "+-" and text[-4:].isdigit():  # +0000 -> +00:00
        text = f"{text[:-2]}:{text[-2:]}"
    if "." in text:  # PowerShell writes 7 fractional digits; Python accepts at most 6
        head, _, tail = text.partition(".")
        digits = len(tail) - len(tail.lstrip("0123456789"))
        tail = tail[:min(digits, 6)] + tail[digits:]
        text = f"{head}.{tail}"
    ts = datetime.fromisoformat(text)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def read_json_lines(path: Path) -> Iterator[tuple[int, dict]]:
    """(line number, record) for every JSON object line. Blank and broken lines are skipped."""
    # utf-8-sig: Windows PowerShell 5.1 writes a byte-order mark at the start of UTF-8 files.
    with path.open(encoding="utf-8-sig") as handle:
        for number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if isinstance(record, dict):
                yield number, record


def load_input(item: Input, config: Config):
    from . import generic, sentinelauth, suricata, windows

    if not item.path.exists():
        raise InputError(f"Input file not found: {item.path}")
    loaders = {
        "suricata": lambda: suricata.load(item.path),
        "windows": lambda: windows.load(item.path, config),
        "sentinelauth": lambda: sentinelauth.load(item.path, asset=item.asset),
        "generic": lambda: generic.load(item.path),
    }
    return loaders[item.type]()


def load_all(config: Config):
    alerts = []
    for item in config.inputs:
        alerts.extend(load_input(item, config))
    alerts.sort(key=lambda a: (a.ts, a.id))
    return alerts
