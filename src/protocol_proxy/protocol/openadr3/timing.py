"""Interval timing of events: where each interval starts, how long it lasts, and whether an event has transpired.

The rules are the User Guide's ("intervalPeriod", "intervalPeriod.start", "intervalPeriod.duration"): an event's
``intervalPeriod`` gives defaults for its intervals; an interval's own ``intervalPeriod`` takes precedence; an
interval without a start begins where the previous one ended; a start of ``0001-01-01`` means 'now' and a duration
of ``P9999Y`` means for ever. The functions take events as JSON objects and tolerate malformed ones (an interval
whose timing cannot be read is reported as unknown), because a lenient VTN may hold events that are not valid.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from .models import is_now, parse_datetime, parse_duration

__all__ = ['FOREVER', 'ResolvedInterval', 'event_is_active', 'resolve_intervals']

#: The end of something that never ends (a ``P9999Y`` duration).
FOREVER = datetime(9999, 1, 1, tzinfo=timezone.utc)


@dataclass
class ResolvedInterval:
    """An interval with its timing worked out.

    :ivar id: the interval's ``id`` (``None`` for the implied interval of an event that has only an
        ``intervalPeriod``).
    :ivar start: the absolute start, or ``None`` when it is 'now' or cannot be determined.
    :ivar duration: seconds (``math.inf`` for ``P9999Y``), or ``None`` when no duration applies.
    :ivar interval: the interval object itself.
    """
    id: Optional[int]
    start: Optional[datetime]
    duration: Optional[float]
    interval: Optional[dict[str, Any]] = None

    @property
    def end(self) -> Optional[datetime]:
        """The absolute end; ``None`` when unknown, :data:`FOREVER` when it never ends."""
        if self.start is None or self.duration is None:
            return None
        if math.isinf(self.duration):
            return FOREVER
        try:
            return min(self.start + timedelta(seconds=self.duration), FOREVER)
        except OverflowError:
            return FOREVER


def _period(holder: Any) -> tuple[Optional[datetime], Optional[float], bool]:
    """``(start, duration, start is the 'now' form)`` of an object's ``intervalPeriod``, ``None`` where unreadable."""
    period = holder.get('intervalPeriod') if isinstance(holder, dict) else None
    if not isinstance(period, dict):
        return None, None, False
    start, duration, now = None, None, False
    try:
        if isinstance(period.get('start'), str):
            now = is_now(period['start'])
            start = None if now else parse_datetime(period['start'])
    except ValueError:
        pass
    try:
        if isinstance(period.get('duration'), str):
            duration = parse_duration(period['duration'])
    except ValueError:
        pass
    return start, duration, now


def resolve_intervals(event: dict[str, Any]) -> list[ResolvedInterval]:
    """The event's intervals in order with absolute starts and durations. An event without intervals but with an
    ``intervalPeriod`` yields one implied interval."""
    default_start, default_duration, _ = _period(event)
    intervals = event.get('intervals')
    if not isinstance(intervals, list) or not intervals:
        if isinstance(event.get('intervalPeriod'), dict):
            return [ResolvedInterval(None, default_start, default_duration)]
        return []
    resolved: list[ResolvedInterval] = []
    for index, interval in enumerate(intervals):
        start, duration, now = _period(interval)
        if duration is None:
            duration = default_duration
        if start is None:
            if index == 0:
                start = default_start
            elif not now:
                start = resolved[-1].end
                if start is not None and start >= FOREVER:
                    start = None
        identifier = interval.get('id') if isinstance(interval, dict) else None
        resolved.append(ResolvedInterval(identifier if isinstance(identifier, int) else None, start, duration,
                                         interval if isinstance(interval, dict) else None))
    return resolved


def event_is_active(event: dict[str, Any], now: datetime) -> bool:
    """False only when the event has demonstrably transpired: every interval has a known end and all of them, and
    the span given by ``event.duration`` when present, lie before ``now`` (User Guide: "An event on the VTN whose
    intervals have all transpired is effectively 'inactive'"). An event with no timing, a 'now' start or an unknown
    duration is active."""
    resolved = resolve_intervals(event)
    if not resolved:
        return True
    ends = [interval.end for interval in resolved]
    if any(end is None for end in ends):
        return True
    last = max(ends)
    first = resolved[0].start
    if first is not None and isinstance(event.get('duration'), str):
        try:
            span = parse_duration(event['duration'])
            last = max(last, FOREVER if math.isinf(span) else min(first + timedelta(seconds=span), FOREVER))
        except (ValueError, OverflowError):
            return True
    return last > now
