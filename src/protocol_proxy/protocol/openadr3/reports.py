"""Building reports from an event's reportDescriptors (User Guide, "Reports").

An event asks for reports with ``reportDescriptors``; each names a payload type and says which of the event's
intervals the report covers (``startInterval``, ``numIntervals``), whether the resources are reported one by one or
aggregated, and whether the report keeps the event's intervals. :func:`build_report` turns one such request into a
``reportRequest`` object; when a report is due (``frequency``, ``repeat``, ``historical``) is for the caller to
schedule.
"""
from __future__ import annotations

from typing import Any, Callable, Iterable, Optional, Sequence

from .models import ReportDescriptor

__all__ = ['AGGREGATED_REPORT', 'build_report', 'descriptor_defaults', 'report_intervals']

#: ``resourceName``: "A value of AGGREGATED_REPORT indicates an aggregation of more that one resource's data".
AGGREGATED_REPORT = 'AGGREGATED_REPORT'

Reading = Callable[[dict[str, Any], str, Optional[dict[str, Any]]], Any]
_DEFAULTS = {name: info.default for name, info in ReportDescriptor.model_fields.items()
             if not info.is_required() and info.default is not None}


def descriptor_defaults(descriptor: dict[str, Any]) -> dict[str, Any]:
    """A reportDescriptor with the schema's defaults filled in (``aggregate`` false, ``startInterval`` -1,
    ``numIntervals`` -1, ``historical`` true, ``frequency`` -1, ``repeat`` 1, ``reportIntervals`` INTERVALS)."""
    return {**_DEFAULTS, **{name: value for name, value in descriptor.items()
                            if value is not None or name not in _DEFAULTS}}


def report_intervals(event: dict[str, Any], descriptor: dict[str, Any]) -> list[dict[str, Any]]:
    """The event intervals a reportDescriptor asks about: the contiguous run of ``numIntervals`` intervals from
    ``startInterval``, counted from zero ("StartInterval and numIntervals together define a contiguous subset of
    intervals"). ``numIntervals`` -1 runs to the last interval; ``startInterval`` -1 ("end of last interval") gives
    the last ``numIntervals`` intervals, or all of them."""
    intervals = [interval for interval in event.get('intervals') or [] if isinstance(interval, dict)]
    filled = descriptor_defaults(descriptor)
    start, count = filled.get('startInterval', -1), filled.get('numIntervals', -1)
    if start < 0:
        start = max(0, len(intervals) - count) if count >= 0 else 0
    end = len(intervals) if count < 0 else min(len(intervals), start + count)
    return intervals[start:end]


def build_report(event: dict[str, Any], client_name: str, reading: Reading, *,
                 resource_names: Sequence[str] = (), report_name: Optional[str] = None,
                 descriptors: Optional[Iterable[dict[str, Any]]] = None) -> dict[str, Any]:
    """A ``reportRequest`` answering an event's reportDescriptors.

    :param event: the event, as received.
    :param client_name: the report's ``clientName``.
    :param reading: called as ``reading(descriptor, resource_name, interval)`` for every value wanted and returning
        the value, a list of values, or ``None`` for nothing to report. ``descriptor`` has its defaults filled in;
        ``resource_name`` is ``AGGREGATED_REPORT`` when the descriptor asks for an aggregate; ``interval`` is the
        event interval reported on, or ``None`` when the report has one interval of its own (an event without
        intervals, or ``reportIntervals`` ``OPEN_INTERVALS``).
    :param resource_names: the VEN's resources, reported individually when a descriptor's ``aggregate`` is false.
    :param report_name: the optional ``reportName``.
    :param descriptors: the reportDescriptors to answer; the event's own when omitted.

    Report intervals keep the ``id`` and ``intervalPeriod`` of the event intervals they report on, as the User Guide
    expects of a report with ``reportIntervals`` ``INTERVALS``. Resources and intervals with nothing to report are
    left out.
    """
    chosen = [descriptor for descriptor in (descriptors if descriptors is not None
                                            else event.get('reportDescriptors') or []) if isinstance(descriptor, dict)]
    payload_descriptors: list[dict[str, Any]] = []
    by_resource: dict[str, dict[int, dict[str, Any]]] = {}
    for descriptor in chosen:
        filled = descriptor_defaults(descriptor)
        described = {'objectType': 'REPORT_PAYLOAD_DESCRIPTOR', 'payloadType': filled.get('payloadType')}
        described.update({name: filled[name] for name in ('readingType', 'units') if filled.get(name) is not None})
        if described not in payload_descriptors:
            payload_descriptors.append(described)
        own_intervals = filled.get('reportIntervals') == 'OPEN_INTERVALS' or not event.get('intervals')
        wanted: list[Optional[dict[str, Any]]] = [None] if own_intervals else list(report_intervals(event, filled))
        for resource_name in [AGGREGATED_REPORT] if filled.get('aggregate') else list(resource_names):
            for position, interval in enumerate(wanted):
                value = reading(filled, resource_name, interval)
                if value is None:
                    continue
                identifier = interval.get('id', position) if interval is not None else 0
                entry = by_resource.setdefault(resource_name, {}).get(identifier)
                if entry is None:
                    entry = {'id': identifier}
                    period = (interval or event).get('intervalPeriod')
                    if isinstance(period, dict):
                        entry['intervalPeriod'] = period
                    entry['payloads'] = []
                    by_resource[resource_name][identifier] = entry
                entry['payloads'].append({'type': filled.get('payloadType'),
                                          'values': list(value) if isinstance(value, (list, tuple)) else [value]})
    report: dict[str, Any] = {'eventID': event.get('id'), 'clientName': client_name}
    if report_name is not None:
        report['reportName'] = report_name
    if payload_descriptors:
        report['payloadDescriptors'] = payload_descriptors
    report['resources'] = [{'resourceName': name, 'intervals': list(intervals.values())}
                           for name, intervals in by_resource.items()]
    return report
