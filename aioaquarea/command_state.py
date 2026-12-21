"""Per device command serialization and the state the commands left behind.

A command is built from the current state of the unit (a mode change resends
the zone setpoints and the tank state, for example), and the cloud can keep
reporting the old state for a while after it accepted a command. So each
command updates the known status, and a status read that still shows a value
from before the command keeps showing the commanded one for a while. A value
the commands never saw means the unit was changed elsewhere and wins at once.

A value is addressed by a key: ``("device", field)``, ``("tank", field)`` or
``("zone", zone_id, field)``, with the field names of ``DeviceStatus``,
``TankStatus`` and ``DeviceZoneStatus``.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from .data import DeviceStatus, ExtendedOperationMode

#: Seconds a commanded value outlives a status that still shows the old one.
COMMAND_STATE_TTL = 60.0

_MISSING = object()
_AUTO_MODES = (ExtendedOperationMode.AUTO_HEAT, ExtendedOperationMode.AUTO_COOL)

StateKey = tuple[Any, ...]


@dataclass
class _Pending:
    target: Any
    stale: list[Any]  # values the cloud may still report
    expires: float


def _target_object(status: DeviceStatus, key: StateKey) -> Any:
    if key[0] == "device":
        return status
    if key[0] == "tank":
        return status.tank_status[0] if status.tank_status else None
    return next((zone for zone in status.zones if zone.zone_id == key[1]), None)


def _read(status: DeviceStatus, key: StateKey) -> Any:
    target = _target_object(status, key)
    return _MISSING if target is None else getattr(target, key[-1])


def _write(status: DeviceStatus, key: StateKey, value: Any) -> None:
    target = _target_object(status, key)
    if target is not None:
        setattr(target, key[-1], value)


def _same(key: StateKey, first: Any, second: Any) -> bool:
    # An AUTO command does not say which side the unit picks.
    if key == ("device", "operation_mode") and first in _AUTO_MODES:
        return second in _AUTO_MODES
    return first == second


class DeviceCommandState:
    """What one device was last told, shared by all ``Device`` objects of it."""

    def __init__(self) -> None:
        self.lock = asyncio.Lock()
        #: The newest known status, including what commands changed since.
        self.status: DeviceStatus | None = None
        self._pending: dict[StateKey, _Pending] = {}

    def observe(self, status: DeviceStatus) -> None:
        """Take a status just read, keeping commanded values the cloud lags on."""
        now = time.monotonic()
        for key, pending in list(self._pending.items()):
            if now >= pending.expires:
                del self._pending[key]
                continue
            seen = _read(status, key)
            if seen is _MISSING:
                continue
            stale = any(_same(key, seen, value) for value in pending.stale)
            if _same(key, seen, pending.target):
                # Confirmed, unless it can also be the value from before.
                if not any(_same(key, pending.target, value) for value in pending.stale):
                    del self._pending[key]
            elif stale:
                _write(status, key, pending.target)
            else:
                del self._pending[key]
        self.status = status

    def commit(self, key: StateKey, value: Any, statuses: Iterable[DeviceStatus]) -> None:
        """Record that a command set ``key`` to ``value`` and update ``statuses``."""
        statuses = list(statuses)
        before = [seen for seen in (_read(s, key) for s in statuses) if seen is not _MISSING]
        if not before:
            return
        pending = self._pending.get(key)
        stale = list(pending.stale) if pending else []
        for old in ([pending.target] if pending else []) + before:
            if not _same(key, old, value) and old not in stale:
                stale.append(old)
        if stale:
            self._pending[key] = _Pending(value, stale, time.monotonic() + COMMAND_STATE_TTL)
        for status in statuses:
            _write(status, key, value)


def command_state(client: Any, device_id: str) -> DeviceCommandState:
    """The command state of a device, kept on the client."""
    states = getattr(client, "_command_states", None)
    if states is None:
        states = client._command_states = {}
    state = states.get(device_id)
    if state is None:
        state = states[device_id] = DeviceCommandState()
    return state
