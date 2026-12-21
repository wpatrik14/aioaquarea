"""A command that failed without a clear answer may have reached the unit."""

from __future__ import annotations

import asyncio

import aiohttp
import pytest

from aioaquarea import command_state
from aioaquarea.data import (
    ForceHeater,
    HolidayTimer,
    OperationStatus,
    PowerfulTime,
    QuietMode,
    SpecialStatus,
    UpdateOperationMode,
)
from aioaquarea.errors import ApiError

from .fake_cloud import FakeCloud, device_info

FAILURES = {
    "timeout": TimeoutError,
    "disconnect": aiohttp.ClientError,
    "error": ApiError,  # HTTP 500
    "hang": asyncio.CancelledError,  # the caller gives up
}


async def _device(client, mocked, **kwargs):
    cloud = FakeCloud(mocked, **kwargs)
    return cloud, await client.get_device(device_info=device_info())


async def _fail(cloud, command, failure="timeout"):
    """Run a command that fails in the given way."""
    cloud.failures = [failure]
    task = asyncio.ensure_future(command)
    if failure == "hang":
        for _ in range(20):
            await asyncio.sleep(0)
        task.cancel()
    with pytest.raises(FAILURES[failure]):
        await task


@pytest.mark.parametrize("failure", FAILURES)
async def test_opposite_command_is_sent_after_a_failure(logged_client, mocked, failure):
    cloud, device = await _device(logged_client, mocked)
    await _fail(cloud, device.set_force_heater(ForceHeater.ON), failure)
    assert device.command_unconfirmed("force_heater")
    await device.set_force_heater(ForceHeater.OFF)  # what the state still says
    assert cloud.commands == [{"forceHeater": 0}]
    assert not device.command_unconfirmed("force_heater")


@pytest.mark.parametrize(
    ("command", "attempted", "current", "field"),
    [
        ("set_holiday_timer", HolidayTimer.ON, HolidayTimer.OFF, "holiday_timer"),
        ("set_powerful_time", PowerfulTime.ON_30MIN, PowerfulTime.OFF, "powerful_time"),
        ("set_quiet_mode", QuietMode.LEVEL1, QuietMode.OFF, "quiet_mode"),
    ],
)
async def test_other_device_values(logged_client, mocked, command, attempted, current, field):
    cloud, device = await _device(logged_client, mocked)
    await _fail(cloud, getattr(device, command)(attempted))
    assert device.command_unconfirmed(field)
    await getattr(device, command)(current)
    assert len(cloud.commands) == 1


async def test_tank_and_device_switches_after_a_failure(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await _fail(cloud, device.tank.turn_off())
    assert device.tank.command_unconfirmed("operation_status")
    await device.tank.turn_on()  # known state still says on
    assert cloud.commands[-1]["tankStatus"] == {"operationStatus": 1}
    cloud.commands.clear()
    await _fail(cloud, device.tank.set_target_temperature(55))
    await device.tank.set_target_temperature(48)
    assert cloud.commands == [{"tankStatus": {"heatSet": 48}}]
    cloud.commands.clear()
    await _fail(cloud, device.turn_off())
    await device.turn_on()
    assert cloud.commands == [{"operationStatus": 1}]


async def test_preset_after_a_failure_restores_the_known_setpoints(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await _fail(cloud, device.set_special_status(SpecialStatus.ECO))
    await device.set_special_status(None)
    assert cloud.commands[-1]["specialStatus"] == 0
    assert cloud.commands[-1]["zoneStatus"][0]["heatSet"] == 30


async def test_failed_mode_command_marks_the_zone(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked, zones=2)
    await _fail(cloud, device.set_mode(UpdateOperationMode.OFF, 1))
    assert device.command_unconfirmed("operation_status", zone_id=1)
    assert not device.command_unconfirmed("operation_status", zone_id=2)


async def test_read_of_the_old_value_does_not_settle_at_once(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await _fail(cloud, device.set_force_heater(ForceHeater.ON))
    await device.refresh_data()  # the cloud may lag
    assert device.command_unconfirmed("force_heater")


async def test_read_of_the_attempted_value_settles(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await _fail(cloud, device.set_force_heater(ForceHeater.ON))
    cloud.status["forceHeater"] = 1
    await device.refresh_data()
    assert device.force_heater == ForceHeater.ON
    assert not device.command_unconfirmed("force_heater")
    await device.set_force_heater(ForceHeater.ON)  # settled: nothing to send
    assert cloud.commands == []


async def test_any_read_after_the_window_settles(logged_client, mocked, monkeypatch):
    cloud, device = await _device(logged_client, mocked)
    monkeypatch.setattr(command_state, "COMMAND_STATE_TTL", 0.0)
    await _fail(cloud, device.set_force_heater(ForceHeater.ON))
    assert device.command_unconfirmed("force_heater")  # until a read
    await device.refresh_data()
    assert not device.command_unconfirmed("force_heater")


async def test_failed_change_back_is_believed_when_the_cloud_shows_it(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await device.tank.turn_off()
    await _fail(cloud, device.tank.turn_on())
    await device.refresh_data()  # the cloud says on: the failed command arrived
    assert device.tank.operation_status == OperationStatus.ON


async def test_lagging_value_of_a_failed_command_is_overridden(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await _fail(cloud, device.tank.turn_off())
    await device.tank.turn_on()
    cloud.status["tankStatus"]["operationStatus"] = 0  # the failed one arrives first
    await device.refresh_data()
    assert device.tank.operation_status == OperationStatus.ON
