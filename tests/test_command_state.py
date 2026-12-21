"""Commands build on what was commanded last, not on the last poll."""

from __future__ import annotations

import asyncio

import pytest

from aioaquarea import command_state
from aioaquarea.data import (
    ExtendedOperationMode,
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


async def _device(client, mocked, **kwargs):
    cloud = FakeCloud(mocked, **kwargs)
    return cloud, await client.get_device(device_info=device_info())


def _zone(command: dict, zone_id: int = 1) -> dict:
    return next(z for z in command["zoneStatus"] if z["zoneId"] == zone_id)


async def test_set_mode_keeps_a_temperature_set_just_before(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await device.set_temperature(28, 1)
    await device.set_mode(UpdateOperationMode.HEAT, 1)
    assert _zone(cloud.commands[-1])["heatSet"] == 28


async def test_zone_command_keeps_a_tank_switched_off_just_before(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await device.tank.turn_off()
    await device.set_mode(UpdateOperationMode.OFF, 1)
    assert cloud.commands[-1]["tankStatus"] == {"operationStatus": 0}
    assert cloud.commands[-1]["operationStatus"] == 0
    assert cloud.commands[-1]["operationMode"] == 0


async def test_tank_command_keeps_a_zone_switched_off_just_before(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await device.set_mode(UpdateOperationMode.OFF, 1)
    await device.tank.turn_off()
    assert cloud.commands[-1]["zoneStatus"] == [{"zoneId": 1, "operationStatus": 0}]


@pytest.mark.parametrize(
    ("mode", "key", "other"),
    [
        (UpdateOperationMode.COOL, "coolSet", "heatSet"),
        (UpdateOperationMode.HEAT, "heatSet", "coolSet"),
    ],
)
async def test_temperature_after_mode_change_writes_that_modes_setpoint(
    logged_client, mocked, mode, key, other
):
    cloud, device = await _device(logged_client, mocked)
    cloud.status["operationMode"] = 2 if mode == UpdateOperationMode.HEAT else 1
    await device.refresh_data()
    await device.set_mode(mode, 1)
    await device.set_temperature(18, 1)
    assert cloud.commands[-2]["operationMode"] == mode.value
    assert cloud.commands[-1] == {"zoneStatus": [{"zoneId": 1, key: 18}]}
    assert other not in _zone(cloud.commands[-1])


async def test_concurrent_zone_commands_are_serialized(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked, zones=2)
    await asyncio.gather(
        device.set_mode(UpdateOperationMode.OFF, 1),
        device.set_mode(UpdateOperationMode.OFF, 2),
    )
    last = cloud.commands[-1]
    assert [z["operationStatus"] for z in last["zoneStatus"]] == [0, 0]


async def test_concurrent_commands_from_two_device_objects(logged_client, mocked):
    cloud, first = await _device(logged_client, mocked, zones=2)
    second = await logged_client.get_device(device_info=device_info())
    await asyncio.gather(
        first.set_mode(UpdateOperationMode.OFF, 1),
        second.set_mode(UpdateOperationMode.OFF, 2),
    )
    assert [z["operationStatus"] for z in cloud.commands[-1]["zoneStatus"]] == [0, 0]


async def test_quick_toggles_are_not_dropped(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    for call, values in (
        (device.set_force_heater, (ForceHeater.ON, ForceHeater.OFF)),
        (device.set_holiday_timer, (HolidayTimer.ON, HolidayTimer.OFF)),
        (device.set_powerful_time, (PowerfulTime.ON_30MIN, PowerfulTime.OFF)),
        (device.set_quiet_mode, (QuietMode.LEVEL1, QuietMode.OFF)),
    ):
        cloud.commands.clear()
        for value in values:
            await call(value)
        assert len(cloud.commands) == 2, call.__name__


async def test_quick_tank_and_device_toggles_are_not_dropped(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await device.tank.turn_off()
    await device.tank.turn_on()
    assert [c["tankStatus"]["operationStatus"] for c in cloud.commands] == [0, 1]
    cloud.commands.clear()
    await device.turn_off()
    await device.turn_on()
    assert cloud.commands == [{"operationStatus": 0}, {"operationStatus": 1}]
    cloud.commands.clear()
    await device.tank.set_target_temperature(55)
    await device.tank.set_target_temperature(48)
    assert [c["tankStatus"]["heatSet"] for c in cloud.commands] == [55, 48]


async def test_preset_survives_a_following_mode_command(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await device.set_special_status(SpecialStatus.ECO)
    eco = _zone(cloud.commands[-1])["heatSet"]
    assert eco == 25
    await device.set_mode(UpdateOperationMode.HEAT, 1)
    assert _zone(cloud.commands[-1])["heatSet"] == eco
    await device.set_special_status(None)
    assert _zone(cloud.commands[-1])["heatSet"] == 30


async def test_lagging_poll_keeps_the_commanded_state(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await device.tank.turn_off()
    await device.set_temperature(28, 1)
    await device.refresh_data()  # the cloud still reports the old values
    fresh = await logged_client.get_device(device_info=device_info())
    for polled in (device, fresh):
        assert polled.tank.operation_status == OperationStatus.OFF
        assert polled.zones[1].heat_target_temperature == 28


async def test_command_on_an_old_object_uses_the_newest_poll(logged_client, mocked):
    cloud, old = await _device(logged_client, mocked)
    cloud.status["tankStatus"]["operationStatus"] = 0  # switched off in the app
    await logged_client.get_device(device_info=device_info())
    await old.set_mode(UpdateOperationMode.HEAT, 1)
    assert cloud.commands[-1]["tankStatus"] == {"operationStatus": 0}


async def test_cloud_catching_up_then_an_external_change_is_shown(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await device.set_temperature(28, 1)
    cloud.status["zoneStatus"][0]["heatSet"] = 28
    await device.refresh_data()
    cloud.status["zoneStatus"][0]["heatSet"] = 30  # changed back in the app
    await device.refresh_data()
    assert device.zones[1].heat_target_temperature == 30


async def test_a_third_value_wins_over_the_commanded_one(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await device.set_temperature(28, 1)
    cloud.status["zoneStatus"][0]["heatSet"] = 33
    await device.refresh_data()
    assert device.zones[1].heat_target_temperature == 33


async def test_on_off_on_ignores_the_lagging_values_in_between(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await device.tank.turn_off()
    await device.tank.turn_on()
    for seen in (1, 0, 1):  # before, after the first and after the second command
        cloud.status["tankStatus"]["operationStatus"] = seen
        await device.refresh_data()
        assert device.tank.operation_status == OperationStatus.ON


async def test_commanded_state_expires(logged_client, mocked, monkeypatch):
    cloud, device = await _device(logged_client, mocked)
    monkeypatch.setattr(command_state, "COMMAND_STATE_TTL", 0.0)
    await device.tank.turn_off()
    await device.refresh_data()
    assert device.tank.operation_status == OperationStatus.ON


async def test_failed_command_changes_nothing(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    cloud.failures = ["error"]
    with pytest.raises(ApiError):
        await device.tank.turn_off()
    assert device.tank.operation_status == OperationStatus.ON
    await device.set_mode(UpdateOperationMode.HEAT, 1)
    assert cloud.commands[-1]["tankStatus"] == {"operationStatus": 1}


async def test_auto_mode_is_accepted_in_either_direction(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked)
    await device.set_mode(UpdateOperationMode.AUTO, 1)
    assert device.mode == ExtendedOperationMode.AUTO_HEAT
    await device.refresh_data()  # still HEAT in the cloud
    assert device.mode == ExtendedOperationMode.AUTO_HEAT
    cloud.status["operationMode"] = ExtendedOperationMode.AUTO_COOL.value
    await device.refresh_data()
    assert device.mode == ExtendedOperationMode.AUTO_COOL
