"""Switching the whole device off and on."""

from __future__ import annotations

from aioaquarea.data import OperationStatus, UpdateOperationMode

from .fake_cloud import FakeCloud, device_info
from .test_unconfirmed import _fail


async def _device(client, mocked, **kwargs):
    cloud = FakeCloud(mocked, **kwargs)
    return cloud, await client.get_device(device_info=device_info())


def _ops(device) -> tuple:
    return (
        device.operation_status,
        [zone.operation_status for zone in device.zones.values()],
        device.tank.operation_status,
    )


ON, OFF = OperationStatus.ON, OperationStatus.OFF


async def test_turn_off_marks_zones_and_tank_off(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked, zones=2)
    await device.turn_off()
    assert _ops(device) == (OFF, [OFF, OFF], OFF)
    await device.refresh_data()  # the cloud still reports everything on
    assert _ops(device) == (OFF, [OFF, OFF], OFF)
    # one zone switched on after that must not drag the rest on again
    await device.set_mode(UpdateOperationMode.HEAT, 1)
    assert [z["operationStatus"] for z in cloud.commands[-1]["zoneStatus"]] == [1, 0]
    assert cloud.commands[-1]["tankStatus"] == {"operationStatus": 0}


async def test_turn_on_after_turn_off_keeps_the_earlier_zones_and_tank(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked, zones=2)
    await device.set_mode(UpdateOperationMode.OFF, 2)
    await device.turn_off()
    await device.turn_on()
    assert cloud.commands[-1] == {"operationStatus": 1}
    assert _ops(device) == (ON, [ON, OFF], ON)
    await device.set_mode(UpdateOperationMode.HEAT, 1)
    assert [z["operationStatus"] for z in cloud.commands[-1]["zoneStatus"]] == [1, 0]
    assert cloud.commands[-1]["tankStatus"] == {"operationStatus": 1}


async def test_read_after_turn_on_wins_over_the_assumed_zones(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked, zones=2)
    await device.turn_off()
    await device.turn_on()
    cloud.status["tankStatus"]["operationStatus"] = 0  # the unit left the tank off
    await device.refresh_data()
    assert device.tank.operation_status == OFF


async def test_failed_turn_on_still_restores_on_the_retry(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked, zones=2)
    await device.turn_off()
    await _fail(cloud, device.turn_on())
    assert _ops(device) == (OFF, [OFF, OFF], OFF)
    await device.tank.turn_off()  # the unit may be on again: sent, not skipped
    assert cloud.commands[-1]["tankStatus"] == {"operationStatus": 0}
    await device.turn_off()
    await _fail(cloud, device.turn_on())
    await device.turn_on()
    assert cloud.commands[-1] == {"operationStatus": 1}
    assert _ops(device) == (ON, [ON, ON], OFF)  # the tank was switched off since


async def test_turn_off_memory_is_dropped_once_the_unit_is_seen_on(logged_client, mocked):
    cloud, device = await _device(logged_client, mocked, zones=2)
    await device.turn_off()
    for zone in cloud.status["zoneStatus"]:
        zone["operationStatus"] = 0
    cloud.status["tankStatus"]["operationStatus"] = 0
    await device.refresh_data()  # the cloud caught up
    cloud.status["zoneStatus"][0]["operationStatus"] = 1  # zone 1 on in the app
    await device.refresh_data()
    await device.set_mode(UpdateOperationMode.OFF, 1)  # and off again, here
    cloud.status["zoneStatus"][0]["operationStatus"] = 0
    await device.refresh_data()
    await device.turn_on()
    assert _ops(device) == (ON, [OFF, OFF], OFF)
