"""A hanging request or login must not hold the device for minutes."""

from __future__ import annotations

import asyncio

import pytest

from aioaquarea import api_client, core
from aioaquarea.data import QuietMode

from .fake_cloud import FakeCloud, device_info


async def test_hanging_request_times_out_and_frees_the_device(logged_client, mocked, monkeypatch):
    cloud = FakeCloud(mocked)
    device = await logged_client.get_device(device_info=device_info())
    monkeypatch.setattr(api_client, "REQUEST_TIMEOUT", 0.05)
    cloud.failures = ["hang"]
    first = asyncio.ensure_future(device.tank.turn_off())
    second = asyncio.ensure_future(device.set_quiet_mode(QuietMode.LEVEL1))
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(first, 2)
    await asyncio.wait_for(second, 2)
    assert cloud.commands == [{"quietMode": 1}]


async def test_hanging_login_times_out(client, monkeypatch):
    async def never(*args):
        await asyncio.sleep(3600)

    monkeypatch.setattr(core, "LOGIN_TIMEOUT", 0.05)
    monkeypatch.setattr(client, "_do_login", never)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(client.login(), 2)
