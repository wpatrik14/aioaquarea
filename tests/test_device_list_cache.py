"""The device list is cached only once it was read."""

from __future__ import annotations

import pytest

from aioaquarea.errors import ApiError

from .conftest import load_fixture
from .fake_cloud import GROUP


async def test_failed_device_list_is_read_again(logged_client, mocked):
    mocked.get(GROUP, status=500, payload={})
    mocked.get(GROUP, payload=load_fixture("live/device_group.json"))
    with pytest.raises(ApiError):
        await logged_client.get_devices()
    devices = await logged_client.get_devices()
    assert len(devices) == 1
    assert await logged_client.get_devices() == devices  # cached now


@pytest.mark.parametrize("answer", [{}, {"groupList": []}])
async def test_empty_device_list_is_not_cached(logged_client, mocked, answer):
    mocked.get(GROUP, payload=answer)
    mocked.get(GROUP, payload=load_fixture("live/device_group.json"))
    assert await logged_client.get_devices() == []
    assert len(await logged_client.get_devices()) == 1
