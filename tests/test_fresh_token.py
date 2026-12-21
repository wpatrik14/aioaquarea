"""A token Panasonic only just issued can be rejected for a few seconds."""

from __future__ import annotations

import asyncio
import datetime as dt

import pytest

from aioaquarea import DateType
from aioaquarea.errors import AuthenticationError

from .conftest import NEW_ACCESS_TOKEN, mock_refresh_flow
from .fake_cloud import TRANSFER, FakeCloud, device_info


@pytest.fixture
def sleeps(monkeypatch):
    """Record the backoff waits instead of waiting."""
    waits: list[float] = []
    real_sleep = asyncio.sleep

    async def fake_sleep(delay, *args):
        waits.append(delay)
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)
    return waits


def _age_token(client) -> None:
    client._token_issued_at -= 3600


def _logins(mocked) -> int:
    return sum(len(v) for k, v in mocked.requests.items() if "oauth/token" in str(k[1]))


async def test_fresh_token_is_retried_not_replaced(logged_client, mocked, sleeps):
    cloud = FakeCloud(mocked)
    cloud.failures = ["expired", "expired"]
    status = await logged_client.get_device_status(device_info())
    assert status.zones
    assert sleeps == [1, 2]
    assert len(set(cloud.tokens)) == 1
    assert _logins(mocked) == 0


async def test_fresh_token_backoff_is_bounded_and_not_repeated(logged_client, mocked, sleeps):
    cloud = FakeCloud(mocked)
    cloud.failures = ["expired"] * 20
    with pytest.raises(AuthenticationError):
        await logged_client.get_device(device_info=device_info())
    assert sleeps == [1, 2, 4, 8]
    assert len(cloud.tokens) == 5
    with pytest.raises(AuthenticationError):  # the same token: fail at once
        await logged_client.get_device_status(device_info())
    assert sleeps == [1, 2, 4, 8]
    assert len(cloud.tokens) == 6
    assert _logins(mocked) == 0


async def test_old_token_logs_in_once_then_waits_for_the_new_one(logged_client, mocked, sleeps):
    cloud = FakeCloud(mocked)
    _age_token(logged_client)
    mock_refresh_flow(mocked)
    cloud.failures = ["expired", "expired", "expired"]
    await logged_client.get_device(device_info=device_info())
    assert sleeps == [1, 2]
    assert cloud.tokens[1:] == [NEW_ACCESS_TOKEN] * 3
    assert _logins(mocked) == 1


async def test_get_device_with_a_dead_token_logs_in_once(logged_client, mocked, sleeps):
    cloud = FakeCloud(mocked)
    _age_token(logged_client)
    mock_refresh_flow(mocked)
    cloud.failures = ["expired"] * 30
    with pytest.raises(AuthenticationError):
        await logged_client.get_device(device_info=device_info())
    assert _logins(mocked) == 1
    assert sleeps == [1, 2, 4, 8]


async def test_blocked_request_is_neither_retried_nor_relogged(logged_client, mocked, sleeps):
    cloud = FakeCloud(mocked)
    cloud.failures = ["blocked"]
    with pytest.raises(AuthenticationError, match="status 403"):
        await logged_client.get_device_status(device_info())
    assert sleeps == []
    assert len(cloud.tokens) == 1
    assert _logins(mocked) == 0


async def test_retry_login_false_sends_one_request(logged_client, mocked, sleeps):
    cloud = FakeCloud(mocked)
    cloud.failures = ["expired"]
    with pytest.raises(AuthenticationError):
        await logged_client.get_device_consumption_report(
            "x", DateType.YEAR, dt.date.today().strftime("%Y%m01"), retry_login=False
        )
    assert sleeps == []
    assert len(cloud.tokens) == 1


async def test_command_with_a_fresh_token_is_sent_after_the_wait(logged_client, mocked, sleeps):
    cloud = FakeCloud(mocked)
    device = await logged_client.get_device(device_info=device_info())
    cloud.failures = ["expired"]
    await device.tank.turn_off()
    assert [c["tankStatus"] for c in cloud.commands] == [{"operationStatus": 0}]
    assert sleeps == [1]


async def test_login_by_another_call_is_reused(logged_client, mocked, sleeps, monkeypatch):
    """A request that failed with a token replaced meanwhile does not log in again."""
    cloud = FakeCloud(mocked)
    _age_token(logged_client)
    cloud.failures = ["expired"]
    manager = logged_client._device_manager
    real = manager.get_device_status
    calls = []

    async def replaced_meanwhile(info):
        calls.append(info)
        try:
            return await real(info)
        except AuthenticationError:
            logged_client._api_client.access_token = NEW_ACCESS_TOKEN
            logged_client._settings.access_token = NEW_ACCESS_TOKEN
            raise

    monkeypatch.setattr(manager, "get_device_status", replaced_meanwhile)
    await logged_client.get_device_status(device_info())
    assert len(calls) == 2
    assert cloud.tokens[-1] == NEW_ACCESS_TOKEN
    assert _logins(mocked) == 0


async def test_old_token_rejected_again_after_login_raises(logged_client, mocked, monkeypatch):
    cloud = FakeCloud(mocked)
    _age_token(logged_client)
    logins = []

    async def login():
        logins.append(1)

    monkeypatch.setattr(logged_client, "login", login)
    cloud.failures = ["expired"] * 3
    with pytest.raises(AuthenticationError):
        await logged_client.get_device_status(device_info())
    assert len(logins) == 1
    assert len(cloud.tokens) == 2


async def test_missing_authentication_token_logs_in_again(logged_client, mocked, monkeypatch):
    _age_token(logged_client)
    mock_refresh_flow(mocked)
    mocked.post(TRANSFER, status=403, payload={"message": "Missing Authentication Token"})
    mocked.post(TRANSFER, payload={})
    logged_client._last_login = dt.datetime.min
    await logged_client.post_device_request_defrost("x")
    assert _logins(mocked) == 1
