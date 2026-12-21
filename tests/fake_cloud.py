"""A fake Panasonic cloud behind the real library.

Commands are recorded and acknowledged, but the status does not change until a
test changes it: the real cloud can lag behind a command it accepted.
"""

from __future__ import annotations

import asyncio
import copy
import datetime as dt

import aiohttp
from aioresponses import CallbackResult

from aioaquarea.const import BASE_PATH_ACC
from aioaquarea.data import DeviceInfo, OperationMode, StatusDataMode

from .conftest import load_fixture

TRANSFER = f"{BASE_PATH_ACC}/remote/v1/app/common/transfer"
GROUP = f"{BASE_PATH_ACC}/device/group"
DEVICE_ID = "009A2W0000000001"
TOKEN_EXPIRES = {"code": 4100, "message": "Token expires"}


def device_info() -> DeviceInfo:
    return DeviceInfo(
        DEVICE_ID, "n", DEVICE_ID, OperationMode.Heat, True, "", "", [], StatusDataMode.LIVE
    )


class FakeCloud:
    def __init__(self, mocked, *, zones: int = 1) -> None:
        body = copy.deepcopy(load_fixture("live/status_direct1.json"))
        self.status = body["status"]
        self.body = body
        first = self.status["zoneStatus"][0]
        first.update(operationStatus=1, heatSet=30, coolSet=16)
        self.status["zoneStatus"] = [
            dict(copy.deepcopy(first), zoneId=i, zoneName=f"Z{i}") for i in range(1, zones + 1)
        ]
        self.status["tankStatus"]["operationStatus"] = 1
        self.status.update(operationMode=1, forceHeater=0, holidayTimer=0, powerful=0, quietMode=0)
        self.commands: list[dict] = []  # bodyParam of every command, without gwid
        self.status_reads = 0
        self.other_requests = 0
        #: answers ("expired", "blocked", "error", "timeout", "disconnect", "hang")
        #: consumed by the next transfer requests
        self.failures: list[str] = []
        self.tokens: list[str] = []  # bearer token of every transfer request
        mocked.post(TRANSFER, callback=self._transfer, repeat=True)

    async def _transfer(self, url, **kwargs):
        self.tokens.append(kwargs["headers"]["x-user-authorization-v2"][len("Bearer ") :])
        request = kwargs["json"]
        if self.failures:
            failure = self.failures.pop(0)
            if failure == "timeout":
                raise TimeoutError
            if failure == "disconnect":
                raise aiohttp.ServerDisconnectedError
            if failure == "hang":
                await asyncio.sleep(3600)
            if failure == "expired":
                return CallbackResult(status=401, payload=TOKEN_EXPIRES)
            if failure == "blocked":
                return CallbackResult(status=403, body="blocked", content_type="text/html")
            return CallbackResult(status=500, payload={})
        if "consumption" in request["apiName"]:
            self.other_requests += 1
            today = dt.date.today().strftime("%Y%m01")
            return CallbackResult(payload={"historyDataList": [{"dataTime": today}]})
        if request["requestMethod"] == "GET":
            self.status_reads += 1
            return CallbackResult(payload=copy.deepcopy(self.body))
        body = dict(request["bodyParam"])
        body.pop("gwid")
        self.commands.append(body)
        return CallbackResult(payload={})
