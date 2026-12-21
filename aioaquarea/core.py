"""Aquarea Client for asyncio."""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import time
from typing import Callable, List, Optional

import aiohttp

from .api_client import AquareaAPIClient
from .auth import (
    Authenticator,
    CCAppVersion,
    PanasonicSettings,
    RefreshTokenRejected,
)
from .command_state import DeviceCommandState, command_state
from .const import AQUAREA_SERVICE_BASE, AQUAREA_SERVICE_DEMO_BASE, AquareaEnvironment
from .consumption_manager import AquareaConsumptionManager
from .data import (
    Device,
    DeviceInfo,
    DeviceStatus,
    DeviceZoneStatus,
    ForceDHW,
    ForceHeater,
    HolidayTimer,
    OperationStatus,
    PowerfulTime,
    QuietMode,
    SpecialStatus,
    UpdateOperationMode,
    ZoneTemperatureSetUpdate,
)
from .decorators import auth_required
from .device_control import AquareaDeviceControl
from .device_manager import DeviceManager
from .entities import DeviceImpl
from .errors import AuthenticationError, AuthenticationErrorCodes
from .mfa import MfaChallenge
from .statistics import Consumption, ConsumptionReport, DateType
from .weekly_timer import WeeklyTimer

_LOGGER = logging.getLogger(__name__)

# Failed logins are remembered and re-raised without contacting Panasonic for a
# cooldown that doubles per consecutive failure (every password login makes
# Panasonic email the user).
LOGIN_COOLDOWN_INITIAL = 60.0
LOGIN_COOLDOWN_MAX = 900.0
# Upper bound for a whole login (seconds): a command can wait for one while it
# holds its device.
LOGIN_TIMEOUT = 60.0


class AquareaClient:  # Renamed Client to AquareaClient
    """Aquarea Client."""

    def __init__(
        self,
        session: aiohttp.ClientSession | None = None,
        username: str | None = None,
        password: str | None = None,
        refresh_login: bool = True,
        logger: Optional[logging.Logger] = None,
        environment: AquareaEnvironment = AquareaEnvironment.PRODUCTION,
        device_direct: bool = True,
        refresh_token: str | None = None,
        mfa_send_code: bool = True,
        refresh_token_callback: Callable[[str], object] | None = None,
    ):
        """
        Initializes a new instance of the `AquareaClient` class.

        Args:
            session (aiohttp.ClientSession, optional): The aiohttp client session. If omitted the client creates (and closes) its own.
            username (str, optional): The username for authentication. Defaults to None.
            password (str, optional): The password for authentication. Defaults to None.
            refresh_login (bool, optional): Whether to refresh the login. Defaults to True.
            logger (Optional[logging.Logger], optional): The logger instance. Defaults to None.
            environment (AquareaEnvironment, optional): The environment to use. Defaults to AquareaEnvironment.PRODUCTION.
            device_direct (bool, optional): Whether to use device direct mode. Defaults to True.
            refresh_token (str, optional): A refresh token from an earlier login (see
                ``refresh_token``). ``login`` tries it before the password, and with
                it the username and password may be omitted.
            mfa_send_code (bool, optional): Whether a login that needs SMS multi-factor
                authentication texts the code right away. Set to False for background
                logins that cannot ask the user for the code. Defaults to True.
            refresh_token_callback (Callable[[str], object], optional): Called with the
                new refresh token whenever a login or token refresh returned a different
                one than before (including the first one after a multi-factor login), so
                it can be stored. Must be a plain (non-async) function; its errors are logged.

        Raises:
            ValueError: If the environment is set to PRODUCTION and neither a username
                and password nor a refresh token are provided.
        """
        if (
            environment == AquareaEnvironment.PRODUCTION
            and not refresh_token
            and (not username or not password)
        ):
            raise ValueError("Username and password must be provided")

        self._login_lock = asyncio.Lock()
        self._owns_session = session is None
        self._sess = session if session is not None else aiohttp.ClientSession()
        self._username = username
        self._password = password
        self._refresh_login = refresh_login
        self._logger = logger or logging.getLogger("aioaquarea")
        self._last_login: dt.datetime = dt.datetime.min
        self._login_failures = 0
        self._login_failure: Exception | None = None
        self._login_retry_at = 0.0  # time.monotonic() value
        # When the current access token was issued (time.monotonic()), and the
        # one still rejected after waiting for it (see decorators.auth_required).
        self._token_issued_at: float | None = None
        self._rejected_token: str | None = None
        self._command_states: dict[str, DeviceCommandState] = {}
        self._environment = environment
        self._base_url = (
            AQUAREA_SERVICE_BASE
            if environment == AquareaEnvironment.PRODUCTION
            else AQUAREA_SERVICE_DEMO_BASE
        )
        self._device_direct = (
            device_direct if environment == AquareaEnvironment.PRODUCTION else False
        )
        self._settings = PanasonicSettings()
        self._app_version = CCAppVersion()
        self._authenticator = Authenticator(
            self._sess,
            self._settings,
            self._app_version,
            self._environment,
            self._logger,
            mfa_send_code=mfa_send_code,
        )
        self._device_manager = DeviceManager(
            self, self._settings, self._app_version, self._logger
        )
        self._api_client = AquareaAPIClient(
            self._sess,
            self._settings,
            self._app_version,
            self._environment,
            self._logger,
        )
        self._device_control = AquareaDeviceControl(self._api_client, self._base_url)
        self._consumption_manager = AquareaConsumptionManager(
            self._api_client, self._base_url, dt.timezone.utc
        )  # Pass timezone
        self._settings.username = username
        self._settings.password = password
        self._settings.access_token = self._api_client.access_token
        self._settings.refresh_token = refresh_token or None
        self._refresh_token_callback = refresh_token_callback
        self._notified_refresh_token = refresh_token or None
        self._settings.expires_at = None
        self._settings.scope = None
        self._settings.clientId = None

    @property
    def username(self) -> str | None:
        """The username used to login."""
        return self._username

    @property
    def password(self) -> str | None:
        """Return the password."""
        return self._password

    @property
    def refresh_token(self) -> str | None:
        """The current OAuth refresh token (a secret), if the login returned one.

        Store it and pass it to the constructor to log in again without the
        password or a multi-factor code. It can change on every token refresh
        (rotation), so read it again after each login or refresh.
        """
        return self._settings.refresh_token

    @property
    def mfa_challenge(self) -> MfaChallenge | None:
        """The pending multi-factor challenge, if a login is waiting for a code."""
        return self._authenticator.mfa_challenge

    @property
    def is_refresh_login_enabled(self) -> bool:
        """Return True if the client is allowed to refresh the login."""
        return self._refresh_login

    @property
    def token_expiration(self) -> Optional[dt.datetime]:
        """Return the expiration date of the token."""
        return self._api_client.token_expiration

    @property
    def is_logged(self) -> bool:
        """Return True if the user is logged in."""
        if not self._api_client.access_token:
            return False

        # We don't have an expiration time, so we assume the token is valid
        if not self._api_client.token_expiration:
            return True

        now = dt.datetime.now(tz=dt.timezone.utc)
        return now < self._api_client.token_expiration

    @property
    def logger(self) -> logging.Logger:
        """Return the logger."""
        return self._logger

    async def login(self) -> None:
        """Login to Aquarea and stores a token in the session.

        Tries the refresh token first and falls back to the password flow. A
        failed login is remembered and re-raised for a cooldown period.
        """
        intent = dt.datetime.now()
        async with self._login_lock:
            if self._last_login > intent:
                return

            if (
                self._login_failure is not None
                and time.monotonic() < self._login_retry_at
            ):
                raise self._login_failure

            try:
                async with asyncio.timeout(LOGIN_TIMEOUT):
                    await self._do_login()
            except Exception as err:
                self._login_failures += 1
                cooldown = min(
                    LOGIN_COOLDOWN_INITIAL * 2 ** (self._login_failures - 1),
                    LOGIN_COOLDOWN_MAX,
                )
                self._login_failure = err
                self._login_retry_at = time.monotonic() + cooldown
                raise

            self._login_failures = 0
            self._login_failure = None
            self._login_retry_at = 0.0

    async def _do_login(self) -> None:
        # Initialize app version on first login
        await self._app_version.init()

        if self._environment is AquareaEnvironment.DEMO:
            # In a real scenario, this would be handled by the Authenticator
            _ = await self._api_client.request("GET", "", referer=self._base_url)
            self._api_client.token_expiration = dt.datetime.now(
                dt.timezone.utc
            ) + dt.timedelta(days=1)
        else:
            refreshed = False
            if self._settings.refresh_token:
                try:
                    await self._authenticator.refresh_token()
                    refreshed = True
                except RefreshTokenRejected:
                    self._logger.debug("Refresh token rejected, using password login")
                    self._settings.refresh_token = None
            if not refreshed:
                if self._username and self._password:
                    await self._authenticator.authenticate(
                        self._username, self._password
                    )
                else:
                    raise AuthenticationError(
                        AuthenticationErrorCodes.TOKEN_EXPIRED,
                        "The refresh token was rejected and no password is available",
                    )

        if self._environment is not AquareaEnvironment.DEMO:
            self._apply_login_result()
        else:
            self._last_login = dt.datetime.now()

    def _apply_login_result(self) -> None:
        self._last_login = dt.datetime.now()
        self._token_issued_at = time.monotonic()
        self._api_client.access_token = self._settings.access_token
        self._api_client.token_expiration = dt.datetime.fromtimestamp(
            self._settings.expires_at, tz=dt.timezone.utc
        )
        token = self._settings.refresh_token
        if (
            token
            and token != self._notified_refresh_token
            and self._refresh_token_callback is not None
        ):
            try:
                self._refresh_token_callback(token)
            except Exception as err:  # a storing problem must not fail the login
                self._logger.error(
                    "refresh_token_callback failed (%s)", type(err).__name__
                )
            else:
                self._notified_refresh_token = token

    async def complete_mfa(self, code: str) -> None:
        """Finish a login that raised ``MfaRequiredError`` using the MFA ``code``.

        The code is the 6 digit code from the SMS or authenticator app (a
        24 character recovery code works too). Afterwards the client is logged
        in like after a normal login. Not blocked by the login failure
        cooldown.

        Raises ``AuthenticationError`` with code ``MFA_INVALID_CODE`` for a
        wrong code (may be retried), ``MFA_EXPIRED`` when the MFA transaction
        timed out (call ``login`` again) and ``API_ERROR`` for anything else.
        """
        async with self._login_lock:
            try:
                await self._authenticator.complete_mfa(code)
            except AuthenticationError as err:
                if err.error_code == AuthenticationErrorCodes.MFA_EXPIRED:
                    # Let the next login start over instead of replaying the
                    # cached MfaRequiredError.
                    self._login_failure = None
                    self._login_retry_at = 0.0
                raise
            self._apply_login_result()
            self._login_failures = 0
            self._login_failure = None
            self._login_retry_at = 0.0

    async def resend_mfa_code(self) -> MfaChallenge:
        """Text the SMS code again (SMS factor only); returns the challenge."""
        async with self._login_lock:
            return await self._authenticator.resend_mfa_code()

    @auth_required
    async def get_devices(self) -> list[DeviceInfo]:
        """Get list of devices and its configuration, without status."""
        return await self._device_manager.get_devices()

    @auth_required
    async def get_device_status(self, device_info: DeviceInfo) -> DeviceStatus:
        """Retrives device status.

        For a short while after a command, values the cloud still reports from
        before it are replaced by the commanded ones (see ``command_state``).
        """
        status = await self._device_manager.get_device_status(device_info)
        command_state(self, device_info.device_id).observe(status)
        return status

    # Not @auth_required: the calls it makes are, and a second level would
    # log in and wait a second time.
    async def get_device(
        self,
        device_info: DeviceInfo | None = None,
        device_id: str | None = None,
        consumption_refresh_interval: Optional[dt.timedelta] = None,
        timezone: dt.timezone = dt.timezone.utc,
    ) -> Device:
        """Retrieve device."""
        if not device_info and not device_id:
            raise ValueError("Either device_info or device_id must be provided")

        if not device_info:
            devices = await self.get_devices()
            device_info = next(
                filter(lambda d: d.device_id == device_id, devices), None
            )
            if not device_info:
                raise ValueError(f"Device with id '{device_id}' not found")

        device_status = await self.get_device_status(device_info)
        device_impl = DeviceImpl(
            device_info.device_id,
            device_info.long_id,
            device_info.name,
            device_info.firmware_version,
            device_info.model,
            device_info.has_tank,
            device_info.zones,
            device_status,
            self,
            consumption_refresh_interval,
            timezone,
            device_info=device_info,
        )
        # Ensure consumption data is refreshed during initial device setup
        if consumption_refresh_interval:
            await device_impl.__refresh_consumption__()
        return device_impl

    @auth_required
    async def post_device_operation_status(
        self, long_device_id: str, new_operation_status: OperationStatus
    ) -> None:
        """Post device operation status."""
        return await self._device_control.post_device_operation_status(
            long_device_id, new_operation_status
        )

    @auth_required
    async def post_device_tank_temperature(
        self, long_device_id: str, new_temperature: int
    ) -> None:
        """Post device tank temperature."""
        return await self._device_control.post_device_tank_temperature(
            long_device_id, new_temperature
        )

    @auth_required
    async def post_device_tank_operation_status(
        self,
        long_device_id: str,
        new_operation_status: OperationStatus,
        zones: list[DeviceZoneStatus],
    ) -> None:
        """Post device tank operation status."""
        return await self._device_control.post_device_tank_operation_status(
            long_device_id, new_operation_status, zones
        )

    @auth_required
    async def post_device_operation_update(
        self,
        long_id: str,
        mode: UpdateOperationMode,
        zones: dict[int, OperationStatus],
        operation_status: OperationStatus,
        tank_operation_status: OperationStatus,
        zone_temperature_updates: list[ZoneTemperatureSetUpdate] | None = None,
    ) -> None:
        """Post device operation update."""
        return await self._device_control.post_device_operation_update(
            long_id,
            mode,
            zones,
            operation_status,
            tank_operation_status,
            zone_temperature_updates,
        )

    @auth_required
    async def post_device_set_special_status(
        self,
        long_id: str,
        special_status: SpecialStatus | None,
        zones: list[ZoneTemperatureSetUpdate],
    ) -> None:
        """Post device operation update."""
        return await self._device_control.post_device_set_special_status(
            long_id, special_status, zones
        )

    @auth_required
    async def post_device_zone_heat_temperature(
        self, long_id: str, zone_id: int, temperature: int
    ) -> None:
        """Post device zone heat temperature."""
        return await self._device_control.post_device_zone_heat_temperature(
            long_id, zone_id, temperature
        )

    @auth_required
    async def post_device_zone_cool_temperature(
        self, long_id: str, zone_id: int, temperature: int
    ) -> None:
        """Post device zone cool temperature."""
        return await self._device_control.post_device_zone_cool_temperature(
            long_id, zone_id, temperature
        )

    @auth_required
    async def _post_device_zone_temperature(
        self, long_id: str, zone_id: int, temperature: int, key: str
    ) -> None:
        """Post device zone temperature."""
        return await self._device_control._post_device_zone_temperature(
            long_id, zone_id, temperature, key
        )

    @auth_required
    async def post_device_set_quiet_mode(self, long_id: str, mode: QuietMode) -> None:
        """Post quiet mode."""
        return await self._device_control.post_device_set_quiet_mode(long_id, mode)

    @auth_required
    async def post_device_force_dhw(self, long_id: str, force_dhw: ForceDHW) -> None:
        """Post quiet mode."""
        return await self._device_control.post_device_force_dhw(long_id, force_dhw)

    @auth_required
    async def post_device_force_heater(
        self, long_id: str, force_heater: ForceHeater
    ) -> None:
        """Post quiet mode."""
        return await self._device_control.post_device_force_heater(
            long_id, force_heater
        )

    @auth_required
    async def post_device_holiday_timer(
        self, long_id: str, holiday_timer: HolidayTimer
    ) -> None:
        """Post quiet mode."""
        return await self._device_control.post_device_holiday_timer(
            long_id, holiday_timer
        )

    @auth_required
    async def post_device_request_defrost(self, long_id: str) -> None:
        """Post quiet mode."""
        return await self._device_control.post_device_request_defrost(long_id)

    @auth_required
    async def post_device_set_powerful_time(
        self, long_id: str, powerful_time: PowerfulTime
    ) -> None:
        """Post powerful time."""
        return await self._device_control.post_device_set_powerful_time(
            long_id, powerful_time
        )

    @auth_required
    async def get_device_consumption(
        self, long_id: str, aggregation: DateType, date_input: str
    ) -> List[Consumption] | None:
        """Get device consumption."""
        return await self._consumption_manager.get_device_consumption(
            long_id, aggregation, date_input
        )

    @auth_required
    async def get_device_consumption_report(
        self,
        long_id: str,
        aggregation: DateType,
        date_input: str,
        *,
        raise_on_error: bool = False,
        retry_login: bool = True,
    ) -> ConsumptionReport | None:
        """Get the full consumption response: buckets, last year's buckets
        (YEAR only) and the tariff/currency. See ``ConsumptionReport``.

        With ``raise_on_error`` failures raise instead of returning None, and a
        response without data is an empty report (see
        ``AquareaConsumptionManager.get_device_consumption_report``).

        With ``retry_login=False`` an expired token (or HTTP 401/403) is
        raised as ``AuthenticationError`` instead of logging in again and
        repeating the request, so a caller that must not add requests to a
        block (a long history walk) sends exactly one."""
        return await self._consumption_manager.get_device_consumption_report(
            long_id, aggregation, date_input, raise_on_error=raise_on_error
        )

    @auth_required
    async def get_weekly_timer(self, long_id: str) -> WeeklyTimer:
        """Read the weekly schedule of a device (read only)."""
        return await self._device_manager.get_weekly_timer(long_id)

    @auth_required
    async def get_agreement_status(self) -> list[dict]:
        """Agreement types/versions the account has accepted (``/auth/v2/agreement/status``).

        Requests fail with ``AgreementNotAcceptedError`` (code 4103) when
        Panasonic published new terms; they are accepted in the Comfort Cloud app.
        """
        return await self._device_manager.get_agreement_status()

    async def close(self) -> None:
        """Close the aiohttp session, only if this client created it."""
        if self._owns_session:
            await self._sess.close()
