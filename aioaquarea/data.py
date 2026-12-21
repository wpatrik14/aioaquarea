"""Data models for aioaquarea."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from enum import Enum, IntEnum, StrEnum

from .const import PANASONIC
from .statistics import Consumption, ConsumptionType
from .util import LimitedSizeDict, limit_range


class ZoneSensor(StrEnum):
    """Zone sensor types"""

    EXTERNAL = "External"
    INTERNAL = "Internal"
    WATER_TEMPERATURE = "Water temperature"
    THERMISTOR = "Thermistor"
    UNKNOWN = "Unknown"


# Numeric ``zoneSensor`` values of the device status. Only 0 has been seen, on a
# water temperature (buffer tank) zone with a 20-55 C setpoint range; the other
# values are not mapped until they are confirmed, and are reported as UNKNOWN
# (which keeps setting the temperature and eco/comfort enabled, as before).
ZONE_SENSOR_IDS: dict[int, ZoneSensor] = {
    0: ZoneSensor.WATER_TEMPERATURE,
}


class SensorMode(StrEnum):
    """Sensor mode"""

    DIRECT = "Direct"
    COMPENSATION_CURVE = "Compensation curve"


class OperationMode(Enum):
    Auto = 0
    Dry = 1
    Cool = 2
    Heat = 3
    Fan = 4


class Power(Enum):
    Off = 0
    On = 1


class AirSwingUD(Enum):
    Auto = -1
    Up = 0
    UpMid = 3
    Mid = 2
    DownMid = 4
    Down = 1
    Swing = 5


class AirSwingLR(Enum):
    Auto = -1
    Left = 1
    LeftMid = 5
    Mid = 2
    RightMid = 4
    Right = 0
    Unavailable = 6


class EcoMode(Enum):
    Auto = 0
    Powerful = 1
    Quiet = 2


class AirSwingAutoMode(Enum):
    Disabled = 1
    Both = 0
    AirSwingLR = 3
    AirSwingUD = 2


class FanSpeed(Enum):
    Auto = 0
    Low = 1
    LowMid = 2
    Mid = 3
    HighMid = 4
    High = 5


class DataMode(Enum):
    Day = 0
    Week = 1
    Month = 2
    Year = 4


class NanoeMode(Enum):
    Unavailable = 0
    Off = 1
    On = 2
    ModeG = 3
    All = 4


class EcoNaviMode(Enum):
    Unavailable = 0
    Off = 1
    On = 2


class EcoFunctionMode(Enum):
    Unavailable = 0
    Off = 1
    On = 2


class ZoneMode(Enum):
    Off = 0
    On = 1


class IAutoXMode(Enum):
    Unavailable = 0
    Off = 1
    On = 2


class StatusDataMode(Enum):
    LIVE = 0
    CACHED = 1


class OperationStatus(IntEnum):
    """Operation status"""

    ON = 1
    OFF = 0
    UNKNOWN = 2


class ZoneType(StrEnum):
    ROOM = "Room"
    UNKNOWN = "Unknown"


class ExtendedOperationMode(IntEnum):
    OFF = 0
    HEAT = 1
    COOL = 2
    AUTO_HEAT = 3
    AUTO_COOL = 4


class UpdateOperationMode(IntEnum):
    """Values used to change the operation mode of the device"""

    OFF = 0
    HEAT = 2
    COOL = 3
    AUTO = 8


class DeviceAction(IntEnum):
    """Device action"""

    OFF = 0
    IDLE = 1
    HEATING = 2
    COOLING = 3
    HEATING_WATER = 4


class DeviceDirection(IntEnum):
    """Device direction"""

    IDLE = 0
    PUMP = 1
    WATER = 2


class PumpDuty(IntEnum):
    """Pump duty"""

    OFF = 0
    ON = 1


class QuietMode(IntEnum):
    """Quiet mode level"""

    OFF = 0
    LEVEL1 = 1
    LEVEL2 = 2
    LEVEL3 = 3


class ForceDHW(IntEnum):
    """Force DHW"""

    OFF = 0
    ON = 1


class ForceHeater(IntEnum):
    """Force Heater"""

    OFF = 0
    ON = 1


class HolidayTimer(IntEnum):
    """Holiday Timer"""

    OFF = 0
    ON = 1


class DeviceModeStatus(IntEnum):
    """Device mode status"""

    NORMAL = 0
    DEFROST = 1


class PowerfulTime(IntEnum):
    """Powerful time"""

    OFF = 0
    ON_30MIN = 1
    ON_60MIN = 2
    ON_90MIN = 3


class SpecialStatus(IntEnum):
    """Special status (eco/comfort preset) of the device.

    The status reports ``specialStatus`` 0 for "no preset", which the library
    exposes as ``None``.
    """

    ECO = 1
    COMFORT = 2


def parse_special_status(value: object) -> SpecialStatus | None:
    """Map a raw ``specialStatus`` value to ``SpecialStatus`` (0/unknown -> None)."""
    try:
        return SpecialStatus(value) if value else None
    except (ValueError, TypeError):
        return None


@dataclass
class TemperatureModifiers:
    heat: int | None
    cool: int | None


@dataclass
class TankStatus:
    """Tank status"""

    operation_status: OperationStatus
    temperature: int
    heat_max: int
    heat_min: int
    heat_set: int


@dataclass
class FaultError:
    error_message: str
    error_code: str


@dataclass
class DeviceZoneInfo:
    """Device zone info"""

    zone_id: int
    name: str
    type: ZoneType
    cool_mode: bool
    zone_sensor: ZoneSensor
    heat_sensor: SensorMode
    cool_sensor: SensorMode | None
    zone_type_id: int | None = None
    """Raw ``zoneType`` value of the device status (meaning unverified)."""
    zone_sensor_id: int | None = None
    """Raw ``zoneSensor`` value of the device status (see ``ZONE_SENSOR_IDS``)."""


@dataclass
class DeviceZoneStatus:
    """Device zone status"""

    zone_id: int
    temperature: int
    operation_status: OperationStatus
    heat_max: int | None
    heat_min: int | None
    heat_set: int | None
    cool_max: int | None
    cool_min: int | None
    cool_set: int | None
    comfort_heat: int | None
    comfort_cool: int | None
    eco_heat: int | None
    eco_cool: int | None
    name: str | None = None
    """User-given zone name (``zoneName``), if the status reports one."""
    zone_type_id: int | None = None
    """Raw ``zoneType`` value (meaning unverified)."""
    zone_sensor_id: int | None = None
    """Raw ``zoneSensor`` value (see ``ZONE_SENSOR_IDS``)."""


@dataclass
class DeviceInfo:
    """Aquarea device info"""

    device_id: str
    name: str
    long_id: str
    mode: OperationMode
    has_tank: bool
    firmware_version: str
    model: str  # Added model attribute
    zones: list[DeviceZoneInfo]
    status_data_mode: StatusDataMode  # New field
    connection_status: int | None = None
    """``connectionStatus`` from the device list (0 seen while reachable; other values unverified)."""
    dhw_flag: bool | None = None
    """``dhwFlg`` from the device list (false on a unit with a tank; semantics unverified)."""


@dataclass()
class DeviceStatus:
    """Device status

    Parameters
    ----------
    special_status : SpecialStatus  | None
        Current special status of the device. As of now it only supports one value at a time.
    """

    long_id: str
    operation_status: OperationStatus
    device_status: DeviceModeStatus
    temperature_outdoor: int
    operation_mode: ExtendedOperationMode
    fault_status: list[FaultError]
    direction: DeviceDirection
    pump_duty: PumpDuty
    tank_status: list[TankStatus]
    zones: list[DeviceZoneStatus]
    quiet_mode: QuietMode
    force_dhw: ForceDHW
    force_heater: ForceHeater
    holiday_timer: HolidayTimer
    powerful_time: PowerfulTime
    special_status: SpecialStatus | None
    water_pressure: float | None = None
    data_mode: StatusDataMode = StatusDataMode.LIVE
    """LIVE (``deviceDirect=1``) or CACHED (``deviceDirect=0`` fallback, which has
    no ``waterPressure`` and can report a different ``direction``)."""
    cool_mode: int | None = None
    """Raw ``coolMode`` (non-zero seen on a cooling capable unit; values unverified)."""
    tank_flag: int | None = None
    """Raw ``tank`` flag (1 = the unit has a DHW tank)."""
    bivalent: int | None = None
    bivalent_actual: int | None = None
    external_heater: int | None = None
    electric_anode: int | None = None
    control_box: int | None = None
    uncontrollable: bool | None = None
    service_type: str | None = None
    multi_od_connection: int | None = None
    model_series_selection: int | None = None
    stand_alone: int | None = None


@dataclass
class ZoneTemperatureSetUpdate:
    zone_id: int
    cool_set: int | None
    heat_set: int | None


@dataclass
class OperationStatusUpdate:
    """Operation status update for a lista of devices"""

    status: list[DeviceOperationStatusUpdate]


@dataclass
class DeviceOperationStatusUpdate:
    """Device operation status update"""

    # pylint: disable=invalid-name
    deviceGuid: str
    operationStatus: OperationStatus


class DeviceZone:
    """Device zone"""

    _info: DeviceZoneInfo
    _status: DeviceZoneStatus | None

    def __init__(self, info: DeviceZoneInfo, status: DeviceZoneStatus | None) -> None:
        self._info = info
        self._status = status

        eco_heat = self._status.eco_heat if self._status else None
        eco_cool = self._status.eco_cool if self._status else None
        comfort_heat = self._status.comfort_heat if self._status else None
        comfort_cool = self._status.comfort_cool if self._status else None

        self._temperature_modifiers = {
            SpecialStatus.ECO: TemperatureModifiers(eco_heat, eco_cool),
            SpecialStatus.COMFORT: TemperatureModifiers(comfort_heat, comfort_cool),
        }

    @property
    def zone_id(self) -> int:
        """Zone ID"""
        return self._info.zone_id

    @property
    def name(self) -> str:
        """Zone name: the user-given ``zoneName`` if reported, else ``Zone N``"""
        return self._info.name

    @property
    def zone_type_id(self) -> int | None:
        """Raw ``zoneType`` value reported by the device (meaning unverified)"""
        return self._info.zone_type_id

    @property
    def zone_sensor_id(self) -> int | None:
        """Raw ``zoneSensor`` value reported by the device"""
        return self._info.zone_sensor_id

    @property
    def operation_status(self) -> OperationStatus:
        """Gets the zone operation status (ON/OFF)"""
        return self._status.operation_status if self._status else OperationStatus.OFF

    @property
    def temperature(self) -> int:
        """Gets the zone temperature"""
        return self._status.temperature if self._status else 0

    @property
    def cool_mode(self) -> bool:
        """Gets if the zone supports cool mode"""
        return self._info.cool_mode

    @property
    def type(self) -> ZoneType:
        """Gets the zone type"""
        return self._info.type

    @property
    def sensor_mode(self) -> ZoneSensor:
        """Gets the zone sensor mode"""
        return self._info.zone_sensor

    @property
    def heat_sensor_mode(self) -> SensorMode:
        """Gets the heat sensor mode"""
        return self._info.heat_sensor

    @property
    def cool_sensor_mode(self) -> SensorMode | None:
        """Gets the heat sensor mode"""
        return self._info.cool_sensor

    @property
    def cool_target_temperature(self) -> int | None:
        """Gets the target temperature for cool mode of the zone"""
        return self._status.cool_set if self._status else None

    @property
    def heat_target_temperature(self) -> int | None:
        """Gets the target temperature for heat mode of the zone"""
        return self._status.heat_set if self._status else None

    @property
    def cool_max(self) -> int | None:
        """Gets the maximum allowed temperature for cool mode of the zone"""
        return self._status.cool_max if self._status else None

    @property
    def cool_min(self) -> int | None:
        """Gets the minimum allowed temperature for cool mode of the zone"""
        return self._status.cool_min if self._status else None

    @property
    def heat_max(self) -> int | None:
        """Gets the maximum allowed temperature for heat mode of the zone"""
        return self._status.heat_max if self._status else None

    @property
    def heat_min(self) -> int | None:
        """Gets the minimum allowed temperature for heat mode of the zone"""
        return self._status.heat_min if self._status else None

    @property
    def supports_set_temperature(self) -> bool:
        """Gets if the zone supports setting the temperature"""
        return self.sensor_mode != ZoneSensor.EXTERNAL

    @property
    def supports_special_status(self) -> bool:
        """Gets if the zone supports special status"""
        return self.sensor_mode != ZoneSensor.EXTERNAL

    @property
    def eco(self) -> TemperatureModifiers:
        """Gets the eco temperature modifiers for the zone"""
        return self.temperature_modifiers[SpecialStatus.ECO]

    @property
    def comfort(self) -> TemperatureModifiers:
        """Gets the confort temperature modifiers for the zone"""
        return self.temperature_modifiers[SpecialStatus.COMFORT]

    @property
    def temperature_modifiers(self) -> dict[SpecialStatus, TemperatureModifiers]:
        """Gets the temperature modifiers for the zone"""
        return self._temperature_modifiers


class Tank(ABC):
    """Tank"""

    _status: TankStatus

    def __init__(self, tank_status: TankStatus, device: Device) -> None:
        self._status = tank_status
        self._device = device
        super().__init__()

    @property
    def operation_status(self) -> OperationStatus:
        """The operation status of the tank"""
        return self._status.operation_status

    @property
    def temperature(self) -> int:
        """The temperature of the tank"""
        return self._status.temperature

    @property
    def heat_max(self) -> int:
        """The maximum heat temperature of the tank"""
        return self._status.heat_max

    @property
    def heat_min(self) -> int:
        """The minimum heat temperature of the tank"""
        return self._status.heat_min

    @property
    def target_temperature(self) -> int:
        """The target temperature of the tank"""
        return self._status.heat_set

    def command_unconfirmed(self, field: str) -> bool:
        """Whether a failed command may have changed ``field`` all the same."""
        return False

    async def set_target_temperature(self, value: int):
        """Sets the target temperature of the tank if supported"""
        changed = self.target_temperature != value or self.command_unconfirmed("heat_set")
        if changed and self.heat_min <= value <= self.heat_max:
            await self.__set_target_temperature__(value)

    @abstractmethod
    async def __set_target_temperature__(self, value: int) -> None:
        """Sets the target temperature of the tank if supported"""

    @abstractmethod
    async def __set_operation_status__(self, status: OperationStatus) -> None:
        """Set the operation status of the device"""

    async def turn_off(self) -> None:
        """Turn off the tank"""
        if self.operation_status == OperationStatus.ON or self.command_unconfirmed(
            "operation_status"
        ):
            await self.__set_operation_status__(OperationStatus.OFF)

    async def turn_on(self) -> None:
        """Turn on the tank"""
        if self.operation_status == OperationStatus.OFF or self.command_unconfirmed(
            "operation_status"
        ):
            # Check if device has any active zones
            await self.__set_operation_status__(OperationStatus.ON)


def merge_zone_infos(
    info_zones: list[DeviceZoneInfo], status: DeviceStatus
) -> list[DeviceZoneInfo]:
    """Zone descriptions for a device, with the device status as the source of truth.

    ``/device/group`` lists placeholder zones (a bare ``{"zoneId": 2}`` for an
    unconfigured zone 2) and has no names, types or sensors; the status
    ``zoneStatus[]`` lists only the configured zones, with ``zoneName``,
    ``zoneType`` and ``zoneSensor``. When the status has zones they decide which
    zones exist; otherwise the ``info_zones`` are kept as they are.

    Cooling: the status ``coolMode`` decides when present (non-zero = cooling
    capable; the meaning of the individual values is unverified). Without it the
    old heuristic is used: the device list said so, or the zone reports a
    cooling setpoint range.
    """
    status_zones = [z for z in status.zones if z.zone_id is not None]
    if not status_zones:
        return list(info_zones)

    by_id = {zone.zone_id: zone for zone in info_zones}
    merged: list[DeviceZoneInfo] = []
    for zone_status in status_zones:
        base = by_id.get(zone_status.zone_id)
        if status.cool_mode is not None:
            cool_mode = bool(status.cool_mode)
        else:
            cool_mode = bool(base and base.cool_mode) or (
                zone_status.cool_min is not None and zone_status.cool_max is not None
            )
        if zone_status.zone_sensor_id is not None:
            zone_sensor = ZONE_SENSOR_IDS.get(zone_status.zone_sensor_id, ZoneSensor.UNKNOWN)
        elif base is not None and isinstance(base.zone_sensor, ZoneSensor):
            zone_sensor = base.zone_sensor
        else:
            zone_sensor = ZoneSensor.UNKNOWN
        merged.append(
            DeviceZoneInfo(
                zone_id=zone_status.zone_id,
                name=zone_status.name
                or (base.name if base else None)
                or f"Zone {zone_status.zone_id}",
                type=base.type if base else ZoneType.UNKNOWN,
                cool_mode=cool_mode,
                zone_sensor=zone_sensor,
                heat_sensor=base.heat_sensor if base else SensorMode.DIRECT,
                cool_sensor=base.cool_sensor if base else SensorMode.DIRECT,
                zone_type_id=zone_status.zone_type_id,
                zone_sensor_id=zone_status.zone_sensor_id,
            )
        )
    return merged


class Device(ABC):
    """Aquarea Device"""

    _zones: dict[int, DeviceZone]

    def __init__(self, info: DeviceInfo, status: DeviceStatus) -> None:
        self._info = info  # Store the DeviceInfo object
        self._status = status
        self.manufacturer = (
            PANASONIC  # This can remain a direct assignment if it's constant
        )
        self._tank: Tank | None = None
        self._consumption: dict[datetime, Consumption] = LimitedSizeDict(5)
        self._zones = {}
        self.__build_zones__(info.zones)

    def __build_zones__(self, zones_info: list[DeviceZoneInfo]) -> None:
        """(Re)build the zones from the device list zones and the current status."""
        zones: dict[int, DeviceZone] = {}
        for zone in merge_zone_infos(zones_info, self._status):
            zone_id = zone.zone_id
            # pylint: disable=cell-var-from-loop
            zone_status = next(
                filter(lambda z: z.zone_id == zone_id, self._status.zones), None
            )
            zones[zone_id] = DeviceZone(zone, zone_status)
        self._zones = zones

    def command_unconfirmed(self, field: str, zone_id: int | None = None) -> bool:
        """Whether a failed command may have changed ``field`` all the same.

        ``field`` is a device value such as ``quiet_mode`` or
        ``operation_status``, or a zone's ``operation_status`` with ``zone_id``.
        The known value is the old one until a status read settles it, so do
        not skip a command as "no change" while this is true.
        """
        return False

    @abstractmethod
    async def refresh_data(self) -> None:
        """Refresh device data"""

    @property
    def mode(self) -> ExtendedOperationMode:
        """The operation mode of the device"""
        return self._status.operation_mode

    @property
    def temperature_outdoor(self) -> int:
        """The outdoor temperature"""
        return self._status.temperature_outdoor

    @property
    def is_on_error(self) -> bool:
        """True if the device is in an error state"""
        return len(self._status.fault_status) > 0

    @property
    def current_error(self) -> FaultError | None:
        """The current error of the device"""
        return self._status.fault_status[0] if self.is_on_error else None

    @property
    def operation_status(self) -> OperationStatus:
        """The operation status of the device"""
        return self._status.operation_status

    @property
    def device_id(self) -> str:
        return self._info.device_id

    @property
    def long_id(self) -> str:
        return self._info.long_id

    @property
    def device_name(self) -> str:
        return self._info.name

    @property
    def firmware_version(self) -> str:
        return self._info.firmware_version

    @property
    def model(self) -> str:
        return self._info.model

    @property
    def has_tank(self) -> bool:
        """True if the device has a tank.

        Uses the status ``tank`` flag (together with a reported ``tankStatus``)
        when present, else the device list's ``tankStatus``.
        """
        if self._status.tank_flag is not None:
            return bool(self._status.tank_flag) and bool(self._status.tank_status)
        return self._info.has_tank

    @property
    def tank(self) -> Tank | None:
        """The tank of the device"""
        if self.has_tank:
            return self._tank
        return None

    @property
    def water_pressure(self) -> float | None:
        """The water circuit pressure in bar, if the device reports it"""
        return self._status.water_pressure

    @property
    def status_data_mode(self) -> StatusDataMode:
        """LIVE, or CACHED when the live read failed and the cached status was used
        (the cached status has no water pressure)"""
        return self._status.data_mode

    @property
    def connection_status(self) -> int | None:
        """``connectionStatus`` from the device list (0 seen while reachable)"""
        return self._info.connection_status

    @property
    def dhw_flag(self) -> bool | None:
        """``dhwFlg`` from the device list (semantics unverified)"""
        return self._info.dhw_flag

    @property
    def cool_mode(self) -> int | None:
        """Raw ``coolMode`` value (non-zero on cooling capable units, unverified)"""
        return self._status.cool_mode

    @property
    def bivalent(self) -> int | None:
        """Raw ``bivalent`` value: a second heat source is configured (unverified)"""
        return self._status.bivalent

    @property
    def bivalent_actual(self) -> int | None:
        """Raw ``bivalentActual`` value: the second heat source is active (unverified)"""
        return self._status.bivalent_actual

    @property
    def external_heater(self) -> int | None:
        """Raw ``externalHeater`` value"""
        return self._status.external_heater

    @property
    def electric_anode(self) -> int | None:
        """Raw ``electricAnode`` value (tank anti-corrosion anode)"""
        return self._status.electric_anode

    @property
    def control_box(self) -> int | None:
        """Raw ``controlBox`` value (optional control box present)"""
        return self._status.control_box

    @property
    def uncontrollable(self) -> bool | None:
        """``uncontrollableTaw1Flg``: the adapter reports it cannot be controlled
        (unverified)"""
        return self._status.uncontrollable

    @property
    def service_type(self) -> str | None:
        """``serviceType``: adapter / service type, for example ``STD_ADP-TAW1``"""
        return self._status.service_type

    @property
    def multi_od_connection(self) -> int | None:
        """Raw ``multiOdConnection`` value (multiple outdoor units)"""
        return self._status.multi_od_connection

    @property
    def model_series_selection(self) -> int | None:
        """Raw ``modelSeriesSelection`` value"""
        return self._status.model_series_selection

    @property
    def stand_alone(self) -> int | None:
        """Raw ``standAlone`` value"""
        return self._status.stand_alone

    @property
    def pump_duty(self) -> int:
        """The pump duty of the device"""
        return self._status.pump_duty

    @property
    def current_direction(self) -> DeviceDirection:
        """The current direction of the device"""
        return DeviceDirection(self._status.direction)

    @property
    def current_action(self) -> DeviceAction:
        """The current action the device is performing"""
        if self.operation_status == OperationStatus.OFF:
            return DeviceAction.OFF

        direction = self.current_direction
        if direction == DeviceDirection.IDLE:
            return DeviceAction.IDLE

        if (
            self.has_tank
            and direction == DeviceDirection.WATER
            and self.tank.operation_status == OperationStatus.ON
        ):
            return DeviceAction.HEATING_WATER

        mode = self.mode
        if direction == DeviceDirection.PUMP and mode != ExtendedOperationMode.OFF:
            return (
                DeviceAction.HEATING
                if mode in (ExtendedOperationMode.HEAT, ExtendedOperationMode.AUTO_HEAT)
                else DeviceAction.COOLING
            )

        return DeviceAction.IDLE

    @property
    def zones(self) -> dict[int, DeviceZone]:
        """The zones of the device"""
        return self._zones

    @property
    def quiet_mode(self) -> QuietMode:
        """The quiet mode of the device"""
        return self._status.quiet_mode

    @property
    def force_dhw(self) -> ForceDHW:
        """The force DHW of the device"""
        return self._status.force_dhw

    @property
    def force_heater(self) -> ForceHeater:
        """The force heater of the device"""
        return self._status.force_heater

    @property
    def device_mode_status(self) -> DeviceModeStatus:
        """The mode of the device"""
        return self._status.device_status

    @property
    def holiday_timer(self) -> HolidayTimer:
        """Specifies if the holiday timer is enabled"""
        return self._status.holiday_timer

    @property
    def powerful_time(self) -> PowerfulTime:
        """Specifies if the powerful time is enabled and for how long"""
        return self._status.powerful_time

    @property
    def special_status(self) -> SpecialStatus | None:
        """Specifies if the device is in a special status"""
        return self._status.special_status

    def support_cooling(self, zone_id: int = 1) -> bool:
        """True if the device supports cooling in the given zone"""
        zone = self.zones.get(zone_id, None)
        return zone is not None and zone.cool_mode

    @property
    def support_special_status(self) -> bool:
        """True if the device supports special status"""
        return any(zone.supports_special_status for zone in self.zones.values())

    async def set_special_status(self, special_status: SpecialStatus | None) -> None:
        """Set the special status.
        :param special_status: Special status to set
        """

        if not self.support_special_status:
            raise Exception("Device does not support special status")

        # Nothing to do when the device already has this preset (None = no
        # preset, which is what the status reports as specialStatus 0).
        if self.special_status == special_status and not self.command_unconfirmed(
            "special_status"
        ):
            return

        zones: list[ZoneTemperatureSetUpdate] = [
            self.__calculate_zone_special_status_update__(zone, special_status)
            for zone in self.zones.values()
            if zone.supports_special_status
        ]

        await self.__set_special_status__(special_status, zones)

        # Keep the local state in step until the next refresh, so a second
        # change undoes this preset's offset instead of stacking on top of it.
        self._status.special_status = special_status
        for update in zones:
            zone_status = next(
                (z for z in self._status.zones if z.zone_id == update.zone_id), None
            )
            if zone_status is not None:
                zone_status.heat_set = update.heat_set
                zone_status.cool_set = update.cool_set

    @abstractmethod
    async def __set_special_status__(
        self,
        special_status: SpecialStatus | None,
        zones: list[ZoneTemperatureSetUpdate],
    ) -> None:
        """Set the special status.
        :param special_status: Special status to set
        :param zones: Zones to set the special status for
        """

    def __calculate_zone_special_status_update__(
        self, zone: DeviceZone, special_status: SpecialStatus | None
    ) -> ZoneTemperatureSetUpdate:
        """Calculate the zone temperature set update based on the special status.
        :param zone: The zone for which to calculate the update
        :param special_status: The special status to set
        :return: The zone temperature set update
        """

        current_status = self.special_status
        cool_set = zone.cool_target_temperature
        heat_set = zone.heat_target_temperature

        def shift(value, modifier, sign, low, high):
            if value is None or modifier is None:
                return value
            return limit_range(value + sign * modifier, low, high)

        # If the zone is already on a special status, revert its offset first
        if current_status is not None:
            modifiers = zone.temperature_modifiers[current_status]
            cool_set = shift(cool_set, modifiers.cool, -1, zone.cool_min, zone.cool_max)
            heat_set = shift(heat_set, modifiers.heat, -1, zone.heat_min, zone.heat_max)

        # Then apply the offset of the new special status
        if special_status is not None:
            modifiers = zone.temperature_modifiers[special_status]
            cool_set = shift(cool_set, modifiers.cool, 1, zone.cool_min, zone.cool_max)
            heat_set = shift(heat_set, modifiers.heat, 1, zone.heat_min, zone.heat_max)

        return ZoneTemperatureSetUpdate(zone.zone_id, cool_set, heat_set)

    @abstractmethod
    async def __set_operation_status__(self, status: OperationStatus) -> None:
        """Set the operation status of the device"""

    async def turn_off(self) -> None:
        """Turn off the device"""
        if (
            self.operation_status == OperationStatus.ON
            or self.is_on_error
            or self.command_unconfirmed("operation_status")
        ):
            await self.__set_operation_status__(OperationStatus.OFF)

    async def turn_on(self) -> None:
        """Turn on the device"""
        if self.operation_status == OperationStatus.OFF or self.command_unconfirmed(
            "operation_status"
        ):
            await self.__set_operation_status__(OperationStatus.ON)

    @abstractmethod
    async def set_mode(
        self, mode: UpdateOperationMode, zone_id: int | None = None
    ) -> None:
        """Set the operation mode of the device. If the zone_id is provided,
         it'll try to affect only the given zone.
        Some devices don't support different modes per zone, so the specified mode (heat or cool)
         will affect the whole device.
        We will try however to turn the zone 'on' or 'off' if possible as part of the mode change.

        If we're turning the last active zone off, the device will be turned off completely,
        unless it has an active tank.

        :param mode: The mode to set
        :param zone_id: The zone id to set the mode for
        """

    @abstractmethod
    async def set_temperature(
        self, temperature: int, zone_id: int | None = None
    ) -> None:
        """Set the temperature of the zone provided for the current device mode (heat/cool).
        :param temperature: The temperature to set
        :param zone_id: The zone id to set the temperature for
        """

    @abstractmethod
    async def set_quiet_mode(self, mode: QuietMode) -> None:
        """Set the quiet mode.
        :param mode: Quiet mode to set
        """

    @abstractmethod
    async def get_and_refresh_consumption(
        self, date: datetime, consumption_type: ConsumptionType
    ) -> float | None:
        """Retrieves consumption data and asyncronously refreshes if necessary for the specified date and type.
        :param date: The date to get the consumption for
        :param consumption_type: The consumption type to get"""

    @abstractmethod
    def get_or_schedule_consumption(
        self, date: datetime, consumption_type: ConsumptionType
    ) -> float | None:
        """Gets available consumption data or schedules retrieval for the next refresh cycle.
        :param date: The date to get the consumption for
        :param consumption_type: The consumption type to get"""

    @abstractmethod
    async def set_force_dhw(self, force_dhw: ForceDHW) -> None:
        """Set the force dhw.
        :param force_dhw: Set the Force DHW mode if the device has a tank.
        """

    @abstractmethod
    async def set_force_heater(self, force_heater: ForceHeater) -> None:
        """Set the force heater configuration.
        :param force_heater: The force heater mode.
        """

    @abstractmethod
    async def request_defrost(self) -> None:
        """Request defrost"""

    @abstractmethod
    async def set_holiday_timer(self, holiday_timer: HolidayTimer) -> None:
        """Enables or disables the holiday timer mode.

        :param holiday_timer: The holiday timer option
        """

    @abstractmethod
    async def set_powerful_time(self, powerful_time: PowerfulTime) -> None:
        """Set the powerful time.

        :param powerful_time: Time to enable powerful mode
        """
