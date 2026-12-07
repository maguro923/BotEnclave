"""Timezone resolution and timestamp formatting."""

from __future__ import annotations

from typing import Self
from zoneinfo import ZoneInfo

import pytest

from botmgr.timeutil import (
    configured_tz,
    configured_tz_name,
    format_ts,
    gmt_offset_label,
    sntp_server_time,
    system_timezone_name,
)


def test_format_ts_uses_the_zone_and_full_format() -> None:
    assert format_ts(0, ZoneInfo("UTC")) == "1970-01-01 00:00:00"
    assert format_ts(0, ZoneInfo("Asia/Tokyo")) == "1970-01-01 09:00:00"


def test_configured_tz_prefers_the_setting() -> None:
    tz = configured_tz("Asia/Tokyo")
    assert format_ts(0, tz) == "1970-01-01 09:00:00"
    assert configured_tz_name("Asia/Tokyo") == "Asia/Tokyo"


def test_configured_tz_falls_back_without_raising() -> None:
    tz = configured_tz("Bogus/Zone")
    # Whatever the fallback is, formatting must work.
    assert format_ts(0, tz).endswith(":00:00")
    assert configured_tz_name("Bogus/Zone")


def test_system_timezone_name_is_none_or_loadable() -> None:
    name = system_timezone_name()
    if name is not None:
        ZoneInfo(name)  # must not raise


def test_gmt_offset_label_formats() -> None:
    from datetime import datetime

    winter = datetime(2026, 1, 15, tzinfo=ZoneInfo("UTC"))
    assert gmt_offset_label("Asia/Tokyo", at=winter) == "GMT+9"
    assert gmt_offset_label("UTC", at=winter) == "GMT+0"
    assert gmt_offset_label("America/New_York", at=winter) == "GMT-5"
    assert gmt_offset_label("Asia/Kathmandu", at=winter) == "GMT+5:45"
    summer = datetime(2026, 7, 15, tzinfo=ZoneInfo("UTC"))
    assert gmt_offset_label("America/New_York", at=summer) == "GMT-4"


def test_sntp_server_time_reads_the_transmit_timestamp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import struct

    from botmgr import timeutil

    target = 1799999999.0
    packet = bytearray(48)
    packet[40:48] = struct.pack(
        "!II", int(target + timeutil._NTP_EPOCH_DELTA), 0
    )

    class FakeSocket:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def settimeout(self, _seconds: float) -> None:
            pass

        def sendto(self, _data: bytes, _addr: object) -> None:
            pass

        def recvfrom(self, _size: int) -> tuple[bytes, object]:
            return bytes(packet), ("ntp.example.com", 123)

    monkeypatch.setattr(
        timeutil.socket, "socket", lambda *a, **k: FakeSocket()
    )
    result = sntp_server_time("ntp.example.com")
    assert result is not None
    assert abs(result - target) < 1.0
