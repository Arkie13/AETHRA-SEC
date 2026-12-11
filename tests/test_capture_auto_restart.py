"""Automatic restart of a capture whose TShark process ended on its own.

On 27 October 2026 TShark exited during a UDP flood at 22:56:15 and nothing restarted it; capture stayed
down until an operator restarted it at 23:28:00 (logs/aethra_sec.log.1). These tests drive the service's
reader callbacks with a stand-in reader, so no TShark process or network is involved.
"""

from __future__ import annotations

import time
from typing import Any

from aethra_sec.config.settings import CaptureSettings, ToolSettings
from aethra_sec.core.event_bus import EventBus
from aethra_sec.integrations.pyshark_capture.field_reader import FieldCaptureCounters
from aethra_sec.models.traffic import CaptureState
from aethra_sec.services import packet_capture
from aethra_sec.services.packet_capture import PacketCaptureService


class _Settings:
    def __init__(self, **values: Any) -> None:
        self._values = values

    def get(self, key: str, default: Any = None) -> Any:
        return self._values.get(key, default)

    def get_int(self, key: str, default: int = 0) -> int:
        return int(self._values.get(key, default))

    def get_bool(self, key: str, default: bool = False) -> bool:
        return bool(self._values.get(key, default))

    def add_listener(self, _listener: Any) -> None:
        return None


class _Audit:
    def __init__(self) -> None:
        self.records: list[tuple[Any, dict]] = []

    def record(self, action: Any, **kwargs: Any) -> None:
        self.records.append((action, kwargs))


class _Reader:
    """Stands in for FieldCaptureReader: counts packets, can be started, never spawns anything."""

    started: list["_Reader"] = []

    def __init__(self, interface: str, queue: Any, **options: Any) -> None:
        self.counters = FieldCaptureCounters()
        self.options = options
        self.alive = False

    def start(self) -> None:
        self.alive = True
        _Reader.started.append(self)

    def stop(self, timeout: float = 8.0, reason: str = "") -> None:
        self.alive = False

    def capture_process_alive(self) -> bool:
        return self.alive


def _capturing(monkeypatch, packets: int = 1000, **settings: Any):  # noqa: ANN001, ANN202
    monkeypatch.setattr(packet_capture, "AUTO_RESTART_DELAY_SECONDS", 0.05)
    _Reader.started = []
    audit = _Audit()
    service = PacketCaptureService(
        traffic=None, hosts=None, alerts=None,  # type: ignore[arg-type]
        settings=_Settings(**settings),  # type: ignore[arg-type]
        event_bus=EventBus(), audit=audit,  # type: ignore[arg-type]
        access=None,  # type: ignore[arg-type]
        tools=ToolSettings(), capture_settings=CaptureSettings(interface="eth0"),
    )
    reader = _Reader("eth0", None)
    reader.counters.captured, reader.counters.dropped = packets, 7
    service._reader, service._reader_class = reader, _Reader  # noqa: SLF001
    service._reader_options = {"bpf_filter": ""}  # noqa: SLF001
    service._state = CaptureState.CAPTURING  # noqa: SLF001
    return service, audit, reader


def _wait_for(condition, seconds: float = 2.0) -> bool:  # noqa: ANN001
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.01)
    return False


def test_an_unexpected_exit_is_restarted(monkeypatch) -> None:  # noqa: ANN001
    service, audit, old = _capturing(monkeypatch)
    old.alive = False
    service._on_reader_stopped("capture ended")  # noqa: SLF001
    assert _wait_for(lambda: len(_Reader.started) == 1)
    assert service._reader is _Reader.started[0]  # noqa: SLF001
    assert service._state is CaptureState.CAPTURING  # noqa: SLF001
    assert any("restarted automatically" in kwargs.get("detail", "") for _, kwargs in audit.records)


def test_totals_carry_across_the_restart(monkeypatch) -> None:  # noqa: ANN001
    service, _audit, _old = _capturing(monkeypatch, packets=1000)
    service._on_reader_stopped("capture ended")  # noqa: SLF001
    assert _wait_for(lambda: len(_Reader.started) == 1)
    _Reader.started[0].counters.captured = 250
    statistics = service.statistics()
    assert statistics.total_packets == 1250
    assert statistics.dropped == 7


def test_an_operator_stop_is_not_restarted(monkeypatch) -> None:  # noqa: ANN001
    service, _audit, _old = _capturing(monkeypatch)
    service._state = CaptureState.STOPPING  # noqa: SLF001 - as _stop sets it before stopping the reader
    service._on_reader_stopped("operator request")  # noqa: SLF001
    assert not _wait_for(lambda: _Reader.started, 0.3)


def test_a_reader_that_never_captured_is_not_retried(monkeypatch) -> None:  # noqa: ANN001
    service, _audit, _old = _capturing(monkeypatch, packets=0)
    service._on_reader_stopped("capture ended")  # noqa: SLF001
    assert not _wait_for(lambda: _Reader.started, 0.3)
    assert service._state is CaptureState.FAILED  # noqa: SLF001


def test_repeated_exits_stop_at_the_limit(monkeypatch) -> None:  # noqa: ANN001
    service, audit, _old = _capturing(monkeypatch, **{"capture.auto_restart_limit": 2})
    for expected in (1, 2):
        service._on_reader_stopped("capture ended")  # noqa: SLF001
        assert _wait_for(lambda: len(_Reader.started) == expected)
        service._reader.counters.captured = 10  # noqa: SLF001
    service._on_reader_stopped("capture ended")  # noqa: SLF001
    assert not _wait_for(lambda: len(_Reader.started) == 3, 0.3)
    assert service._state is CaptureState.FAILED  # noqa: SLF001
    assert any("not restarted again" in kwargs.get("detail", "") for _, kwargs in audit.records)


def test_the_setting_turns_it_off(monkeypatch) -> None:  # noqa: ANN001
    service, _audit, _old = _capturing(monkeypatch, **{"capture.auto_restart": False})
    service._on_reader_stopped("capture ended")  # noqa: SLF001
    assert not _wait_for(lambda: _Reader.started, 0.3)
