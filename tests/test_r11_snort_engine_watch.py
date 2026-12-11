"""Risk R-11: the system must report when the Snort engine stops, even while its alert reader runs.

Before this control the status showed RUNNING whenever the alert-file reader was up, so the outage after
17 October 2026 went unnoticed. These tests drive SnortService with a stub reader and a stub engine probe.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

from aethra_sec.config.settings import SnortSettings
from aethra_sec.security.audit import AuditAction
from aethra_sec.services.snort_service import SnortService


def _service(probe_results):
    results = iter(probe_results)
    audit, bus = MagicMock(), MagicMock()
    service = SnortService(
        MagicMock(), MagicMock(), MagicMock(), bus, audit, MagicMock(),
        SnortSettings(transport="file", alert_file="C:/Snort-wsl/log/alert"), MagicMock(),
        engine_probe=lambda: next(results),
    )
    reader = SimpleNamespace(
        is_running=True,
        status=SimpleNamespace(endpoint="file:C:/Snort-wsl/log/alert", connected=True, started_at=None,
                               last_alert_at=None, alerts_received=0, parse_failures=0, last_error="",
                               detail="Tailing Snort alert file"),
    )
    service._transport = reader
    return service, audit, bus


def _actions(audit):
    return [call.args[0] for call in audit.record.call_args_list]


def test_reader_running_but_engine_stopped_is_reported_offline() -> None:
    service, audit, bus = _service([(False, "WSL, where Snort runs, is not available")])
    service.check_engine_now()
    status = service.status()
    assert status.is_connected is False
    assert status.engine_running is False
    assert "Snort engine not running" in status.detail
    assert AuditAction.INTEGRATION_FAILURE in _actions(audit)
    assert bus.publish.called


def test_the_outage_is_reported_once_not_every_check() -> None:
    service, audit, _ = _service([(False, "down")] * 3)
    for _ in range(3):
        service.check_engine_now()
    assert _actions(audit).count(AuditAction.INTEGRATION_FAILURE) == 1


def test_recovery_is_reported_and_status_returns_to_running() -> None:
    service, audit, _ = _service([(False, "down"), (True, "Snort engine running inside WSL.")])
    service.check_engine_now()
    service.check_engine_now()
    assert service.status().is_connected is True
    assert AuditAction.SNORT_CONNECTED in _actions(audit)


def test_an_unfinished_check_does_not_change_the_status() -> None:
    service, audit, _ = _service([(None, "WSL did not answer in time")])
    service.check_engine_now()
    assert service.status().is_connected is True
    assert not audit.record.called


def test_a_remote_sensor_is_not_checked_locally() -> None:
    probe = MagicMock()
    service = SnortService(MagicMock(), MagicMock(), MagicMock(), MagicMock(), MagicMock(), MagicMock(),
                           SnortSettings(transport="tcp"), MagicMock(), engine_probe=probe)
    service._start_engine_watch()
    assert service._engine_thread is None
    probe.assert_not_called()
