import pytest

from app.modules.web_scanner import zap_scanner


def test_live_zap_execution_blocked(monkeypatch):
    def unexpected_request(*args, **kwargs):
        pytest.fail("Unexpected ZAP network request")

    monkeypatch.setattr(
        zap_scanner,
        "_zap_request",
        unexpected_request
    )

    with pytest.raises(
        RuntimeError,
        match="temporarily disabled"
    ):
        zap_scanner.run_zap_scan(
            "http://127.0.0.1:8000/"
        )
