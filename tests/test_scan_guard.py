import pytest

from concurrent.futures import ThreadPoolExecutor

from app.modules.web_scanner.scan_guard import (
    ScannerBusyError,
    exclusive_zap_assessment
)


def test_assessment_lock_acquired():
    with exclusive_zap_assessment():
        assert True


def test_concurrent_assessment_rejected():
    with exclusive_zap_assessment():
        with pytest.raises(ScannerBusyError):
            with exclusive_zap_assessment():
                pass


def test_lock_released_after_success():
    with exclusive_zap_assessment():
        pass

    with exclusive_zap_assessment():
        assert True


def test_lock_released_after_failure():
    with pytest.raises(RuntimeError):
        with exclusive_zap_assessment():
            raise RuntimeError("Simulated scanner failure")

    with exclusive_zap_assessment():
        assert True


def test_concurrent_thread_rejected():
    def attempt_assessment():
        with exclusive_zap_assessment():
            return True

    with exclusive_zap_assessment():
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(attempt_assessment)

            with pytest.raises(ScannerBusyError):
                future.result(timeout=5)
