from contextlib import contextmanager
from threading import Lock


class ScannerBusyError(RuntimeError):
    """Raised when the scanner is already processing an assessment."""


_zap_lock = Lock()


@contextmanager
def exclusive_zap_assessment():
    acquired = _zap_lock.acquire(blocking=False)

    if not acquired:
        raise ScannerBusyError(
            "Another ZAP assessment is already running"
        )

    try:
        yield
    finally:
        _zap_lock.release()
