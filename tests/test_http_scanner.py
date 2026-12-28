import pytest

from unittest.mock import patch, MagicMock

from app.modules.web_scanner.http_scanner import run_http_header_scan
from app.modules.web_scanner.validation import validate_scan_request


def test_http_scanner_compatibility():
    result = validate_scan_request(
        "web_application",
        "http://127.0.0.1:8090/",
        "http_headers"
    )
    assert result == "http://127.0.0.1:8090/"


def test_http_scanner_wrong_asset():
    with pytest.raises(ValueError):
        validate_scan_request(
            "server",
            "127.0.0.1",
            "http_headers"
        )


@pytest.mark.parametrize("target", [
    "https://example.com/",
    "http://127.0.0.1:8000/",
    "http://127.0.0.1:8081/",
    "https://127.0.0.1:8090/"
])
def test_out_of_scope_target(target):
    with patch(
        "app.modules.web_scanner.http_scanner.http.client.HTTPConnection"
    ) as connection:
        with pytest.raises(ValueError):
            run_http_header_scan(target)

        connection.assert_not_called()


def test_http_scan_success():
    with patch(
        "app.modules.web_scanner.http_scanner.http.client.HTTPConnection"
    ) as connection:

        response = MagicMock()
        response.status = 200
        response.getheaders.return_value = []

        instance = connection.return_value
        instance.getresponse.return_value = response

        result = run_http_header_scan(
            "http://127.0.0.1:8090/"
        )

        assert result["status"] == "completed"
        assert result["observations_count"] == 4

        instance.close.assert_called_once()


def test_redirect_blocked():
    with patch(
        "app.modules.web_scanner.http_scanner.http.client.HTTPConnection"
    ) as connection:

        response = MagicMock()
        response.status = 302

        instance = connection.return_value
        instance.getresponse.return_value = response

        with pytest.raises(RuntimeError, match="Redirect"):
            run_http_header_scan(
                "http://127.0.0.1:8090/"
            )

        instance.request.assert_called_once()
        instance.close.assert_called_once()


def test_connection_cleanup_after_failure():
    with patch(
        "app.modules.web_scanner.http_scanner.http.client.HTTPConnection"
    ) as connection:

        instance = connection.return_value
        instance.request.side_effect = TimeoutError()

        with pytest.raises(TimeoutError):
            run_http_header_scan(
                "http://127.0.0.1:8090/"
            )

        instance.close.assert_called_once()
