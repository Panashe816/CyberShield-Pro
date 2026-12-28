import pytest

from app.modules.web_scanner.scope import (
    validate_local_web_target,
    get_origin,
    is_same_origin
)

from app.modules.web_scanner.zap_scanner import (
    validate_zap_target
)


@pytest.mark.parametrize("target", [
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "https://127.0.0.1:8443",
    "http://127.0.0.1:8000/docs",
    "http://127.0.0.1:8000/health?check=true"
])
def test_valid_local_targets(target):
    result = validate_local_web_target(target)

    assert result.startswith((
        "http://127.0.0.1",
        "https://127.0.0.1"
    ))


@pytest.mark.parametrize("target", [
    "",
    "http://example.com",
    "http://192.0.2.1",
    "http://10.0.0.1",
    "http://192.168.1.1",
    "ftp://127.0.0.1",
    "file:///etc/passwd",
    "http://user:password@127.0.0.1",
    "http://127.0.0.1:99999",
    "http://127.0.0.1:0",
    "http://127.0.0.1:8081",
    "http://127.0.0.1/#fragment",
    "http://127.0.0.1:8000/test path",
    "http://127.0.0.1:8000/\n",
    "http://[::1]:8000"
])
def test_invalid_targets(target):
    with pytest.raises(ValueError):
        validate_local_web_target(target)


def test_localhost_normalization():
    assert validate_local_web_target(
        "http://localhost:8000"
    ) == "http://127.0.0.1:8000/"


def test_origin_normalization():
    assert get_origin(
        "http://localhost:8000/docs"
    ) == ("http", "127.0.0.1", 8000)


def test_same_origin_different_paths():
    assert is_same_origin(
        "http://127.0.0.1:8000/",
        "http://127.0.0.1:8000/docs"
    )


def test_same_origin_default_port():
    assert is_same_origin(
        "http://127.0.0.1/",
        "http://127.0.0.1:80/docs"
    )


def test_different_port_rejected():
    assert not is_same_origin(
        "http://127.0.0.1:8000/",
        "http://127.0.0.1:9000/"
    )


def test_different_scheme_rejected():
    assert not is_same_origin(
        "http://127.0.0.1:8000/",
        "https://127.0.0.1:8000/"
    )


def test_external_origin_rejected():
    assert not is_same_origin(
        "http://127.0.0.1:8000/",
        "https://example.com/"
    )


def test_zap_validation_integration():
    assert validate_zap_target(
        "http://localhost:8000"
    ) == "http://127.0.0.1:8000/"


def test_zap_external_target_rejected():
    with pytest.raises(ValueError):
        validate_zap_target("https://example.com")
