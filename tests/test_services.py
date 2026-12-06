from __future__ import annotations

from netscanner.services import fingerprint, service_name


def test_service_name_known():
    assert service_name(22) == "ssh"
    assert service_name(80) == "http"


def test_service_name_unknown():
    assert service_name(12345) == "unknown"


def test_fingerprint_without_banner():
    info = fingerprint(22, None)
    assert info.name == "ssh"
    assert info.product is None


def test_fingerprint_ssh_banner():
    info = fingerprint(22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13")
    assert info.name == "ssh"
    assert info.product == "OpenSSH_9.6p1"


def test_fingerprint_http_server_header():
    banner = "HTTP/1.0 200 OK\r\nServer: nginx/1.25.3\r\nContent-Type: text/html\r\n"
    info = fingerprint(80, banner)
    assert info.name == "http"
    assert info.product == "nginx/1.25.3"


def test_fingerprint_ftp_banner():
    info = fingerprint(21, "220 ProFTPD 1.3.8 Server ready")
    assert info.name == "ftp"
    assert "ProFTPD" in (info.product or "")


def test_describe():
    info = fingerprint(22, "SSH-2.0-OpenSSH_9.6p1")
    assert info.describe() == "ssh OpenSSH_9.6p1"
