from __future__ import annotations

import re

from .models import ServiceInfo

# Common port to service-name map. Deliberately small and focused on the
# services NetScanner can meaningfully fingerprint from a banner.
PORT_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    587: "smtp",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    6379: "redis",
    8080: "http-proxy",
    8443: "https-alt",
}

TOP_100_PORTS: tuple[int, ...] = (
    7,
    20,
    21,
    22,
    23,
    25,
    26,
    37,
    53,
    79,
    80,
    81,
    88,
    106,
    110,
    111,
    113,
    119,
    135,
    139,
    143,
    144,
    179,
    199,
    389,
    427,
    443,
    444,
    445,
    465,
    513,
    514,
    515,
    543,
    544,
    548,
    554,
    587,
    631,
    646,
    873,
    990,
    993,
    995,
    1025,
    1026,
    1027,
    1028,
    1029,
    1110,
    1433,
    1720,
    1723,
    1755,
    1900,
    2000,
    2001,
    2049,
    2121,
    2717,
    3000,
    3128,
    3306,
    3389,
    3986,
    4899,
    5000,
    5009,
    5051,
    5060,
    5101,
    5190,
    5357,
    5432,
    5631,
    5666,
    5800,
    5900,
    6000,
    6001,
    6379,
    6646,
    7070,
    8000,
    8008,
    8009,
    8080,
    8081,
    8443,
    8888,
    9100,
    9999,
    10000,
    32768,
    49152,
    49153,
    49154,
    49155,
    49156,
    49157,
)

_SSH_RE = re.compile(r"SSH-\d+\.\d+-(?P<product>\S+)")
_HTTP_SERVER_RE = re.compile(r"(?im)^server:\s*(?P<product>[^\r\n]+)")
_FTP_RE = re.compile(r"220[- ](?P<product>.+)")
_SMTP_RE = re.compile(r"220[- ](?P<product>.+)")


def service_name(port: int) -> str:
    return PORT_SERVICES.get(port, "unknown")


def fingerprint(port: int, banner: str | None) -> ServiceInfo:
    name = service_name(port)
    if not banner:
        return ServiceInfo(name=name)

    text = banner.strip()
    if name == "ssh" or text.startswith("SSH-"):
        match = _SSH_RE.search(text)
        if match:
            return ServiceInfo(name="ssh", product=match.group("product"))
    if name in {"http", "https", "http-proxy", "https-alt"}:
        match = _HTTP_SERVER_RE.search(text)
        if match:
            return ServiceInfo(name="http", product=match.group("product").strip())
    if name == "ftp":
        match = _FTP_RE.search(text)
        if match:
            return ServiceInfo(name="ftp", product=match.group("product").strip())
    if name == "smtp":
        match = _SMTP_RE.search(text)
        if match:
            return ServiceInfo(name="smtp", product=match.group("product").strip())

    return ServiceInfo(name=name, product=text.splitlines()[0][:60] if text else None)
