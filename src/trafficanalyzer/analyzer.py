"""Collect statistics from packets and look for suspicious patterns."""
from __future__ import annotations

import ipaddress
from collections import Counter, OrderedDict, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field

from .pcap import Packet

SCAN_WINDOW = 60  # seconds in which the attempts must happen
SCAN_PORTS = 15  # connection attempts to this many ports on one host
SWEEP_HOSTS = 15  # connection attempts to this many hosts on one port
LONG_LABEL = 40  # DNS labels this long are unusual
TUNNEL_QUERIES = 5  # this many long names from one host looks like tunnelling
UPLOAD_BYTES = 5_000_000  # bytes sent from a private to a public address
CLEARTEXT = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP"}


@dataclass(frozen=True)
class Finding:
    severity: str
    title: str
    detail: str


@dataclass
class Summary:
    packets: int = 0
    bytes: int = 0
    first: float = float("inf")
    last: float = float("-inf")
    protocols: Counter[str] = field(default_factory=Counter)
    talkers: Counter[str] = field(default_factory=Counter)
    services: Counter[str] = field(default_factory=Counter)
    dns_names: Counter[str] = field(default_factory=Counter)
    findings: list[Finding] = field(default_factory=list)

    @property
    def duration(self) -> float:
        return self.last - self.first if self.packets else 0.0


def dns_name(payload: bytes) -> str:
    """Return the first name asked for in a DNS query, or an empty string."""
    if len(payload) < 13 or payload[2] & 0x80:  # too short, or an answer
        return ""
    labels, at = [], 12
    while at < len(payload) and (size := payload[at]):
        if size > 63 or at + size >= len(payload):
            return ""
        labels.append(payload[at + 1 : at + 1 + size].decode("ascii", "replace"))
        at += size + 1
    return "".join(ch for ch in ".".join(labels).lower() if ch.isprintable())


def is_private(address: str) -> bool:
    return ipaddress.ip_address(address).is_private


class RecentValues:
    """Counts different values seen within SCAN_WINDOW and remembers the highest count."""

    def __init__(self) -> None:
        self._last_seen: OrderedDict[int | str, float] = OrderedDict()
        self.most = 0

    def add(self, value: int | str, time: float) -> None:
        self._last_seen[value] = time
        self._last_seen.move_to_end(value)
        while time - next(iter(self._last_seen.values())) > SCAN_WINDOW:
            self._last_seen.popitem(last=False)
        self.most = max(self.most, len(self._last_seen))


def analyze(packets: Iterable[Packet]) -> Summary:
    summary = Summary()
    ports: defaultdict[tuple[str, str], RecentValues] = defaultdict(RecentValues)
    hosts: defaultdict[tuple[str, int], RecentValues] = defaultdict(RecentValues)
    macs: defaultdict[str, set[str]] = defaultdict(set)
    long_names: defaultdict[str, set[str]] = defaultdict(set)
    uploads: Counter[tuple[str, str]] = Counter()
    logins: set[tuple[str, str, str]] = set()

    for p in packets:
        summary.packets += 1
        summary.bytes += p.length
        summary.first, summary.last = min(summary.first, p.time), max(summary.last, p.time)
        summary.protocols[p.proto] += 1
        if p.src:
            summary.talkers[p.src] += p.length
        if p.proto == "ARP" and p.src != "0.0.0.0":  # noqa: S104 (address probe)
            macs[p.src].add(p.src_mac)
        if p.proto == "TCP" and p.dport is not None:
            if "S" in p.flags and "A" not in p.flags:
                summary.services[f"tcp/{p.dport}"] += 1
                ports[p.src, p.dst].add(p.dport, p.time)
                hosts[p.src, p.dport].add(p.dst, p.time)
            if p.dport in CLEARTEXT and _has_login(p.payload):
                logins.add((p.src, p.dst, CLEARTEXT[p.dport]))
        if p.proto == "UDP" and p.dport == 53 and (name := dns_name(p.payload)):
            summary.dns_names[name] += 1
            if max(map(len, name.split("."))) >= LONG_LABEL:
                long_names[p.src].add(name)
        if p.proto in ("TCP", "UDP") and is_private(p.src) and not is_private(p.dst):
            uploads[p.src, p.dst] += p.length

    add = summary.findings.append
    for (src, dst, protocol) in sorted(logins):
        add(Finding("high", "Login sent without encryption", f"{src} sent {protocol} credentials to {dst}"))
    for ip, seen in macs.items():
        if len(seen) > 1:
            add(Finding("high", "Possible ARP spoofing", f"{ip} was claimed by {', '.join(sorted(seen))}"))
    for src, names in long_names.items():
        if len(names) >= TUNNEL_QUERIES:
            add(Finding("high", "Possible DNS tunnelling", f"{src} asked for {len(names)} unusually long names"))
    for (src, dst), found in ports.items():
        if found.most >= SCAN_PORTS:
            add(Finding("medium", "Port scan", f"{src} tried {found.most} ports on {dst} within {SCAN_WINDOW}s"))
    for (src, port), found_hosts in hosts.items():
        if found_hosts.most >= SWEEP_HOSTS:
            add(Finding("medium", "Network sweep", f"{src} tried port {port} on {found_hosts.most} hosts within {SCAN_WINDOW}s"))
    for (src, dst), size in uploads.items():
        if size >= UPLOAD_BYTES:
            add(Finding("medium", "Large upload", f"{src} sent {size / 1e6:.1f} MB to {dst}"))
    summary.findings.sort(key=lambda f: f.severity != "high")
    return summary


def _has_login(payload: bytes) -> bool:
    """Look for login commands. The credentials themselves are never stored."""
    return payload[:5].upper() == b"PASS " or b"\r\nauthorization: basic " in payload.lower()
