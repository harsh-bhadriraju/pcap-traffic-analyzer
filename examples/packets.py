"""Build packets by hand and save them as a PCAP file. Nothing is sent."""
from __future__ import annotations

import ipaddress
import struct
from pathlib import Path


def mac(ip: str) -> bytes:
    return b"\x02\x00" + ipaddress.IPv4Address(ip).packed


def ethernet(src: str, kind: int, body: bytes) -> bytes:
    return b"\x02\x00\x00\x00\x00\x01" + mac(src) + struct.pack("!H", kind) + body


def ipv4(src: str, dst: str, proto: int, body: bytes) -> bytes:
    # Checksums are left as 0 because the reader does not check them.
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), 0, 0, 64, proto, 0)
    addresses = ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed
    return ethernet(src, 0x0800, head + addresses + body)


def tcp(src: str, dst: str, sport: int, dport: int, flags: int = 0x18, data: bytes = b"") -> bytes:
    return ipv4(src, dst, 6, struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 8192, 0, 0) + data)


def udp(src: str, dst: str, sport: int, dport: int, data: bytes = b"") -> bytes:
    return ipv4(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data)


def dns_query(name: str) -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + labels + b"\x00\x00\x01\x00\x01"


def arp_reply(ip: str, hardware: bytes, target: str) -> bytes:
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + hardware + ipaddress.IPv4Address(ip).packed
    return ethernet(ip, 0x0806, body + mac(target) + ipaddress.IPv4Address(target).packed)


def save(path: str | Path, packets: list[tuple[float, bytes]]) -> None:
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for time, data in sorted(packets, key=lambda item: item[0]):
            micros = round(time * 1_000_000)
            handle.write(struct.pack("<IIII", micros // 1_000_000, micros % 1_000_000, len(data), len(data)) + data)
