"""Reader for classic PCAP files, using only the standard library.

Capture files are untrusted input, so every length is checked before use.
"""
from __future__ import annotations

import ipaddress
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6),
    b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9),
    b"\xa1\xb2\x3c\x4d": (">", 1e9),
}
ETHERNET, RAW_IP = 1, 101
MAX_PACKET = 262144
FLAG_NAMES = "FSRPAU"


class PcapError(ValueError):
    """The file is not a readable capture."""


@dataclass(frozen=True)
class Packet:
    time: float
    length: int
    proto: str = "OTHER"
    src: str = ""
    dst: str = ""
    sport: int | None = None
    dport: int | None = None
    flags: str = ""
    payload: bytes = b""
    src_mac: str = ""


def read_pcap(path: str | Path) -> Iterator[Packet]:
    """Yield packets one at a time, so large files do not fill the memory."""
    with open(path, "rb") as handle:
        header = handle.read(24)
        if header[:4] == b"\x0a\x0d\x0d\x0a":
            raise PcapError("this is a PCAPNG file. In Wireshark, save it as 'Wireshark/tcpdump - pcap'")
        if len(header) < 24 or header[:4] not in MAGIC:
            raise PcapError("not a PCAP file")
        endian, resolution = MAGIC[header[:4]]
        link_type = struct.unpack(endian + "I", header[20:24])[0] & 0xFFFF
        if link_type not in (ETHERNET, RAW_IP):
            raise PcapError(f"unsupported link type {link_type}. Use an Ethernet capture")
        while record := handle.read(16):
            if len(record) < 16:
                raise PcapError("the file ends in the middle of a packet")
            seconds, fraction, captured, original = struct.unpack(endian + "IIII", record)
            if captured > MAX_PACKET:
                raise PcapError("the file contains an impossible packet size")
            data = handle.read(captured)
            if len(data) < captured:
                raise PcapError("the file ends in the middle of a packet")
            yield decode(data, seconds + fraction / resolution, original, link_type)


def decode(data: bytes, time: float, length: int, link_type: int = ETHERNET) -> Packet:
    """Decode one packet. Damaged packets are returned as OTHER."""
    try:
        if link_type == RAW_IP:
            return _decode_ip(data, time, length, "")
        mac = data[6:12].hex(":")
        kind, offset = struct.unpack("!H", data[12:14])[0], 14
        while kind in (0x8100, 0x88A8):  # VLAN tags
            kind = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
            offset += 4
        if kind in (0x0800, 0x86DD):
            return _decode_ip(data[offset:], time, length, mac)
        if kind == 0x0806:
            arp = data[offset : offset + 28]
            sender_mac, sender, _, target = struct.unpack("!6s4s6s4s", arp[8:28])
            return Packet(
                time, length, "ARP", str(ipaddress.IPv4Address(sender)),
                str(ipaddress.IPv4Address(target)), src_mac=sender_mac.hex(":"),
            )
    except (struct.error, IndexError, ValueError):
        pass
    return Packet(time, length)


def _decode_ip(data: bytes, time: float, length: int, mac: str) -> Packet:
    version = data[0] >> 4
    if version == 4:
        size, total = (data[0] & 15) * 4, struct.unpack("!H", data[2:4])[0]
        if size < 20:
            raise ValueError("bad IPv4 header")
        fragment = struct.unpack("!H", data[6:8])[0] & 0x1FFF
        number = data[9]
        src, dst = (str(ipaddress.IPv4Address(data[i : i + 4])) for i in (12, 16))
        # total can be 0 when the network card splits large packets
        body = data[size : total or None]
    elif version == 6:
        fragment, number = 0, data[6]
        src, dst = (str(ipaddress.IPv6Address(data[i : i + 16])) for i in (8, 24))
        body = data[40 : 40 + (struct.unpack("!H", data[4:6])[0] or len(data))]
    else:
        raise ValueError("unknown IP version")
    names = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMP"}
    proto = names.get(number, "OTHER")
    if fragment or proto not in ("TCP", "UDP"):
        return Packet(time, length, proto, src, dst, src_mac=mac)
    sport, dport = struct.unpack("!HH", body[:4])
    if proto == "UDP":
        return Packet(time, length, proto, src, dst, sport, dport, payload=body[8:], src_mac=mac)
    offset, bits = (body[12] >> 4) * 4, body[13]
    flags = "".join(name for i, name in enumerate(FLAG_NAMES) if bits & (1 << i))
    return Packet(time, length, proto, src, dst, sport, dport, flags, body[offset:], mac)
