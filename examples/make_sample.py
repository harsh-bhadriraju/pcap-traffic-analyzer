"""Create sample.pcap: made-up office traffic with four planted problems."""
from pathlib import Path

from packets import arp_reply, dns_query, mac, save, tcp, udp

SYN, SYN_ACK = 0x02, 0x12
START = 1_767_000_000.0
packets = []


def add(second: float, data: bytes) -> None:
    packets.append((START + second, data))


# Normal browsing and name lookups
for i in range(60):
    pc, port = f"10.0.0.{11 + i % 3}", 50000 + i
    add(i, udp(pc, "10.0.0.1", port, 53, dns_query(["www.example.com", "mail.example.com"][i % 2])))
    add(i + 0.1, tcp(pc, "203.0.113.10", port, 443, SYN))
    add(i + 0.2, tcp("203.0.113.10", pc, 443, port, SYN_ACK))
    add(i + 0.3, tcp(pc, "203.0.113.10", port, 443, data=b"x" * 400))
for host in (1, 11, 12):
    add(1, arp_reply(f"10.0.0.{host}", mac(f"10.0.0.{host}"), "10.0.0.13"))

# Problem 1: port scan
for port in range(1, 41):
    add(20 + port / 100, tcp("10.0.0.66", "10.0.0.2", 60000, port, SYN))
# Problem 2: password sent in clear text
add(30, tcp("10.0.0.12", "10.0.0.2", 51000, 21, data=b"USER demo\r\n"))
add(31, tcp("10.0.0.12", "10.0.0.2", 51000, 21, data=b"PASS not-a-real-password\r\n"))
# Problem 3: a second device claims to be the router
add(40, arp_reply("10.0.0.1", mac("10.0.0.66"), "10.0.0.11"))
# Problem 4: data hidden in DNS names
for i in range(8):
    add(45 + i, udp("10.0.0.13", "10.0.0.1", 52000, 53, dns_query(f"{i:02d}{'6d6164652d7570' * 3}.t.example.net")))

target = Path(__file__).with_name("sample.pcap")
save(target, packets)
print(f"Wrote {len(packets)} packets to {target.name}")
