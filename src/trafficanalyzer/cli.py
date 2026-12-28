"""Command line interface."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from .analyzer import Summary, analyze
from .pcap import PcapError, read_pcap


def to_dict(summary: Summary, top: int) -> dict[str, object]:
    return {
        "packets": summary.packets,
        "bytes": summary.bytes,
        "duration_seconds": round(summary.duration, 3),
        "protocols": dict(summary.protocols.most_common()),
        "top_talkers_bytes": dict(summary.talkers.most_common(top)),
        "tcp_connection_attempts": dict(summary.services.most_common(top)),
        "dns_names": dict(summary.dns_names.most_common(top)),
        "findings": [asdict(finding) for finding in summary.findings],
    }


def print_table(title: str, counts: Counter[str], top: int) -> None:
    if counts:
        print(f"\n{title}")
        for name, count in counts.most_common(top):
            print(f"  {name[:60]:<62}{count:>10,}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="trafficanalyzer", description="Summarize a PCAP file and flag suspicious traffic")
    parser.add_argument("pcap", type=Path, help="classic PCAP file")
    parser.add_argument("--top", type=int, default=5, help="rows per table (default 5)")
    parser.add_argument("--json", type=Path, metavar="FILE", help="also write a JSON report")
    args = parser.parse_args(argv)
    if args.top < 1:
        parser.error("--top must be at least 1")
    try:
        summary = analyze(read_pcap(args.pcap))
        if args.json:
            args.json.write_text(json.dumps(to_dict(summary, args.top), indent=2), encoding="utf-8")
    except (OSError, PcapError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"{summary.packets:,} packets, {summary.bytes:,} bytes, {summary.duration:.1f} seconds")
    print_table("Protocols (packets)", summary.protocols, args.top)
    print_table("Top talkers (bytes sent)", summary.talkers, args.top)
    print_table("TCP connection attempts by port", summary.services, args.top)
    print_table("DNS names", summary.dns_names, args.top)
    print(f"\nFindings: {len(summary.findings)}")
    for finding in summary.findings:
        print(f"  [{finding.severity.upper()}] {finding.title}: {finding.detail}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
