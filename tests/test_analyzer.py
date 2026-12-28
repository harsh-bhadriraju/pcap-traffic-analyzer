import contextlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path

from trafficanalyzer.analyzer import analyze, dns_name
from trafficanalyzer.cli import main
from trafficanalyzer.pcap import Packet, PcapError, decode, read_pcap

SAMPLE = Path(__file__).parents[1] / "examples" / "sample.pcap"


def syn(dst="10.0.0.2", port=80):
    return Packet(1.0, 60, "TCP", "10.0.0.9", dst, 5000, port, "S")


class SampleTest(unittest.TestCase):
    def test_finds_exactly_the_planted_problems(self):
        titles = sorted(f.title for f in analyze(read_pcap(SAMPLE)).findings)
        self.assertEqual(
            titles, ["Login sent without encryption", "Port scan", "Possible ARP spoofing", "Possible DNS tunnelling"]
        )

    def test_json_report_never_contains_the_password(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as out:
            path = Path(folder) / "report.json"
            self.assertEqual(main([str(SAMPLE), "--json", str(path)]), 0)
            text = path.read_text()
        self.assertEqual(len(json.loads(text)["findings"]), 4)
        self.assertNotIn("not-a-real-password", text + out.getvalue())


class RulesTest(unittest.TestCase):
    def test_few_ports_are_not_a_scan(self):
        self.assertEqual(analyze([syn(port=p) for p in range(1, 15)]).findings, [])

    def test_sweep(self):
        found = analyze([syn(dst=f"10.0.1.{i}") for i in range(20)]).findings
        self.assertEqual([f.title for f in found], ["Network sweep"])

    def test_large_upload(self):
        found = analyze([Packet(1, 6_000_000, "TCP", "10.0.0.1", "8.8.8.8", 1, 443, "A")]).findings
        self.assertEqual(found[0].title, "Large upload")

    def test_ports_spread_over_a_day_are_not_a_scan(self):  # found in the December 2026 audit
        packets = [Packet(i * 4000.0, 60, "TCP", "10.0.0.9", "10.0.0.2", 5000, 8000 + i, "S") for i in range(20)]
        self.assertEqual(analyze(packets).findings, [])

    def test_empty_capture(self):
        self.assertEqual(analyze([]).duration, 0)


class BadInputTest(unittest.TestCase):
    def read(self, data):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "x.pcap"
            path.write_bytes(data)
            return list(read_pcap(path))

    def test_wrong_and_cut_files(self):
        good = SAMPLE.read_bytes()
        for data in (b"", b"hello" * 20, b"\x0a\x0d\x0d\x0a" + b"\0" * 40, good[:-5], good[:30],
                     good[:24] + struct.pack("<IIII", 1, 1, 0xFFFFFFFF, 1)):
            with self.subTest(data[:8]), self.assertRaises(PcapError):
                self.read(data)

    def test_damaged_packets_do_not_crash(self):
        good = SAMPLE.read_bytes()[40:140]
        for size in range(len(good)):
            decode(good[:size], 0, size)

    def test_damaged_dns(self):
        self.assertEqual(dns_name(b"\0" * 12 + b"\x3fabc"), "")


if __name__ == "__main__":
    unittest.main()
