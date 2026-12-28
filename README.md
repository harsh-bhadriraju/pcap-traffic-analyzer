# PCAP Traffic Analyzer

![CI](https://github.com/harsh-bhadriraju/pcap-traffic-analyzer/actions/workflows/ci.yml/badge.svg)

**Category:** Network Security

Reads a network capture, summarizes protocols, hosts and DNS names, and flags suspicious patterns. The PCAP reader is written from scratch using only the Python standard library.

## Problem

A capture can hold thousands of packets. An analyst needs a quick summary and a short list of what to look at first.

## Objectives

- Summarize a capture in one command
- Point an analyst to likely problems
- Read untrusted files safely

## Key features

- Reads Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP, ICMP and DNS queries
- Detects port scans and network sweeps
- Detects logins sent without encryption
- Detects possible ARP spoofing and DNS tunnelling
- Detects large uploads to public addresses
- Text and JSON reports

## Technologies

Python 3.10 or newer, standard library only. Checked with `unittest`, Ruff and GitHub Actions.

## Architecture

```mermaid
flowchart LR
  A[PCAP file] --> B[pcap.py: checked reader]
  B --> C[Packets, one at a time]
  C --> D[analyzer.py: statistics and rules]
  D --> E[Text or JSON report]
```

## Installation

```
git clone https://github.com/harsh-bhadriraju/pcap-traffic-analyzer.git
cd pcap-traffic-analyzer
python -m venv .venv
source .venv/bin/activate
pip install .
```

On Windows, activate with `.venv\Scripts\activate`.

## Usage

```
trafficanalyzer examples/sample.pcap
trafficanalyzer capture.pcap --top 10 --json report.json
```

Wireshark saves PCAPNG by default. Choose **File > Save As > Wireshark/tcpdump - pcap**.

### Detection rules

| Finding | Rule |
|---|---|
| Port scan | Connection attempts to 15 or more ports on one host within 60 seconds |
| Network sweep | One port tried on 15 or more hosts within 60 seconds |
| Login sent without encryption | `PASS` command or HTTP Basic login on a clear text port |
| Possible ARP spoofing | One IP address claimed by two hardware addresses |
| Possible DNS tunnelling | 5 or more different names with a part of 40 or more characters |
| Large upload | 5 MB or more from a private to a public address |

## Sample output

The included sample is made up by `examples/make_sample.py` and has four planted problems:

```
294 packets, 41,667 bytes, 59.3 seconds

Protocols (packets)
  TCP                                                                  222
  UDP                                                                   68
  ARP                                                                    4

Top talkers (bytes sent)
  10.0.0.13                                                         12,614
  10.0.0.12                                                         11,857
  10.0.0.11                                                         11,712
  203.0.113.10                                                       3,240
  10.0.0.66                                                          2,160

TCP connection attempts by port
  tcp/443                                                               60
  tcp/1                                                                  1
  tcp/2                                                                  1
  tcp/3                                                                  1
  tcp/4                                                                  1

DNS names
  www.example.com                                                       30
  mail.example.com                                                      30
  006d6164652d75706d6164652d75706d6164652d7570.t.example.net             1
  016d6164652d75706d6164652d75706d6164652d7570.t.example.net             1
  026d6164652d75706d6164652d75706d6164652d7570.t.example.net             1

Findings: 4
  [HIGH] Login sent without encryption: 10.0.0.12 sent FTP credentials to 10.0.0.2
  [HIGH] Possible ARP spoofing: 10.0.0.1 was claimed by 02:00:0a:00:00:01, 02:00:0a:00:00:42
  [HIGH] Possible DNS tunnelling: 10.0.0.13 asked for 8 unusually long names
  [MEDIUM] Port scan: 10.0.0.66 tried 40 ports on 10.0.0.2 within 60s
```

## Security considerations

- Capture files are untrusted, so every length is checked and damaged packets are skipped.
- Passwords found in a capture are never printed or saved.
- Captures can contain private data. Do not publish real ones.

## Known limitations

- PCAPNG files must be converted first
- TCP streams are not reassembled, so a login split across packets can be missed
- IPv6 extension headers are not followed
- A scan slower than 15 ports per minute is missed
- The limits are fixed and tuned on made-up data
- ARP and DNS findings can have harmless causes, such as replaced hardware or content networks

## Future improvements

- Reassemble TCP streams
- Test on public capture collections and record false alarms

## Tests

```
python -m unittest discover tests
```

## Interview preparation

A beginner-friendly explanation of the code is in [INTERVIEW_PREPARATION.md](INTERVIEW_PREPARATION.md).

## Ethical and legal notice

For education, defense and authorized testing only. Use it only on systems, networks and data that
you own or have written permission to test. Unauthorized testing can be illegal.

## License

[MIT](LICENSE)
