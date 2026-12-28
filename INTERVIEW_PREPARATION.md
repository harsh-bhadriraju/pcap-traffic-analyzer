# Interview preparation: PCAP Traffic Analyzer

A study guide for explaining this project. Keep the code open next to it and find every part that is mentioned.

## 1. What problem does it solve?

A capture holds thousands of packets. This tool gives a summary and a short list of what to check first.

## 2. Why did I build it?

Write this answer in your own words, because an interviewer will notice a memorized one. Two honest starting points: have you worked with Wireshark? Compare one result of this tool with what Wireshark shows.

## 3. How does the architecture work?

`pcap.py` yields one packet at a time. `analyzer.py` updates counters and small tables, then applies the rules once at the end. `cli.py` prints text or writes JSON.

## 4. Important components

- **`pcap.py`** File reader and packet decoder.
- **`analyzer.py`** Statistics and rules.
- **`cli.py`** Output.
- **`examples/packets.py`** Builds sample packets byte by byte. Nothing is sent.

## 5. Important functions

- **`read_pcap()`** Checks the file header, then yields packets so that large files do not fill the memory.
- **`decode()`** Reads the layers and returns OTHER for damaged packets.
- **`dns_name()`** Reads the requested name from a DNS packet.
- **`RecentValues.add()`** Counts different ports seen within the last 60 seconds.
- **`analyze()`** Collects everything and creates the findings.

## 6. Detection logic

A scan is 15 or more ports on one host within 60 seconds. Spoofing is suspected when two hardware addresses claim one IP address. Tunnelling is suspected when one computer asks for several very long names.

## 7. Technologies and reasons

- **struct module:** Reads binary fields in the right byte order.
- **Generators:** Handle packets one by one.
- **Standard library only:** Nothing to install. In a team I would normally use Scapy or dpkt.

## 8. Which security problems does it address?

Clear text passwords, ARP spoofing, scanning, data hidden in DNS and unusual uploads.

## 9. Limitations

- No PCAPNG
- No TCP stream reassembly
- Slow scans are missed
- ARP and DNS findings can be harmless
- Limits were tuned on made-up data

## 10. What would I improve next?

Support PCAPNG and test with public captures.

## 11. Ten interview questions

**1. What is in an Ethernet header?**

Target address, source address and a type field that says what follows, for example 0x0800 for IPv4.

**2. How does ARP spoofing work?**

ARP has no authentication. An attacker answers with their own hardware address and receives traffic meant for the router.

**3. Why is DNS used for tunnelling?**

Most networks allow it. Data is hidden in the names that are requested.

**4. How does the TCP handshake work?**

SYN, SYN-ACK, ACK.

**5. Why does the tool never print passwords it finds?**

The finding is that a password was visible. Copying it into a report would leak it again.

**6. What is byte order?**

Which end of a number is stored first. The first bytes of a PCAP file show which order was used.

**7. Why is HTTPS traffic still interesting?**

Addresses, times, sizes and often the server name stay visible.

**8. How did you test the reader?**

It was compared with Scapy on 3,000 random packets, and given 200,000 damaged packets to check that it does not crash.

**9. What would you check after a port scan finding?**

Which ports answered, and what the source did afterwards.

**10. Tell me about a bug you fixed.**

The scan rule had no time limit, so 20 services used over a whole day looked like a scan. It now needs 15 ports within 60 seconds.

## 12. Five changes to make yourself

1. Add a finding for Telnet connections.
2. Show the ten largest conversations.
3. Make the 60-second window an option on the command line.
4. Add support for one more protocol, for example the DHCP host name.
5. Capture a visit to an http page in your lab and explain each packet.

Commit each change yourself, with a message that says what you changed and why.
