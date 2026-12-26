# CodeAlpha_NetworkSniffer
A Python packet sniffer built with Scapy that supports live interface capture, BPF filters, layer-by-layer protocol analysis (Ethernet, ARP, IPv4/IPv6, TCP, UDP, ICMP, DNS, HTTP, TLS), and `.pcap` reading/writing.
## Requirements
Python 3
Scapy (`pip install scapy`)
Administrator/root privileges for live capture (`sudo` on Linux/macOS, Npcap on Windows)

## Usage

List available network interfaces:

```bash
python3 sniffer.py -l
