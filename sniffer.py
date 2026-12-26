#!/usr/bin/env python3
"""Basic network sniffer built on Scapy.

Live capture needs admin rights (sudo on Linux/macOS, Npcap on Windows).
Capture only on networks you own or have permission to monitor.
"""
import argparse
from collections import Counter
from datetime import datetime

from scapy.all import (ARP, DNS, ICMP, IP, TCP, UDP, Ether, IPv6, Raw,
                       conf, rdpcap, sniff, wrpcap)

stats = Counter()
count = 0


def printable(data, limit):
    """Show bytes as text, replacing non-printable bytes with dots."""
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:limit])
    return text + (" ..." if len(data) > limit else "")


def analyze(pkt, payload_len=64, verbose=False):
    """Print one packet, layer by layer, and record its protocol."""
    global count
    count += 1
    when = datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S.%f")[:-3]
    proto, src, dst, details = "OTHER", "?", "?", []

    # Layer 2: link layer (MAC addresses)
    if Ether in pkt:
        src, dst = pkt[Ether].src, pkt[Ether].dst
        details.append(f"Ethernet  {src} -> {dst}")

    # Layer 3: network layer (IP addresses)
    if ARP in pkt:
        arp = pkt[ARP]
        proto, src, dst = "ARP", arp.psrc, arp.pdst
        if arp.op == 1:
            details.append(f"ARP       who has {arp.pdst}? tell {arp.psrc}")
        elif arp.op == 2:
            details.append(f"ARP       {arp.psrc} is at {arp.hwsrc}")
    elif IP in pkt:
        ip = pkt[IP]
        proto, src, dst = f"IP/{ip.proto}", ip.src, ip.dst
        details.append(f"IPv4      TTL={ip.ttl} length={ip.len}")
    elif IPv6 in pkt:
        ip6 = pkt[IPv6]
        proto, src, dst = "IPv6", ip6.src, ip6.dst
        details.append(f"IPv6      hop limit={ip6.hlim}")

    # Layer 4: transport layer (ports)
    if TCP in pkt:
        tcp = pkt[TCP]
        proto = "TCP"
        src_port, dst_port = tcp.sport, tcp.dport
        details.append(f"TCP       port {src_port} -> {dst_port} "
                       f"flags={tcp.flags} seq={tcp.seq} ack={tcp.ack}")
    elif UDP in pkt:
        udp = pkt[UDP]
        proto = "UDP"
        src_port, dst_port = udp.sport, udp.dport
        details.append(f"UDP       port {src_port} -> {dst_port} length={udp.len}")
    elif ICMP in pkt:
        proto = "ICMP"
        details.append(f"ICMP      type={pkt[ICMP].type} code={pkt[ICMP].code}")

    # Layer 7: application layer
    if DNS in pkt:
        dns = pkt[DNS]
        proto = "DNS"
        if dns.qd:
            name = dns.qd[0].qname.decode(errors="replace")
            kind = "response" if dns.qr else "query"
            details.append(f"DNS       {kind} for {name} answers={dns.ancount or 0}")

    if Raw in pkt:
        data = bytes(pkt[Raw].load)
        if TCP in pkt:
            if data.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"HTTP/")):
                proto = "HTTP"
            elif len(data) > 2 and data[0] in (20, 21, 22, 23) and data[1] == 3:
                proto = "TLS"
        if payload_len > 0:
            details.append(f"Payload   {len(data)} bytes: {printable(data, payload_len)}")

    stats[proto] += 1
    print(f"#{count:<5} {when}  {proto:<6} {src} -> {dst}  ({len(pkt)} bytes)")
    for line in details:
        print(f"        {line}")
    if verbose:
        pkt.show()


def main():
    parser = argparse.ArgumentParser(description="Basic network sniffer")
    parser.add_argument("-i", "--interface", help="interface to capture on")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="stop after N packets (0 = until Ctrl+C)")
    parser.add_argument("-f", "--filter",
                        help='BPF filter, e.g. "tcp port 80" or "udp port 53"')
    parser.add_argument("-p", "--payload", type=int, default=64,
                        help="payload bytes to show (0 = hide)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="dump every field of every packet")
    parser.add_argument("-r", "--read", help="analyze a .pcap file instead")
    parser.add_argument("-w", "--write", help="save captured packets to .pcap")
    parser.add_argument("-l", "--list", action="store_true",
                        help="list interfaces and exit")
    args = parser.parse_args()

    if args.list:
        print(conf.ifaces)
        return

    def handle(pkt):
        analyze(pkt, args.payload, args.verbose)

    captured = []
    try:
        if args.read:
            if args.filter or args.interface:
                parser.error("-f and -i apply to live capture only")
            packets = rdpcap(args.read)
            for pkt in packets[:args.count or None]:
                handle(pkt)
        else:
            def live(pkt):
                if args.write:
                    captured.append(pkt)
                handle(pkt)

            options = {"prn": live, "count": args.count, "store": False}
            if args.interface:
                options["iface"] = args.interface
            if args.filter:
                options["filter"] = args.filter
            print("Capturing... press Ctrl+C to stop.\n")
            sniff(**options)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        raise SystemExit("Permission denied: run with sudo / as Administrator.")

    if captured:
        wrpcap(args.write, captured)
        print(f"\nSaved {len(captured)} packets to {args.write}")

    print(f"\n--- Summary: {sum(stats.values())} packets ---")
    for name, total in stats.most_common():
        print(f"{name:<8}{total}")


if __name__ == "__main__":
    main()
