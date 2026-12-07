#!/usr/bin/env python3
"""
CodeAlpha Task 1 - Basic Network Sniffer
Captures packets with scapy and shows source/destination IP,
protocol, ports, flags and a payload preview.

Run (needs root/admin):
    sudo python3 sniffer.py
    sudo python3 sniffer.py -i eth0 -c 50
    sudo python3 sniffer.py -f "tcp port 80" -o capture.pcap

Use only on networks you own or have permission to monitor.
"""

import argparse
from datetime import datetime

from scapy.all import sniff, wrpcap, IP, IPv6, TCP, UDP, ICMP, ARP, Raw

captured = []
stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "ARP": 0, "OTHER": 0}


def payload_preview(packet, limit=60):
    """Return a printable preview of the packet payload."""
    if packet.haslayer(Raw):
        data = bytes(packet[Raw].load)[:limit]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        return text
    return "(no payload)"


def process_packet(packet):
    captured.append(packet)
    ts = datetime.now().strftime("%H:%M:%S")

    if packet.haslayer(ARP):
        stats["ARP"] += 1
        arp = packet[ARP]
        op = "request" if arp.op == 1 else "reply"
        print(f"[{ts}] ARP {op}: {arp.psrc} -> {arp.pdst}")
        return

    if packet.haslayer(IP):
        ip = packet[IP]
        src, dst = ip.src, ip.dst
    elif packet.haslayer(IPv6):
        ip = packet[IPv6]
        src, dst = ip.src, ip.dst
    else:
        stats["OTHER"] += 1
        return

    if packet.haslayer(TCP):
        proto = "TCP"
        l4 = packet[TCP]
        extra = f"{l4.sport} -> {l4.dport} flags={l4.sprintf('%flags%')}"
    elif packet.haslayer(UDP):
        proto = "UDP"
        l4 = packet[UDP]
        extra = f"{l4.sport} -> {l4.dport}"
    elif packet.haslayer(ICMP):
        proto = "ICMP"
        extra = f"type={packet[ICMP].type} code={packet[ICMP].code}"
    else:
        proto = "OTHER"
        extra = ""

    stats[proto] += 1
    print(f"[{ts}] {proto:5} {src} -> {dst} | {extra} | len={len(packet)}")
    print(f"        payload: {payload_preview(packet)}")


def main():
    parser = argparse.ArgumentParser(description="Basic Network Sniffer")
    parser.add_argument("-i", "--iface", help="interface (e.g. eth0, wlan0)")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="number of packets (0 = until Ctrl+C)")
    parser.add_argument("-f", "--filter", default="",
                        help='BPF filter, e.g. "tcp port 80"')
    parser.add_argument("-o", "--output", help="save packets to .pcap file")
    args = parser.parse_args()

    print("Sniffing started... press Ctrl+C to stop.\n")
    try:
        sniff(iface=args.iface, filter=args.filter or None,
              prn=process_packet, count=args.count, store=False)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print("Permission denied: run with sudo/administrator.")
        return

    print("\n--- Summary ---")
    for name, n in stats.items():
        print(f"{name}: {n}")
    print(f"Total: {len(captured)}")

    if args.output and captured:
        wrpcap(args.output, captured)
        print(f"Saved to {args.output}")


if __name__ == "__main__":
    main()
