#!/usr/bin/env python3
"""
Test traffic generator for the sniffer (no root needed).
Run this in a second terminal while sniffer.py is running.
Sends harmless requests: DNS lookup, HTTP, UDP packet, ping.
"""
import socket
import subprocess
import time
import urllib.request


def dns_lookup():
    print("[*] DNS lookup (UDP)")
    try:
        print("    example.com ->", socket.gethostbyname("example.com"))
    except OSError as e:
        print("    failed:", e)


def http_request():
    print("[*] HTTP request (TCP port 80, readable payload)")
    try:
        with urllib.request.urlopen("http://example.com", timeout=5) as r:
            print("    status:", r.status)
    except Exception as e:
        print("    failed:", e)


def udp_packet():
    print("[*] Custom UDP packet to 127.0.0.1:9999")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(b"hello from CodeAlpha sniffer test", ("127.0.0.1", 9999))
    s.close()


def ping():
    print("[*] ICMP ping")
    subprocess.run(["ping", "-c", "3", "8.8.8.8"], check=False)


if __name__ == "__main__":
    for fn in (dns_lookup, http_request, udp_packet, ping):
        fn()
        time.sleep(1)
    print("Done. Check the sniffer terminal.")
