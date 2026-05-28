#!/usr/bin/env python3
"""
NetScope CLI — live packet capture with optional pcap output.
Must be run with sudo/root.

Usage:
    sudo python cli.py [OPTIONS]

Options:
    -i, --iface TEXT       Network interface (default: auto)
    -f, --filter TEXT      Protocol filter: TCP, UDP, ICMP, DNS, HTTP
    -o, --output FILE      Save capture to .pcap file
    -b, --bpf TEXT         BPF filter string (e.g. "port 80")
    -n, --count INTEGER    Stop after N packets (0 = unlimited)
    --help                 Show this message and exit
"""
import signal
import sys
import time

import click
from scapy.all import get_if_list

from sniffer import Sniffer, store, PacketRecord

PROTO_COLORS = {
    "TCP":  "\033[94m",   # blue
    "UDP":  "\033[92m",   # green
    "ICMP": "\033[93m",   # yellow
    "DNS":  "\033[95m",   # magenta
    "HTTP": "\033[96m",   # cyan
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"


def colored(text: str, proto: str) -> str:
    color = PROTO_COLORS.get(proto, "\033[97m")
    return f"{color}{text}{RESET}"


def print_header():
    print(f"\n{BOLD}{'─'*80}{RESET}")
    print(
        f"{BOLD}"
        f"{'TIME':<10}"
        f"{'PROTO':<8}"
        f"{'SOURCE':<22}"
        f"{'DESTINATION':<22}"
        f"{'LEN':>5}"
        f"  PAYLOAD"
        f"{RESET}"
    )
    print(f"{'─'*80}{RESET}")


def format_endpoint(ip: str, port) -> str:
    if port:
        return f"{ip}:{port}"
    return ip


def print_record(rec: PacketRecord):
    src = format_endpoint(rec.src_ip, rec.src_port)
    dst = format_endpoint(rec.dst_ip, rec.dst_port)
    proto_str = colored(f"{rec.protocol:<8}", rec.protocol)
    payload = rec.payload_preview[:36] if rec.payload_preview else ""
    print(
        f"{DIM}{rec.time_str:<10}{RESET}"
        f"{proto_str}"
        f"{src:<22}"
        f"{dst:<22}"
        f"{rec.length:>5}"
        f"  {DIM}{payload}{RESET}"
    )


def print_stats():
    counts = store.proto_counts()
    top = store.top_ips(5)
    total = store.total()

    print(f"\n{BOLD}{'─'*80}")
    print(f"  SUMMARY — {total} packets captured")
    print(f"{'─'*80}{RESET}")

    print(f"\n  {BOLD}Protocol distribution:{RESET}")
    for proto, count in sorted(counts.items(), key=lambda x: -x[1]):
        bar = "█" * min(count, 40)
        print(f"  {colored(f'{proto:<8}', proto)} {bar} {count}")

    print(f"\n  {BOLD}Top source IPs:{RESET}")
    for entry in top:
        print(f"  {entry['ip']:<20} {entry['count']} packets")
    print()


@click.command()
@click.option("-i", "--iface", default=None, help="Network interface")
@click.option(
    "-f", "--filter", "proto_filter", default=None,
    type=click.Choice(["TCP", "UDP", "ICMP", "DNS", "HTTP"], case_sensitive=False),
    help="Protocol filter",
)
@click.option("-o", "--output", "pcap_out", default=None, help="Save to .pcap file")
@click.option("-b", "--bpf", default=None, help="BPF filter string")
@click.option("-n", "--count", default=0, help="Stop after N packets (0 = unlimited)")
def main(iface, proto_filter, pcap_out, bpf, count):
    """NetScope — live network packet sniffer."""

    print(f"\n{BOLD}  NetScope 🔬  |  Press Ctrl+C to stop{RESET}")

    if iface:
        print(f"  Interface : {iface}")
    else:
        print(f"  Interface : auto")

    if proto_filter:
        print(f"  Filter    : {proto_filter}")

    if bpf:
        print(f"  BPF       : {bpf}")

    if pcap_out:
        print(f"  Output    : {pcap_out}")

    captured = [0]

    def on_packet(rec: PacketRecord):
        if captured[0] == 0:
            print_header()
        print_record(rec)
        captured[0] += 1
        if count and captured[0] >= count:
            sniffer.stop()

    sniffer = Sniffer(
        iface=iface,
        proto_filter=proto_filter,
        pcap_out=pcap_out,
        bpf=bpf,
    )
    sniffer.callbacks.append(on_packet)

    def on_signal(sig, frame):
        print(f"\n{BOLD}  Stopping...{RESET}")
        sniffer.stop()
        print_stats()
        if pcap_out:
            print(f"  Saved capture → {pcap_out}")
        sys.exit(0)

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    sniffer.start()

    while sniffer.is_running():
        time.sleep(0.1)

    print_stats()
    if pcap_out:
        print(f"  Saved capture → {pcap_out}")


if __name__ == "__main__":
    main()
