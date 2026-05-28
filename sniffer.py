"""
Core packet capture engine — shared by CLI and dashboard.
Requires root/sudo to open raw sockets.
"""
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field, asdict
from typing import Optional

from scapy.all import sniff, wrpcap
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.dns import DNS
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse


PROTO_MAP = {6: "TCP", 17: "UDP", 1: "ICMP"}


@dataclass
class PacketRecord:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    length: int
    payload_preview: str
    time_str: str = field(init=False)

    def __post_init__(self):
        self.time_str = time.strftime("%H:%M:%S", time.localtime(self.timestamp))

    def to_dict(self) -> dict:
        return asdict(self)


class PacketStore:
    """Thread-safe store for captured packets and stats."""

    def __init__(self, maxlen: int = 500):
        self._lock = threading.Lock()
        self._packets: deque[PacketRecord] = deque(maxlen=maxlen)
        self._proto_counts: dict[str, int] = defaultdict(int)
        self._ip_counts: dict[str, int] = defaultdict(int)
        self._total = 0

    def add(self, rec: PacketRecord):
        with self._lock:
            self._packets.append(rec)
            self._proto_counts[rec.protocol] += 1
            self._ip_counts[rec.src_ip] += 1
            self._total += 1

    def recent(self, n: int = 50) -> list[dict]:
        with self._lock:
            packets = list(self._packets)
        return [p.to_dict() for p in packets[-n:]]

    def proto_counts(self) -> dict:
        with self._lock:
            return dict(self._proto_counts)

    def top_ips(self, n: int = 10) -> list[dict]:
        with self._lock:
            sorted_ips = sorted(self._ip_counts.items(), key=lambda x: x[1], reverse=True)
        return [{"ip": ip, "count": count} for ip, count in sorted_ips[:n]]

    def total(self) -> int:
        with self._lock:
            return self._total


store = PacketStore()


def _parse_packet(pkt) -> Optional[PacketRecord]:
    if not pkt.haslayer(IP):
        return None

    ip = pkt[IP]
    proto_num = ip.proto
    proto = PROTO_MAP.get(proto_num, f"OTHER({proto_num})")

    src_port = dst_port = None
    payload_preview = ""

    if pkt.haslayer(TCP):
        layer = pkt[TCP]
        src_port, dst_port = layer.sport, layer.dport
        if pkt.haslayer(HTTPRequest):
            http = pkt[HTTPRequest]
            method = http.Method.decode(errors="replace") if http.Method else ""
            path = http.Path.decode(errors="replace") if http.Path else ""
            payload_preview = f"HTTP {method} {path}"
            proto = "HTTP"
        elif pkt.haslayer(HTTPResponse):
            http = pkt[HTTPResponse]
            status = http.Status_Code.decode(errors="replace") if http.Status_Code else ""
            payload_preview = f"HTTP {status}"
            proto = "HTTP"
        else:
            raw = bytes(layer.payload)
            payload_preview = raw[:60].decode(errors="replace").replace("\n", " ").replace("\r", "")

    elif pkt.haslayer(UDP):
        layer = pkt[UDP]
        src_port, dst_port = layer.sport, layer.dport
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            if dns.qd:
                payload_preview = f"DNS {dns.qd.qname.decode(errors='replace')}"
                proto = "DNS"
            else:
                payload_preview = "DNS response"
                proto = "DNS"
        else:
            raw = bytes(layer.payload)
            payload_preview = raw[:60].decode(errors="replace").replace("\n", " ")

    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        payload_preview = f"type={icmp.type} code={icmp.code}"

    return PacketRecord(
        timestamp=float(pkt.time),
        src_ip=ip.src,
        dst_ip=ip.dst,
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto,
        length=len(pkt),
        payload_preview=payload_preview[:80],
    )


class Sniffer:
    def __init__(
        self,
        iface: Optional[str] = None,
        proto_filter: Optional[str] = None,
        pcap_out: Optional[str] = None,
        bpf: Optional[str] = None,
    ):
        self.iface = iface
        self.proto_filter = proto_filter.upper() if proto_filter else None
        self.pcap_out = pcap_out
        self.bpf = bpf
        self._raw_pkts = []
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.callbacks: list = []

    def _handle(self, pkt):
        rec = _parse_packet(pkt)
        if rec is None:
            return
        if self.proto_filter and rec.protocol != self.proto_filter:
            return
        store.add(rec)
        if self.pcap_out:
            self._raw_pkts.append(pkt)
        for cb in self.callbacks:
            cb(rec)

    def _run(self):
        sniff(
            iface=self.iface,
            filter=self.bpf or "",
            prn=self._handle,
            store=False,
            stop_filter=lambda _: self._stop_event.is_set(),
        )

    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        if self._pcap_out_path():
            wrpcap(self._pcap_out_path(), self._raw_pkts)

    def _pcap_out_path(self):
        return self.pcap_out

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()
