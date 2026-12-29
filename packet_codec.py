"""
Standalone pure-Python packet decoder & PCAP I/O for CodeAlpha Task 4 (NIDS).
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Iterator

PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101

ETH_TYPE_IPV4 = 0x0800
ETH_TYPE_IPV6 = 0x86DD

TCP_FLAG_BITS = (
    (0x01, "F"),
    (0x02, "S"),
    (0x04, "R"),
    (0x08, "P"),
    (0x10, "A"),
    (0x20, "U"),
)


@dataclass
class Packet:
    timestamp: float
    src_ip: str = ""
    dst_ip: str = ""
    protocol: str = "OTHER"
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: str = ""
    icmp_type: int | None = None
    payload: bytes = b""
    dns_query: str = ""
    raw_len: int = 0
    extra: dict = field(default_factory=dict)


def _decode_dns_qname(payload: bytes) -> str:
    if len(payload) < 12:
        return ""
    _, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", payload[:12])
    if (flags & 0x8000) or qdcount == 0:
        return ""
    offset = 12
    labels: list[str] = []
    while offset < len(payload):
        ln = payload[offset]
        if ln == 0 or (ln & 0xC0) == 0xC0:
            break
        offset += 1
        labels.append(payload[offset : offset + ln].decode("ascii", errors="replace"))
        offset += ln
    return ".".join(labels)


def decode_packet(raw: bytes, timestamp: float | None = None, linktype: int = LINKTYPE_ETHERNET) -> Packet:
    pkt = Packet(timestamp=time.time() if timestamp is None else timestamp, raw_len=len(raw))
    if not raw:
        return pkt

    offset = 0
    eth_type = None
    if linktype == LINKTYPE_ETHERNET:
        if len(raw) < 14:
            return pkt
        eth_type = struct.unpack("!H", raw[12:14])[0]
        offset = 14
    elif linktype == LINKTYPE_RAW:
        ver = (raw[0] >> 4) & 0x0F
        eth_type = ETH_TYPE_IPV4 if ver == 4 else (ETH_TYPE_IPV6 if ver == 6 else None)

    if eth_type == ETH_TYPE_IPV4 and len(raw) >= offset + 20:
        ip_data = raw[offset:]
        ihl = (ip_data[0] & 0x0F) * 4
        total_len = struct.unpack("!H", ip_data[2:4])[0]
        proto = ip_data[9]
        pkt.src_ip = socket.inet_ntoa(ip_data[12:16])
        pkt.dst_ip = socket.inet_ntoa(ip_data[16:20])
        end = min(len(ip_data), total_len) if total_len >= ihl else len(ip_data)
        l4 = ip_data[ihl:end]
        _decode_l4(proto, l4, pkt)
    elif eth_type == ETH_TYPE_IPV6 and len(raw) >= offset + 40:
        ip_data = raw[offset:]
        proto = ip_data[6]
        pkt.src_ip = str(ipaddress.IPv6Address(ip_data[8:24]))
        pkt.dst_ip = str(ipaddress.IPv6Address(ip_data[24:40]))
        _decode_l4(proto, ip_data[40:], pkt)
    return pkt


def _decode_l4(proto: int, data: bytes, pkt: Packet) -> None:
    if proto == 6 and len(data) >= 20:
        pkt.protocol = "TCP"
        sport, dport, _, _, off_res, flags, _, _, _ = struct.unpack("!HHLLBBHHH", data[:20])
        data_off = max(20, ((off_res >> 4) & 0x0F) * 4)
        pkt.src_port = sport
        pkt.dst_port = dport
        pkt.tcp_flags = "".join(ch for bit, ch in TCP_FLAG_BITS if flags & bit)
        pkt.payload = data[data_off:]
    elif proto == 17 and len(data) >= 8:
        pkt.protocol = "UDP"
        sport, dport, length, _ = struct.unpack("!HHHH", data[:8])
        pkt.src_port = sport
        pkt.dst_port = dport
        pkt.payload = data[8 : min(len(data), length)]
        if sport == 53 or dport == 53:
            pkt.dns_query = _decode_dns_qname(pkt.payload)
    elif proto == 1 and len(data) >= 4:
        pkt.protocol = "ICMP"
        pkt.icmp_type = data[0]
        pkt.payload = data[4:]


def read_pcap(path: str | Path) -> Iterator[tuple[float, bytes, int]]:
    with open(path, "rb") as fh:
        gh = fh.read(24)
        if len(gh) < 24:
            raise ValueError("Invalid PCAP header")
        magic = struct.unpack("<I", gh[:4])[0]
        endian = "<" if magic == PCAP_MAGIC_LE else ">" if magic == PCAP_MAGIC_BE else None
        if endian is None:
            raise ValueError(f"Unsupported PCAP magic: 0x{magic:08x}")
        _, _, _, _, _, linktype = struct.unpack(f"{endian}HHIIII", gh[4:])
        while True:
            ph = fh.read(16)
            if len(ph) < 16:
                break
            ts_sec, ts_usec, incl_len, _ = struct.unpack(f"{endian}IIII", ph)
            raw = fh.read(incl_len)
            if len(raw) < incl_len:
                break
            yield ts_sec + ts_usec / 1_000_000.0, raw, linktype


class PcapWriter:
    def __init__(self, path: str | Path, linktype: int = LINKTYPE_ETHERNET) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.linktype = linktype
        self._fh: BinaryIO | None = None

    def __enter__(self) -> "PcapWriter":
        self._fh = open(self.path, "wb")
        self._fh.write(struct.pack("<IHHiIII", PCAP_MAGIC_LE, 2, 4, 0, 0, 65535, self.linktype))
        return self

    def write(self, raw: bytes, timestamp: float | None = None) -> None:
        if self._fh is None:
            raise RuntimeError("PcapWriter not opened")
        ts = time.time() if timestamp is None else timestamp
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        self._fh.write(struct.pack("<IIII", sec, usec, len(raw), len(raw)))
        self._fh.write(raw)

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None
