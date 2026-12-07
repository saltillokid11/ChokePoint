"""Analyze .pcap/.pcapng files into human-readable Markdown traffic reports.

Uses tshark/capinfos when available for full protocol dissection (including QUIC SNI
and Wireshark protocol hierarchy), with a pure-Python PCAP fallback parser so reports
can still be generated on systems without tshark installed.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import re
import shutil
import socket
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ProgressCallback = Callable[[str], None]

WELL_KNOWN_PORTS: dict[int, str] = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS/TLS or QUIC",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP",
    636: "LDAPS",
    853: "DoT/DoQ",
    993: "IMAPS",
    995: "POP3S",
    1194: "OpenVPN",
    1883: "MQTT",
    3306: "MySQL",
    3389: "RDP",
    3478: "STUN/TURN",
    5000: "UPnP/Dev",
    5060: "SIP",
    5222: "XMPP",
    5228: "Google Play/FCM",
    5353: "mDNS",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    8883: "MQTT-TLS",
    9000: "Alt-App",
    51820: "WireGuard",
}

SUSPICIOUS_PORTS: dict[int, str] = {
    23: "Telnet (cleartext remote shell)",
    1337: "Common backdoor/C2 port",
    4444: "Metasploit default reverse shell port",
    5555: "ADB over TCP",
    6667: "IRC (frequently abused for botnet C2)",
    31337: "Back Orifice / legacy backdoor port",
}


def format_bytes(num_bytes: float) -> str:
    if num_bytes < 1024:
        return f"{int(num_bytes)} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    if num_bytes < 1024 * 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.1f} MB"
    return f"{num_bytes / (1024 * 1024 * 1024):.2f} GB"


def is_private_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
    except ValueError:
        return True


def detect_direction(filepath: Path, ap_iface: str = "wlan0", ifb_iface: str = "ifb0") -> tuple[str, str, str, str]:
    """Return (direction_key, title_suffix, interface_label, description)."""
    name = filepath.name.lower()
    if name.startswith("combined"):
        return (
            "combined",
            "Combined (Bidirectional)",
            f"{ap_iface} — bidirectional AP client traffic (upload + download)",
            (
                "This capture represents **combined bidirectional traffic** — both upload (outbound) "
                "and download (inbound) packets exchanged between connected Wi-Fi AP clients and the internet."
            ),
        )
    if name.startswith("ingress"):
        return (
            "ingress",
            "Ingress (Download)",
            f"{ifb_iface} — mirrored from WAN ingress",
            (
                "This capture represents **download traffic** — packets arriving from the internet "
                "to devices connected to the Wi-Fi AP. Traffic was captured on the IFB mirror interface."
            ),
        )
    if name.startswith("egress"):
        return (
            "egress",
            "Egress (Upload)",
            f"{ap_iface} — outbound from AP clients",
            (
                "This capture represents **upload traffic** — packets sent from devices connected "
                "to the Wi-Fi AP out to the internet. Traffic was captured on the AP interface."
            ),
        )
    return (
        "capture",
        "Packet Capture",
        "unknown / general capture",
        "This report summarizes all network traffic captured in the selected PCAP file.",
    )


def compute_hashes(filepath: Path) -> tuple[str, str]:
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    with filepath.open("rb") as fh:
        while chunk := fh.read(65536):
            sha256.update(chunk)
            sha1.update(chunk)
    return sha256.hexdigest(), sha1.hexdigest()


@dataclass
class ConversationStat:
    src: str
    dst: str
    tx_pkts: int = 0
    tx_bytes: int = 0
    rx_pkts: int = 0
    rx_bytes: int = 0
    first_ts: float | None = None
    last_ts: float | None = None

    @property
    def total_bytes(self) -> int:
        return self.tx_bytes + self.rx_bytes

    @property
    def total_pkts(self) -> int:
        return self.tx_pkts + self.rx_pkts

    @property
    def duration(self) -> float:
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        return max(0.0, self.last_ts - self.first_ts)


@dataclass
class EndpointStat:
    ip: str
    tx_pkts: int = 0
    tx_bytes: int = 0
    rx_pkts: int = 0
    rx_bytes: int = 0

    @property
    def total_pkts(self) -> int:
        return self.tx_pkts + self.rx_pkts

    @property
    def total_bytes(self) -> int:
        return self.tx_bytes + self.rx_bytes


@dataclass
class AnalysisResult:
    filepath: Path
    file_size: int = 0
    encapsulation: str = "Ethernet"
    capture_start: str = "Unknown"
    duration_sec: float = 0.0
    total_packets: int = 0
    total_bytes: int = 0
    sha256: str = ""
    sha1: str = ""
    endpoints: dict[str, EndpointStat] = field(default_factory=dict)
    conversations: list[ConversationStat] = field(default_factory=list)
    protocol_counts: dict[str, tuple[int, int]] = field(default_factory=dict)  # proto -> (pkts, bytes)
    dns_queries: set[str] = field(default_factory=set)
    tls_sni: set[str] = field(default_factory=set)
    quic_sni: set[str] = field(default_factory=set)
    tcp_dst_ports: Counter[int] = field(default_factory=Counter)
    udp_dst_ports: Counter[int] = field(default_factory=Counter)
    protocol_hierarchy: str = ""
    http_packets: int = 0
    analyzer_backend: str = "tshark"


# ---------------------------------------------------------------------------
# Pure-Python PCAP fallback helpers (Ethernet / SLL / Raw IP, IPv4, TCP/UDP, DNS, TLS SNI)
# ---------------------------------------------------------------------------


def _parse_dns_name(data: bytes, offset: int) -> str | None:
    labels: list[str] = []
    jumped = False
    pos = offset
    seen: set[int] = set()
    while pos < len(data):
        if pos in seen:
            return None
        seen.add(pos)
        length = data[pos]
        if length == 0:
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(data):
                return None
            ptr = ((length & 0x3F) << 8) | data[pos + 1]
            pos = ptr
            jumped = True
            continue
        pos += 1
        if pos + length > len(data):
            return None
        try:
            labels.append(data[pos : pos + length].decode("ascii", errors="ignore"))
        except Exception:
            return None
        pos += length
        if len(labels) > 32:
            return None
    name = ".".join(p for p in labels if p).strip(".")
    return name.lower() if name else None


def _extract_tls_sni(payload: bytes) -> str | None:
    """Extract Server Name Indication (SNI) from a TLS ClientHello TCP payload."""
    if len(payload) < 44:
        return None
    # TLS record: ContentType=22 (Handshake), Version=0x0300..0x0304
    if payload[0] != 0x16 or payload[1] != 0x03:
        return None
    # Handshake header: msg_type=1 (ClientHello)
    if payload[5] != 0x01:
        return None
    try:
        idx = 5 + 4 + 2 + 32  # record(5) + hs_hdr(4) + client_ver(2) + random(32)
        if idx >= len(payload):
            return None
        session_len = payload[idx]
        idx += 1 + session_len
        if idx + 2 > len(payload):
            return None
        cipher_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2 + cipher_len
        if idx + 1 > len(payload):
            return None
        comp_len = payload[idx]
        idx += 1 + comp_len
        if idx + 2 > len(payload):
            return None
        ext_total_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        end = min(len(payload), idx + ext_total_len)
        while idx + 4 <= end:
            ext_type, ext_len = struct.unpack("!HH", payload[idx : idx + 4])
            idx += 4
            if ext_type == 0x0000 and idx + ext_len <= end:
                # Server Name List
                if idx + 5 <= end:
                    name_type = payload[idx + 2]
                    name_len = struct.unpack("!H", payload[idx + 3 : idx + 5])[0]
                    if name_type == 0 and idx + 5 + name_len <= end:
                        return payload[idx + 5 : idx + 5 + name_len].decode("ascii", errors="ignore").lower()
            idx += ext_len
    except (struct.error, IndexError):
        return None
    return None


def _iter_pcap_records(filepath: Path) -> tuple[str, list[tuple[float, bytes]]]:
    """Read classic PCAP (microsecond/nanosecond, LE/BE) or basic PCAPNG records."""
    raw = filepath.read_bytes()
    if len(raw) < 24:
        return "Unknown", []

    magic_le = struct.unpack("<I", raw[:4])[0]
    magic_be = struct.unpack(">I", raw[:4])[0]
    link_names = {1: "Ethernet", 101: "Raw IP", 113: "Linux cooked SLL", 276: "Linux cooked SLL2"}

    if magic_le in (0xA1B2C3D4, 0xA1B23C4D) or magic_be in (0xA1B2C3D4, 0xA1B23C4D):
        endian = "<" if magic_le in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        nano = (magic_le == 0xA1B23C4D) or (magic_be == 0xA1B23C4D)
        _magic, _maj, _min, _tz, _sig, _snap, linktype = struct.unpack(f"{endian}IHHiIII", raw[:24])
        records: list[tuple[float, bytes]] = []
        offset = 24
        while offset + 16 <= len(raw):
            ts_sec, ts_sub, incl_len, _orig_len = struct.unpack(f"{endian}IIII", raw[offset : offset + 16])
            offset += 16
            if offset + incl_len > len(raw):
                break
            ts = ts_sec + (ts_sub / (1e9 if nano else 1e6))
            records.append((ts, raw[offset : offset + incl_len]))
            offset += incl_len
        return f"{link_names.get(linktype, f'LinkType {linktype}')} ({linktype})", records

    # Minimal PCAPNG support (Section Header Block 0x0A0D0D0A)
    if magic_le == 0x0A0D0D0A:
        records = []
        offset = 0
        linktype = 1
        while offset + 12 <= len(raw):
            btype, blen = struct.unpack("<II", raw[offset : offset + 8])
            if blen < 12 or offset + blen > len(raw):
                break
            body = raw[offset + 8 : offset + blen - 4]
            if btype == 0x00000001 and len(body) >= 2:  # IDB
                linktype = struct.unpack("<H", body[:2])[0]
            elif btype == 0x00000006 and len(body) >= 20:  # EPB
                _iid, ts_hi, ts_lo, cap_len, _orig_len = struct.unpack("<IIIII", body[:20])
                ts = ((ts_hi << 32) | ts_lo) / 1e6
                records.append((ts, body[20 : 20 + cap_len]))
            offset += blen
        return f"{link_names.get(linktype, f'LinkType {linktype}')} ({linktype})", records

    return "Unknown", []


def _analyze_python_fallback(filepath: Path, progress: ProgressCallback) -> AnalysisResult:
    """Pure-Python PCAP analysis fallback when tshark is not installed."""
    res = AnalysisResult(filepath=filepath, file_size=filepath.stat().st_size, analyzer_backend="python")

    progress("[1/10] Reading file info (Python fallback)...")
    encap_str, records = _iter_pcap_records(filepath)
    res.encapsulation = encap_str.split(" (")[0]
    m_lt = re.search(r"\((\d+)\)", encap_str)
    linktype = int(m_lt.group(1)) if m_lt else 1
    res.total_packets = len(records)

    if records:
        first_ts = records[0][0]
        last_ts = records[-1][0]
        res.duration_sec = max(0.0, last_ts - first_ts)
        res.capture_start = datetime.fromtimestamp(first_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")

    progress("[2/10] Analyzing endpoints...")
    progress("[3/10] Analyzing conversations...")
    progress("[4/10] Analyzing protocol hierarchy...")

    conv_map: dict[tuple[str, str], ConversationStat] = {}
    proto_pkts: Counter[str] = Counter()
    proto_bytes: Counter[str] = Counter()

    for ts, frame in records:
        plen = len(frame)
        res.total_bytes += plen
        proto_pkts["eth"] += 1
        proto_bytes["eth"] += plen

        # Strip L2 header
        if linktype == 1:  # Ethernet
            if len(frame) < 14:
                continue
            ethertype = struct.unpack("!H", frame[12:14])[0]
            l3 = frame[14:]
        elif linktype == 113:  # Linux SLL
            if len(frame) < 16:
                continue
            ethertype = struct.unpack("!H", frame[14:16])[0]
            l3 = frame[16:]
        elif linktype == 276:  # Linux SLL2
            if len(frame) < 20:
                continue
            ethertype = struct.unpack("!H", frame[0:2])[0]
            l3 = frame[20:]
        elif linktype == 101:  # Raw IP
            if not frame:
                continue
            ver = frame[0] >> 4
            ethertype = 0x0800 if ver == 4 else (0x86DD if ver == 6 else 0)
            l3 = frame
        else:
            continue

        src_ip = dst_ip = ""
        ip_proto = 0
        l4 = b""

        if ethertype == 0x0800 and len(l3) >= 20:
            ihl = (l3[0] & 0x0F) * 4
            if len(l3) < ihl:
                continue
            ip_proto = l3[9]
            src_ip = socket.inet_ntoa(l3[12:16])
            dst_ip = socket.inet_ntoa(l3[16:20])
            l4 = l3[ihl:]
            proto_pkts["ip"] += 1
            proto_bytes["ip"] += plen
        elif ethertype == 0x86DD and len(l3) >= 40:
            ip_proto = l3[6]
            src_ip = socket.inet_ntop(socket.AF_INET6, l3[8:24])
            dst_ip = socket.inet_ntop(socket.AF_INET6, l3[24:40])
            l4 = l3[40:]
            proto_pkts["ipv6"] += 1
            proto_bytes["ipv6"] += plen
        else:
            continue

        # Update endpoints
        ep_src = res.endpoints.setdefault(src_ip, EndpointStat(ip=src_ip))
        ep_src.tx_pkts += 1
        ep_src.tx_bytes += plen
        ep_dst = res.endpoints.setdefault(dst_ip, EndpointStat(ip=dst_ip))
        ep_dst.rx_pkts += 1
        ep_dst.rx_bytes += plen

        # Normalize conversation direction: prefer private IP as source
        if is_private_ip(src_ip) and not is_private_ip(dst_ip):
            key = (src_ip, dst_ip)
            outbound = True
        elif is_private_ip(dst_ip) and not is_private_ip(src_ip):
            key = (dst_ip, src_ip)
            outbound = False
        else:
            key = (min(src_ip, dst_ip), max(src_ip, dst_ip))
            outbound = src_ip <= dst_ip

        conv = conv_map.setdefault(key, ConversationStat(src=key[0], dst=key[1]))
        if outbound:
            conv.tx_pkts += 1
            conv.tx_bytes += plen
        else:
            conv.rx_pkts += 1
            conv.rx_bytes += plen
        if conv.first_ts is None or ts < conv.first_ts:
            conv.first_ts = ts
        if conv.last_ts is None or ts > conv.last_ts:
            conv.last_ts = ts

        # L4 parsing
        if ip_proto == 6 and len(l4) >= 20:  # TCP
            sport, dport = struct.unpack("!HH", l4[:4])
            data_off = ((l4[12] >> 4) & 0x0F) * 4
            app_data = l4[data_off:] if len(l4) >= data_off else b""
            proto_pkts["TCP"] += 1
            proto_bytes["TCP"] += plen
            res.tcp_dst_ports[dport] += 1

            if app_data:
                sni = _extract_tls_sni(app_data)
                if sni:
                    res.tls_sni.add(sni)
                if app_data[0] in (0x14, 0x15, 0x16, 0x17) and len(app_data) > 2 and app_data[1] == 0x03:
                    proto_pkts["TLS"] += 1
                    proto_bytes["TLS"] += plen
                elif app_data.startswith((b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"HTTP/")):
                    proto_pkts["HTTP"] += 1
                    proto_bytes["HTTP"] += plen
                    res.http_packets += 1

        elif ip_proto == 17 and len(l4) >= 8:  # UDP
            sport, dport = struct.unpack("!HH", l4[:4])
            app_data = l4[8:]
            proto_pkts["UDP"] += 1
            proto_bytes["UDP"] += plen
            res.udp_dst_ports[dport] += 1

            if (dport == 53 or sport == 53) and len(app_data) >= 12:
                proto_pkts["DNS"] += 1
                proto_bytes["DNS"] += plen
                qdcount = struct.unpack("!H", app_data[4:6])[0]
                if qdcount > 0:
                    qname = _parse_dns_name(app_data, 12)
                    if qname and "." in qname:
                        res.dns_queries.add(qname)
            elif dport == 443 or sport == 443:
                proto_pkts["QUIC"] += 1
                proto_bytes["QUIC"] += plen
        elif ip_proto in (1, 58):
            proto_pkts["ICMP"] += 1
            proto_bytes["ICMP"] += plen

    progress("[5/10] Extracting DNS queries...")
    progress("[6/10] Extracting TLS SNI...")
    progress("[7/10] Extracting QUIC SNI...")
    progress("[8/10] Analyzing port usage...")

    res.conversations = sorted(conv_map.values(), key=lambda c: c.total_bytes, reverse=True)

    for proto in ("TCP", "TLS", "UDP", "QUIC", "DNS", "HTTP", "ICMP"):
        if proto_pkts[proto] > 0:
            res.protocol_counts[proto] = (proto_pkts[proto], proto_bytes[proto])

    lines = [
        "===================================================================",
        "Protocol Hierarchy Statistics (Python fallback)",
        "Filter:",
        "",
        f"eth                                      frames:{proto_pkts['eth']} bytes:{proto_bytes['eth']}",
    ]
    for p in ("ip", "ipv6", "TCP", "TLS", "HTTP", "UDP", "QUIC", "DNS", "ICMP"):
        if proto_pkts[p] > 0:
            indent = "  " if p in ("ip", "ipv6") else ("    " if p in ("TCP", "UDP", "ICMP") else "      ")
            lines.append(f"{indent}{p.lower():<38} frames:{proto_pkts[p]} bytes:{proto_bytes[p]}")
    lines.append("===================================================================")
    res.protocol_hierarchy = "\n".join(lines)

    progress("[9/10] Computing file hashes...")
    res.sha256, res.sha1 = compute_hashes(filepath)
    progress("[10/10] Running security analysis...")
    return res


# ---------------------------------------------------------------------------
# tshark-backed analyzer (preferred when tshark is installed)
# ---------------------------------------------------------------------------


def _run_tool(cmd: list[str], timeout: int = 120) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    return res.stdout


def _analyze_with_tshark(filepath: Path, progress: ProgressCallback) -> AnalysisResult:
    res = AnalysisResult(filepath=filepath, file_size=filepath.stat().st_size, analyzer_backend="tshark")
    tshark = shutil.which("tshark") or "tshark"
    capinfos = shutil.which("capinfos")

    # 1. File info
    progress("[1/10] Reading file info...")
    if capinfos:
        ci = _run_tool([capinfos, "-M", str(filepath)], timeout=30)
        m_enc = re.search(r"File encapsulation:\s*(.+)", ci)
        if m_enc:
            res.encapsulation = m_enc.group(1).strip()
        m_pkts = re.search(r"Number of packets:\s*(\d+)", ci)
        if m_pkts:
            res.total_packets = int(m_pkts.group(1))
        m_dur = re.search(r"Capture duration:\s*([\d.]+)", ci)
        if m_dur:
            res.duration_sec = float(m_dur.group(1))
        m_start = re.search(r"First packet time:\s*(.+)", ci)
        if m_start:
            res.capture_start = m_start.group(1).strip()
        m_data = re.search(r"Data size:\s*(\d+)\s*bytes", ci)
        if m_data:
            res.total_bytes = int(m_data.group(1))

    # 2. Endpoints (IPv4)
    progress("[2/10] Analyzing endpoints...")
    ep_out = _run_tool([tshark, "-r", str(filepath), "-q", "-z", "endpoints,ip"])
    for line in ep_out.splitlines():
        m = re.match(
            r"^\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$",
            line.replace(",", ""),
        )
        if m:
            ip = m.group(1)
            tx_pkts, tx_bytes, rx_pkts, rx_bytes = int(m.group(4)), int(m.group(5)), int(m.group(6)), int(m.group(7))
            res.endpoints[ip] = EndpointStat(ip=ip, tx_pkts=tx_pkts, tx_bytes=tx_bytes, rx_pkts=rx_pkts, rx_bytes=rx_bytes)

    # 3. Conversations (IPv4)
    progress("[3/10] Analyzing conversations...")
    conv_out = _run_tool([tshark, "-r", str(filepath), "-q", "-z", "conv,ip"])
    convs: list[ConversationStat] = []
    for line in conv_out.splitlines():
        # Format: A <-> B  <-Frames <-Bytes  ->Frames ->Bytes  TotalFrames TotalBytes  RelStart Duration
        m = re.match(
            r"^\s*(\d+\.\d+\.\d+\.\d+)\s+<->\s+(\d+\.\d+\.\d+\.\d+)\s+"
            r"(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+([\d.]+)\s+([\d.]+)",
            line.replace(",", ""),
        )
        if m:
            a, b = m.group(1), m.group(2)
            b_to_a_pkts, b_to_a_bytes = int(m.group(3)), int(m.group(4))
            a_to_b_pkts, a_to_b_bytes = int(m.group(5)), int(m.group(6))
            rel_start, dur = float(m.group(9)), float(m.group(10))
            if is_private_ip(b) and not is_private_ip(a):
                convs.append(
                    ConversationStat(
                        src=b,
                        dst=a,
                        tx_pkts=b_to_a_pkts,
                        tx_bytes=b_to_a_bytes,
                        rx_pkts=a_to_b_pkts,
                        rx_bytes=a_to_b_bytes,
                        first_ts=rel_start,
                        last_ts=rel_start + dur,
                    )
                )
            else:
                convs.append(
                    ConversationStat(
                        src=a,
                        dst=b,
                        tx_pkts=a_to_b_pkts,
                        tx_bytes=a_to_b_bytes,
                        rx_pkts=b_to_a_pkts,
                        rx_bytes=b_to_a_bytes,
                        first_ts=rel_start,
                        last_ts=rel_start + dur,
                    )
                )
    res.conversations = sorted(convs, key=lambda c: c.total_bytes, reverse=True)

    # 4. Protocol hierarchy
    progress("[4/10] Analyzing protocol hierarchy...")
    phs_out = _run_tool([tshark, "-r", str(filepath), "-q", "-z", "io,phs"])
    res.protocol_hierarchy = phs_out.strip()
    proto_map = {"tcp": "TCP", "tls": "TLS", "udp": "UDP", "quic": "QUIC", "dns": "DNS", "http": "HTTP", "icmp": "ICMP"}
    proto_totals: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for line in phs_out.splitlines():
        m = re.match(r"^\s*([a-z0-9_.-]+)\s+frames:(\d+)\s+bytes:(\d+)", line)
        if m:
            pname, pkts, nbytes = m.group(1), int(m.group(2)), int(m.group(3))
            if pname == "eth" and res.total_packets == 0:
                res.total_packets = pkts
            if pname == "eth" and res.total_bytes == 0:
                res.total_bytes = nbytes
            if pname in proto_map:
                label = proto_map[pname]
                proto_totals[label][0] += pkts
                proto_totals[label][1] += nbytes
                if pname == "http":
                    res.http_packets += pkts
    for label, (pkts, nbytes) in proto_totals.items():
        res.protocol_counts[label] = (pkts, nbytes)

    # 5. DNS queries
    progress("[5/10] Extracting DNS queries...")
    dns_out = _run_tool([tshark, "-r", str(filepath), "-Y", "dns.qry.name", "-T", "fields", "-e", "dns.qry.name"])
    for line in dns_out.splitlines():
        for dom in line.split(","):
            dom = dom.strip().lower()
            if dom:
                res.dns_queries.add(dom)

    # 6. TLS SNI
    progress("[6/10] Extracting TLS SNI...")
    tls_out = _run_tool(
        [
            tshark,
            "-r",
            str(filepath),
            "-Y",
            "tls.handshake.extensions_server_name",
            "-T",
            "fields",
            "-e",
            "tls.handshake.extensions_server_name",
        ]
    )
    for line in tls_out.splitlines():
        for host in line.split(","):
            host = host.strip().lower()
            if host:
                res.tls_sni.add(host)

    # 7. QUIC SNI
    progress("[7/10] Extracting QUIC SNI...")
    quic_out = _run_tool(
        [
            tshark,
            "-r",
            str(filepath),
            "-Y",
            "quic && tls.handshake.extensions_server_name",
            "-T",
            "fields",
            "-e",
            "tls.handshake.extensions_server_name",
        ]
    )
    for line in quic_out.splitlines():
        for host in line.split(","):
            host = host.strip().lower()
            if host:
                res.quic_sni.add(host)

    # 8. Port usage
    progress("[8/10] Analyzing port usage...")
    tcp_ports = _run_tool([tshark, "-r", str(filepath), "-Y", "tcp", "-T", "fields", "-e", "tcp.dstport"])
    for line in tcp_ports.splitlines():
        if line.strip().isdigit():
            res.tcp_dst_ports[int(line.strip())] += 1

    udp_ports = _run_tool([tshark, "-r", str(filepath), "-Y", "udp", "-T", "fields", "-e", "udp.dstport"])
    for line in udp_ports.splitlines():
        if line.strip().isdigit():
            res.udp_dst_ports[int(line.strip())] += 1

    # 9. Hashes
    progress("[9/10] Computing file hashes...")
    res.sha256, res.sha1 = compute_hashes(filepath)

    # 10. Security analysis (performed during markdown render)
    progress("[10/10] Running security analysis...")
    return res


def _evaluate_security_flags(
    res: AnalysisResult,
    direction_key: str,
    primary_ep: EndpointStat | None,
    external_eps: list[EndpointStat],
) -> list[tuple[str, str, str]]:
    """Return list of (severity, title, detail) security findings."""
    findings: list[tuple[str, str, str]] = []

    # 1. Cleartext HTTP
    if res.http_packets > 0 or res.tcp_dst_ports.get(80, 0) > 0:
        count = max(res.http_packets, res.tcp_dst_ports.get(80, 0))
        findings.append(
            (
                "HIGH",
                "Unencrypted HTTP traffic detected",
                f"{count:,} packet(s) observed over cleartext HTTP (port 80). Sensitive data or tokens may be exposed.",
            )
        )

    # 2. Suspicious ports
    all_ports = set(res.tcp_dst_ports.keys()) | set(res.udp_dst_ports.keys())
    hit_suspicious = sorted(p for p in all_ports if p in SUSPICIOUS_PORTS)
    if hit_suspicious:
        desc = ", ".join(f"port {p} ({SUSPICIOUS_PORTS[p]})" for p in hit_suspicious)
        findings.append(
            (
                "HIGH",
                "Traffic on potentially suspicious port(s)",
                f"Observed packets targeting: {desc}.",
            )
        )

    # 3. Possible DNS tunneling (long domain names > 52 chars)
    long_domains = sorted(d for d in res.dns_queries if len(d) > 52)
    if long_domains:
        examples = ", ".join(f"`{d}`" for d in long_domains[:3])
        findings.append(
            (
                "MEDIUM",
                "Possible DNS tunneling — unusually long domain names",
                f"{len(long_domains)} domain(s) > 52 chars. Examples: {examples}",
            )
        )

    # 4. High upload ratio on egress
    if direction_key == "egress" and primary_ep is not None and primary_ep.total_bytes > 100_000:
        upload_ratio = primary_ep.tx_bytes / max(1, primary_ep.total_bytes)
        if upload_ratio >= 0.80:
            pct = round(upload_ratio * 100)
            findings.append(
                (
                    "MEDIUM",
                    f"High upload ratio on egress — {pct}% outbound",
                    (
                        f"TX: {format_bytes(primary_ep.tx_bytes)}, RX: {format_bytes(primary_ep.rx_bytes)}. "
                        "Upload-heavy traffic may indicate data exfiltration, telemetry bursts, or a misconfigured app."
                    ),
                )
            )

    # 5. High traffic concentration to a single external IP
    total_ext_bytes = sum(ep.total_bytes for ep in external_eps)
    if external_eps and total_ext_bytes > 50_000:
        top_ext = external_eps[0]
        share = top_ext.total_bytes / total_ext_bytes
        if share >= 0.60:
            pct = round(share * 100)
            findings.append(
                (
                    "INFO",
                    "High traffic concentration to single IP",
                    f"`{top_ext.ip}` accounts for {pct}% of all external traffic ({format_bytes(top_ext.total_bytes)}).",
                )
            )

    # 6. Elevated number of unique external IPs
    if len(external_eps) >= 20:
        findings.append(
            (
                "INFO",
                f"Elevated number of unique external IPs — {len(external_eps)}",
                "Higher than typical for a single short test session; review Top External IPs and DNS Queries below.",
            )
        )

    return findings


def render_markdown(res: AnalysisResult, ap_iface: str = "wlan0", ifb_iface: str = "ifb0") -> str:
    """Render an AnalysisResult into a structured Markdown report."""
    direction_key, title_suffix, iface_label, description = detect_direction(res.filepath, ap_iface=ap_iface, ifb_iface=ifb_iface)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    local_eps = sorted((ep for ep in res.endpoints.values() if is_private_ip(ep.ip)), key=lambda e: e.total_bytes, reverse=True)
    external_eps = sorted(
        (ep for ep in res.endpoints.values() if not is_private_ip(ep.ip)), key=lambda e: e.total_bytes, reverse=True
    )
    primary_ep = local_eps[0] if local_eps else None
    avg_rate = int(round(res.total_packets / res.duration_sec)) if res.duration_sec > 0 else res.total_packets

    findings = _evaluate_security_flags(res, direction_key, primary_ep, external_eps)
    high_n = sum(1 for sev, _, _ in findings if sev == "HIGH")
    med_n = sum(1 for sev, _, _ in findings if sev == "MEDIUM")
    info_n = sum(1 for sev, _, _ in findings if sev == "INFO")

    lines: list[str] = [
        f"# Network Traffic Analysis — {title_suffix}",
        "",
        f"*{description}*",
        "",
        f"**Generated:** {now_str}  ",
        f"**Source file:** `{res.filepath.name}` ({format_bytes(res.file_size)})  ",
        f"**Capture interface:** `{iface_label}`  ",
        f"**Capture duration:** {res.duration_sec:.2f} seconds  ",
        f"**Total packets:** {res.total_packets:,}  ",
        f"**Capture start:** {res.capture_start}",
        "",
        "---",
        "",
        "## Traffic Overview",
        "",
        "*High-level stats for the entire capture: how much data moved, how long it lasted, and which local device was involved.*",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total Packets | {res.total_packets:,} |",
        f"| Total Data | {format_bytes(res.total_bytes)} |",
        f"| Duration | {res.duration_sec:.2f} sec |",
        f"| Avg Packet Rate | {avg_rate:,} packets/sec |",
        f"| Local IP(s) | {', '.join(ep.ip for ep in local_eps) if local_eps else 'None detected'} |",
        "",
    ]

    if primary_ep is not None:
        lines.extend(
            [
                f"**Primary endpoint:** `{primary_ep.ip}`",
                "",
                f"- TX: {primary_ep.tx_pkts:,} packets / {format_bytes(primary_ep.tx_bytes)}",
                f"- RX: {primary_ep.rx_pkts:,} packets / {format_bytes(primary_ep.rx_bytes)}",
                "",
            ]
        )

    # Security Flags
    lines.extend(
        [
            "---",
            "",
            "## Security Flags",
            "",
            "*Automated checks for suspicious or anomalous patterns — unencrypted traffic, known attacker ports, DNS anomalies, and unusual data flows. Not a full security audit; treat findings as starting points for investigation.*",
            "",
            f"**{len(findings)} finding(s): {high_n} HIGH · {med_n} MEDIUM · {info_n} INFO**",
            "",
        ]
    )
    if not findings:
        lines.append("No anomalous or suspicious traffic patterns flagged in this capture.")
        lines.append("")
    else:
        for sev, title, detail in findings:
            lines.append(f"### [{sev}] {title}")
            lines.append("")
            lines.append(detail)
            lines.append("")

    # Protocol Distribution
    lines.extend(
        [
            "---",
            "",
            "## Protocol Distribution",
            "",
            "*Breakdown of traffic by protocol type. Shows what kinds of connections were active — encrypted (TLS/QUIC), unencrypted (HTTP), DNS lookups, etc. — and how much of the total traffic each one represents.*",
            "",
        ]
    )
    if res.protocol_counts:
        lines.append("| Protocol | Packets | Bytes | % of Traffic |")
        lines.append("| --- | --- | --- | --- |")
        denom = max(1, res.total_bytes)
        for proto, (pkts, nbytes) in sorted(res.protocol_counts.items(), key=lambda kv: kv[1][1], reverse=True):
            pct = min(100.0, (nbytes / denom) * 100.0)
            lines.append(f"| {proto} | {pkts:,} | {format_bytes(nbytes)} | {pct:.1f}% |")
        lines.append("")
    else:
        lines.append("No protocol statistics available.")
        lines.append("")

    # Top 15 Conversations
    lines.extend(
        [
            "---",
            "",
            "## Top 15 Conversations (by volume)",
            "",
            "*Each row is a unique pair of IP addresses that exchanged traffic, ranked by total data transferred.*",
            "",
        ]
    )
    if res.conversations:
        lines.append("| Source | Destination | -> To Internet Pkts | -> To Internet Data | <- From Internet Pkts | <- From Internet Data | Total | Duration |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for conv in res.conversations[:15]:
            lines.append(
                f"| `{conv.src}` | `{conv.dst}` | {conv.tx_pkts:,} | {format_bytes(conv.tx_bytes)} | "
                f"{conv.rx_pkts:,} | {format_bytes(conv.rx_bytes)} | {format_bytes(conv.total_bytes)} | {conv.duration:.2f}s |"
            )
        lines.append("")
    else:
        lines.append("No IP conversations detected in this capture.")
        lines.append("")

    # Top External IPs
    lines.extend(
        [
            "---",
            "",
            "## Top External IPs (by volume)",
            "",
            "*All public IP addresses the device communicated with, ranked by total data. Use `whois` or ipinfo.io to look up who owns any unfamiliar IP.*",
            "",
        ]
    )
    if external_eps:
        lines.append("| IP Address | Packets | Data | TX Pkts | TX Data | RX Pkts | RX Data |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for ep in external_eps[:25]:
            lines.append(
                f"| `{ep.ip}` | {ep.total_pkts:,} | {format_bytes(ep.total_bytes)} | "
                f"{ep.tx_pkts:,} | {format_bytes(ep.tx_bytes)} | {ep.rx_pkts:,} | {format_bytes(ep.rx_bytes)} |"
            )
        lines.append("")
        lines.append(f"**Unique external IPs:** {len(external_eps)}")
        lines.append("")
    else:
        lines.append("No external public IPs detected in this capture.")
        lines.append("")

    # DNS Queries
    lines.extend(
        [
            "---",
            "",
            "## DNS Queries",
            "",
            "*Every domain name looked up during this capture. DNS reveals every service the device tried to reach, even when the connection itself was encrypted.*",
            "",
        ]
    )
    if res.dns_queries:
        lines.append(f"**{len(res.dns_queries)} unique domains queried:**")
        lines.append("")
        lines.append("| Domain |")
        lines.append("| --- |")
        for dom in sorted(res.dns_queries):
            lines.append(f"| `{dom}` |")
        lines.append("")
    else:
        lines.append("No DNS queries found in this capture.")
        lines.append("")

    # TLS / QUIC Hostnames (SNI)
    lines.extend(
        [
            "---",
            "",
            "## TLS / QUIC Hostnames (SNI)",
            "",
            "*Hostnames extracted from encrypted TLS and QUIC handshakes via Server Name Indication (SNI). This confirms actual connections, not just DNS lookups.*",
            "",
        ]
    )
    sni_hosts = sorted(res.tls_sni | res.quic_sni)
    if sni_hosts:
        lines.append(f"**{len(sni_hosts)} unique hostnames observed in TLS/QUIC handshakes:**")
        lines.append("")
        lines.append("| Hostname | Protocol |")
        lines.append("| --- | --- |")
        for host in sni_hosts:
            in_tls = host in res.tls_sni
            in_quic = host in res.quic_sni
            proto = "TLS/QUIC" if (in_tls and in_quic) else ("QUIC" if in_quic else "TLS")
            lines.append(f"| `{host}` | {proto} |")
        lines.append("")
    else:
        lines.append("No TLS/QUIC SNI data found.")
        lines.append("")

    # Port Usage
    lines.extend(
        [
            "---",
            "",
            "## Port Usage",
            "",
            "*The destination ports that received the most traffic. Ports identify what service a connection is going to — port 443 is HTTPS, port 53 is DNS, port 80 is plain HTTP, etc.*",
            "",
            "### Top TCP Destination Ports",
            "",
        ]
    )
    if res.tcp_dst_ports:
        lines.append("```text")
        for port, count in res.tcp_dst_ports.most_common(15):
            note = f" {WELL_KNOWN_PORTS[port]}" if port in WELL_KNOWN_PORTS else ""
            lines.append(f"{count:>6} port {port}{note}")
        lines.append("```")
        lines.append("")
    else:
        lines.append("No TCP traffic observed.")
        lines.append("")

    lines.append("### Top UDP Destination Ports")
    lines.append("")
    if res.udp_dst_ports:
        lines.append("```text")
        for port, count in res.udp_dst_ports.most_common(15):
            note = f" {WELL_KNOWN_PORTS[port]}" if port in WELL_KNOWN_PORTS else ""
            lines.append(f"{count:>6} port {port}{note}")
        lines.append("```")
        lines.append("")
    else:
        lines.append("No UDP traffic observed.")
        lines.append("")

    # Full Protocol Hierarchy
    lines.extend(
        [
            "---",
            "",
            "## Full Protocol Hierarchy",
            "",
            "*Raw protocol tree showing every protocol layer detected in the capture with exact packet and byte counts.*",
            "",
            "```text",
            res.protocol_hierarchy or "(no protocol hierarchy data)",
            "```",
            "",
            "---",
            "",
            "## Capture File Details",
            "",
            "*Metadata about the pcap file itself — timestamp, size, encapsulation type, and cryptographic hashes to verify file integrity.*",
            "",
            "| Field | Value |",
            "| --- | --- |",
            f"| Filename | `{res.filepath.name}` |",
            f"| File size | {format_bytes(res.file_size)} |",
            f"| Encapsulation | {res.encapsulation} |",
            f"| Capture start | {res.capture_start} |",
            f"| Duration | {res.duration_sec:.2f} seconds |",
            f"| Total packets | {res.total_packets:,} |",
            f"| SHA-256 | `{res.sha256}` |",
            f"| SHA-1 | `{res.sha1}` |",
            "",
        ]
    )

    return "\n".join(lines)


def build_summary_filename(pcap_path: Path) -> Path:
    """Create summary filename matching video convention: <prefix>_networksummary_YYYYMMDD_HHMMSS.md."""
    stem = pcap_path.stem
    parts = stem.split("_")
    direction = parts[0] if parts and parts[0].lower() in {"ingress", "egress", "combined"} else "capture"
    label = ""
    if len(parts) >= 4 and parts[1].isdigit() and parts[2].isdigit():
        label = "_".join(parts[3:])
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    prefix = f"{direction}_{label}" if label else direction
    return pcap_path.parent / f"{prefix}_networksummary_{ts}.md"


def analyze_pcap_to_markdown(
    pcap_path: str | Path,
    output_path: str | Path | None = None,
    ap_iface: str = "wlan0",
    ifb_iface: str = "ifb0",
    progress: ProgressCallback | None = None,
) -> Path:
    """Analyze a PCAP file and write a Markdown summary report. Returns output Path."""
    src = Path(pcap_path).resolve()
    if not src.exists():
        raise FileNotFoundError(f"PCAP file not found: {src}")

    out = Path(output_path).resolve() if output_path else build_summary_filename(src)
    cb = progress or (lambda msg: print(msg, flush=True))

    cb(f"Analyzing: {src}")
    cb(f"Output:    {out}")

    if shutil.which("tshark"):
        result = _analyze_with_tshark(src, cb)
    else:
        result = _analyze_python_fallback(src, cb)

    md = render_markdown(result, ap_iface=ap_iface, ifb_iface=ifb_iface)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md, encoding="utf-8")
    cb(f"Done. Summary saved to: {out}")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze a .pcap file and generate a Markdown summary report.")
    parser.add_argument("pcap", help="Path to the .pcap or .pcapng file")
    parser.add_argument("-o", "--output", help="Optional output .md file path")
    parser.add_argument("--ap-iface", default="wlan0", help="AP interface name for report metadata")
    parser.add_argument("--ifb-iface", default="ifb0", help="IFB interface name for report metadata")
    args = parser.parse_args(argv)

    try:
        analyze_pcap_to_markdown(args.pcap, output_path=args.output, ap_iface=args.ap_iface, ifb_iface=args.ifb_iface)
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
