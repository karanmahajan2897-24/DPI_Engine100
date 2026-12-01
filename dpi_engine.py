#!/usr/bin/env python3
"""
DPI Engine - Deep Packet Inspection System (Python, hardened build)
Version 1.1.0

Changes from 1.0.0 (see CHANGELOG.md for full detail):
  - Flows are now tracked with a CANONICAL five-tuple, so both directions of
    a TCP/UDP conversation land in the same flow. (1.0.0 tracked each
    direction as a separate flow, which meant blocking rules only ever
    caught one leg of a connection.)
  - TLS Client Hello / SNI extraction now reassembles the handshake across
    multiple TCP segments, bounded by a max buffer size, instead of assuming
    the whole ClientHello arrives in one packet.
  - IP/TCP/UDP checksums are validated as a DIAGNOSTIC (reported, not used
    to drop packets) — see the note in verify_checksums() for why real
    captures often have "invalid" checksums that are actually fine.
  - Single and double 802.1Q/QinQ VLAN tags are now skipped correctly.
  - Per-packet processing is wrapped so one malformed packet can't crash a
    whole run; behavior on error is configurable (--fail-open / --fail-closed).
  - Known limitations that remain (see README "Known Limitations"): no
    IPv6, no out-of-order TCP segment handling (reassembly assumes in-order
    arrival), Python is intentionally single-threaded (GIL) — use the C++
    build's --threads flag for real parallelism.
"""

import sys
import struct
import argparse
from dataclasses import dataclass, field
from typing import Optional, Dict, Tuple, List

VERSION = "1.1.0"

# ============================================================
# AppType & classification
# ============================================================

class AppType:
    UNKNOWN = "Unknown"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    GOOGLE = "Google"
    YOUTUBE = "YouTube"
    FACEBOOK = "Facebook"
    TIKTOK = "TikTok"
    TWITTER = "Twitter"
    INSTAGRAM = "Instagram"
    NETFLIX = "Netflix"
    AMAZON = "Amazon"
    GITHUB = "GitHub"


_SNI_APP_PATTERNS = [
    ("youtube", AppType.YOUTUBE),
    ("ytimg", AppType.YOUTUBE),
    ("facebook", AppType.FACEBOOK),
    ("fbcdn", AppType.FACEBOOK),
    ("tiktok", AppType.TIKTOK),
    ("twitter", AppType.TWITTER),
    ("instagram", AppType.INSTAGRAM),
    ("netflix", AppType.NETFLIX),
    ("amazon", AppType.AMAZON),
    ("github", AppType.GITHUB),
    ("google", AppType.GOOGLE),
]


def sni_to_app_type(sni: str) -> str:
    """Map a hostname (SNI or HTTP Host) to a known AppType by substring match."""
    lowered = sni.lower()
    # "x.com" is short enough that naive substring matching produces false
    # positives (e.g. "netflix.com" contains "x.com"). Require it to be the
    # domain itself or a proper subdomain instead of a loose substring.
    if lowered == "x.com" or lowered.endswith(".x.com"):
        return AppType.TWITTER
    for pattern, app in _SNI_APP_PATTERNS:
        if pattern in lowered:
            return app
    return AppType.UNKNOWN


# ============================================================
# Data structures
# ============================================================

def _ip_to_int(ip: str) -> int:
    a, b, c, d = (int(x) for x in ip.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


@dataclass(frozen=True)
class FiveTuple:
    ip_a: str
    ip_b: str
    port_a: int
    port_b: int
    protocol: int  # 6 = TCP, 17 = UDP


def canonical_five_tuple(src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: int) -> FiveTuple:
    """
    Build a direction-independent flow key. Without this, packet A->B and the
    reply B->A land in two different "flows", and a block rule matched on one
    direction never affects the other. Both endpoints are ordered by
    (ip_as_int, port) so the same conversation always produces the same key
    regardless of which direction we saw a packet for first.
    """
    left = (_ip_to_int(src_ip), src_port)
    right = (_ip_to_int(dst_ip), dst_port)
    if left <= right:
        return FiveTuple(src_ip, dst_ip, src_port, dst_port, protocol)
    return FiveTuple(dst_ip, src_ip, dst_port, src_port, protocol)


@dataclass
class Flow:
    tuple: FiveTuple
    sni: Optional[str] = None
    app_type: str = AppType.UNKNOWN
    blocked: bool = False
    packet_count: int = 0
    reassembly_abandoned: bool = False


@dataclass
class ParsedPacket:
    ethertype: int = 0
    vlan_tags: int = 0
    src_ip: str = ""
    dest_ip: str = ""
    protocol: int = 0
    ttl: int = 0
    src_port: int = 0
    dest_port: int = 0
    has_tcp: bool = False
    has_udp: bool = False
    payload_offset: int = 0
    payload_length: int = 0
    ip_checksum_valid: Optional[bool] = None
    l4_checksum_valid: Optional[bool] = None


# ============================================================
# PCAP reader / writer
# ============================================================

PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1


class PcapReader:
    def __init__(self):
        self._file = None
        self._endian = "<"

    def open(self, filename: str) -> bool:
        self._file = open(filename, "rb")
        header = self._file.read(24)
        if len(header) < 24:
            raise ValueError("Invalid PCAP file: global header too short")
        magic = struct.unpack("<I", header[0:4])[0]
        if magic == PCAP_MAGIC_LE:
            self._endian = "<"
        elif magic == PCAP_MAGIC_BE:
            self._endian = ">"
        else:
            raise ValueError(f"Invalid PCAP magic number: {hex(magic)}")
        return True

    def read_next_packet(self) -> Optional[dict]:
        header = self._file.read(16)
        if len(header) < 16:
            return None
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(self._endian + "IIII", header)
        data = self._file.read(incl_len)
        if len(data) < incl_len:
            return None
        return {"ts_sec": ts_sec, "ts_usec": ts_usec, "incl_len": incl_len, "orig_len": orig_len, "data": data}

    def close(self):
        if self._file:
            self._file.close()


class PcapWriter:
    def __init__(self):
        self._file = None

    def open(self, filename: str, snaplen: int = 65535, network: int = 1):
        self._file = open(filename, "wb")
        self._file.write(struct.pack("<IHHiIII", PCAP_MAGIC_LE, 2, 4, 0, 0, snaplen, network))

    def write_packet(self, ts_sec: int, ts_usec: int, data: bytes, orig_len: Optional[int] = None):
        if orig_len is None:
            orig_len = len(data)
        self._file.write(struct.pack("<IIII", ts_sec, ts_usec, len(data), orig_len))
        self._file.write(data)

    def close(self):
        if self._file:
            self._file.close()


# ============================================================
# Checksum validation (diagnostic only — see note below)
# ============================================================

def checksum16(data: bytes) -> int:
    """RFC 1071 Internet checksum. Returns 0xFFFF if `data` already contains
    a valid checksum field (the standard "sum it all, including the
    checksum field itself" verification trick)."""
    if len(data) % 2:
        data = data + b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total & 0xFFFF


def verify_ip_checksum(ip_header: bytes) -> bool:
    return checksum16(ip_header) == 0xFFFF


def verify_l4_checksum(src_ip: str, dst_ip: str, protocol: int, segment: bytes) -> Optional[bool]:
    """
    Verifies TCP/UDP checksums via the IPv4 pseudo-header.

    IMPORTANT REAL-WORLD CAVEAT: on captures taken on the SENDING host (very
    common when testing locally), the NIC or kernel often performs checksum
    offload — the packet is handed to libpcap BEFORE the real checksum is
    computed by hardware, so the captured bytes show 0x0000 or a bogus value
    even though the packet that actually goes out on the wire is fine. This
    is why this function is used as a DIAGNOSTIC counter in the report
    rather than a reason to drop packets: a naive "drop on bad checksum"
    policy would silently blackhole huge amounts of legitimate local-host
    traffic. If you're inspecting traffic captured from a network TAP/SPAN
    port (not the sending host itself), checksums are far more meaningful.
    """
    if protocol == 17:
        # UDP checksum of 0x0000 means "checksum not used" — valid by definition.
        if len(segment) >= 8 and segment[6] == 0 and segment[7] == 0:
            return None
    pseudo = bytes(int(x) for x in src_ip.split(".")) + bytes(int(x) for x in dst_ip.split("."))
    pseudo += bytes([0, protocol]) + struct.pack(">H", len(segment))
    return checksum16(pseudo + segment) == 0xFFFF


# ============================================================
# Packet parsing (Ethernet incl. VLAN tags, IPv4, TCP/UDP)
# ============================================================

def _read_u16_be(payload: bytes, offset: int) -> int:
    return struct.unpack(">H", payload[offset: offset + 2])[0]


class PacketParser:
    @staticmethod
    def parse(data: bytes, verify_checksums: bool = True) -> Optional[ParsedPacket]:
        if len(data) < 14:
            return None

        parsed = ParsedPacket()

        # ---- Ethernet header, unwinding up to 2 levels of 802.1Q/QinQ VLAN tags ----
        offset = 12
        ethertype = struct.unpack(">H", data[offset:offset + 2])[0]
        offset += 2
        vlan_count = 0
        while ethertype in (0x8100, 0x88A8) and vlan_count < 2 and len(data) >= offset + 4:
            ethertype = struct.unpack(">H", data[offset + 2:offset + 4])[0]
            offset += 4
            vlan_count += 1
        parsed.ethertype = ethertype
        parsed.vlan_tags = vlan_count

        if ethertype != 0x0800:
            return parsed  # only IPv4 handled; see README known limitations for IPv6

        ip_start = offset
        if len(data) < ip_start + 20:
            return parsed

        version_ihl = data[ip_start]
        if (version_ihl >> 4) != 4:
            return parsed
        ihl = (version_ihl & 0x0F) * 4
        if ihl < 20 or len(data) < ip_start + ihl:
            return parsed

        parsed.ttl = data[ip_start + 8]
        parsed.protocol = data[ip_start + 9]
        parsed.src_ip = ".".join(str(b) for b in data[ip_start + 12: ip_start + 16])
        parsed.dest_ip = ".".join(str(b) for b in data[ip_start + 16: ip_start + 20])

        if verify_checksums:
            parsed.ip_checksum_valid = verify_ip_checksum(data[ip_start: ip_start + ihl])

        transport_start = ip_start + ihl
        total_len = struct.unpack(">H", data[ip_start + 2: ip_start + 4])[0]
        ip_payload_end = min(len(data), ip_start + total_len) if total_len >= ihl else len(data)

        if parsed.protocol == 6 and len(data) >= transport_start + 20:
            parsed.has_tcp = True
            parsed.src_port, parsed.dest_port = struct.unpack(">HH", data[transport_start: transport_start + 4])
            data_offset = (data[transport_start + 12] >> 4) * 4
            if data_offset < 20:
                return parsed
            payload_start = transport_start + data_offset
            parsed.payload_offset = payload_start
            parsed.payload_length = max(0, min(len(data), ip_payload_end) - payload_start)
            if verify_checksums and ip_payload_end > transport_start:
                parsed.l4_checksum_valid = verify_l4_checksum(
                    parsed.src_ip, parsed.dest_ip, 6, data[transport_start:ip_payload_end]
                )

        elif parsed.protocol == 17 and len(data) >= transport_start + 8:
            parsed.has_udp = True
            parsed.src_port, parsed.dest_port = struct.unpack(">HH", data[transport_start: transport_start + 4])
            payload_start = transport_start + 8
            parsed.payload_offset = payload_start
            parsed.payload_length = max(0, min(len(data), ip_payload_end) - payload_start)
            if verify_checksums and ip_payload_end > transport_start:
                parsed.l4_checksum_valid = verify_l4_checksum(
                    parsed.src_ip, parsed.dest_ip, 17, data[transport_start:ip_payload_end]
                )

        return parsed


# ============================================================
# SNI / HTTP Host / DNS extraction
# ============================================================

class SNIResult:
    """Tri-state result so the caller can distinguish 'need more bytes'
    (keep buffering across TCP segments) from 'this was never a Client
    Hello' (stop buffering, classify as generic HTTPS)."""
    OK = "ok"
    INCOMPLETE = "incomplete"
    INVALID = "invalid"


def extract_sni_status(payload: bytes) -> Tuple[str, Optional[str]]:
    try:
        if len(payload) < 6:
            return (SNIResult.INCOMPLETE, None)
        if payload[0] != 0x16:  # Content Type: Handshake
            return (SNIResult.INVALID, None)
        if payload[5] != 0x01:  # Handshake Type: Client Hello
            return (SNIResult.INVALID, None)

        record_len = struct.unpack(">H", payload[3:5])[0]
        if len(payload) < 5 + record_len:
            return (SNIResult.INCOMPLETE, None)  # more TCP segments needed

        offset = 43  # past record/handshake headers, client version, random
        if offset >= len(payload):
            return (SNIResult.INVALID, None)

        session_len = payload[offset]
        offset += 1 + session_len

        cipher_len = _read_u16_be(payload, offset)
        offset += 2 + cipher_len

        comp_len = payload[offset]
        offset += 1 + comp_len

        ext_len = _read_u16_be(payload, offset)
        offset += 2
        ext_end = offset + ext_len

        while offset + 4 <= ext_end and offset + 4 <= len(payload):
            ext_type = _read_u16_be(payload, offset)
            ext_data_len = _read_u16_be(payload, offset + 2)
            offset += 4
            if ext_type == 0x0000:  # SNI extension
                sni_len = _read_u16_be(payload, offset + 3)
                name_start = offset + 5
                sni = payload[name_start: name_start + sni_len].decode("ascii", errors="ignore")
                return (SNIResult.OK, sni)
            offset += ext_data_len

        return (SNIResult.OK, None)  # well-formed Client Hello, no SNI extension present
    except (IndexError, struct.error):
        return (SNIResult.INVALID, None)


class HTTPHostExtractor:
    _METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ")

    @staticmethod
    def extract(payload: bytes) -> Optional[str]:
        if not payload.startswith(HTTPHostExtractor._METHODS):
            return None
        marker = b"Host: "
        idx = payload.find(marker)
        if idx == -1:
            return None
        start = idx + len(marker)
        end = payload.find(b"\r\n", start)
        if end == -1:
            end = len(payload)
        return payload[start:end].decode("ascii", errors="ignore").strip()


class DNSQueryExtractor:
    @staticmethod
    def extract(payload: bytes) -> Optional[str]:
        try:
            if len(payload) < 13:
                return None
            offset = 12
            labels = []
            while offset < len(payload):
                length = payload[offset]
                if length == 0:
                    break
                offset += 1
                labels.append(payload[offset: offset + length].decode("ascii", errors="ignore"))
                offset += length
            return ".".join(labels) if labels else None
        except IndexError:
            return None


# ============================================================
# Rule manager
# ============================================================

class RuleManager:
    def __init__(self, quiet: bool = False):
        self.blocked_ips: set = set()
        self.blocked_apps: set = set()
        self.blocked_domains: List[str] = []
        self.quiet = quiet

    def block_ip(self, ip: str):
        self.blocked_ips.add(ip)
        if not self.quiet:
            print(f"[Rules] Blocked IP: {ip}")

    def block_app(self, app: str):
        self.blocked_apps.add(app)
        if not self.quiet:
            print(f"[Rules] Blocked app: {app}")

    def block_domain(self, domain: str):
        self.blocked_domains.append(domain.lower())
        if not self.quiet:
            print(f"[Rules] Blocked domain: {domain}")

    def load_from_file(self, path: str):
        with open(path, "r") as f:
            for lineno, raw_line in enumerate(f, start=1):
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if ":" not in line:
                    print(f"[Rules] Warning: skipping malformed line {lineno} in {path}: '{line}'", file=sys.stderr)
                    continue
                kind, _, value = line.partition(":")
                kind = kind.strip().lower()
                value = value.strip()
                if kind == "app":
                    self.block_app(value)
                elif kind == "ip":
                    self.block_ip(value)
                elif kind == "domain":
                    self.block_domain(value)
                else:
                    print(f"[Rules] Warning: unknown rule type '{kind}' on line {lineno} in {path}", file=sys.stderr)

    def is_blocked(self, ip_a: str, ip_b: str, app_type: str, sni: Optional[str]) -> bool:
        """
        Note both flow endpoints are checked against blocked_ips (not just
        one "source"), since flows are now bidirectional: blocking an IP
        should block that endpoint whether it initiated the connection or
        is answering it.
        """
        if ip_a in self.blocked_ips or ip_b in self.blocked_ips:
            return True
        if app_type in self.blocked_apps:
            return True
        if sni:
            sni_lower = sni.lower()
            for domain in self.blocked_domains:
                if domain in sni_lower:
                    return True
        return False


# ============================================================
# Engine
# ============================================================

MAX_TLS_REASSEMBLY_BYTES = 16384  # cap so a non-TLS stream on :443 can't grow this forever


class DPIEngine:
    def __init__(self, rules: RuleManager, quiet: bool = False, verify_checksums: bool = True,
                 fail_closed: bool = False):
        self.rules = rules
        self.quiet = quiet
        self.verify_checksums = verify_checksums
        self.fail_closed = fail_closed
        self.flows: Dict[FiveTuple, Flow] = {}
        self._tls_buffers: Dict[Tuple[str, int, str, int], bytearray] = {}

        self.total_packets = 0
        self.total_bytes = 0
        self.tcp_packets = 0
        self.udp_packets = 0
        self.forwarded = 0
        self.dropped = 0
        self.parse_errors = 0
        self.checksum_mismatches = 0
        self.vlan_tagged_packets = 0

    def process(self, input_file: str, output_file: str):
        reader = PcapReader()
        writer = PcapWriter()
        reader.open(input_file)
        writer.open(output_file)

        if not self.quiet:
            print("[Reader] Processing packets...")
        while True:
            raw = reader.read_next_packet()
            if raw is None:
                break
            self._process_packet_safe(raw, writer)

        reader.close()
        writer.close()
        if not self.quiet:
            print(f"[Reader] Done reading {self.total_packets} packets")

    def _process_packet_safe(self, raw: dict, writer: PcapWriter):
        """Never let one malformed packet take down the whole run."""
        try:
            self._process_packet(raw, writer)
        except Exception as e:  # noqa: BLE001 - intentionally broad, this is a hardening boundary
            self.parse_errors += 1
            if not self.quiet:
                print(f"[Engine] Warning: error processing packet #{self.total_packets}: {e}", file=sys.stderr)
            if self.fail_closed:
                self.dropped += 1
            else:
                self.forwarded += 1
                writer.write_packet(raw["ts_sec"], raw["ts_usec"], raw["data"], raw["orig_len"])

    def _process_packet(self, raw: dict, writer: PcapWriter):
        self.total_packets += 1
        self.total_bytes += raw["incl_len"]
        data = raw["data"]

        parsed = PacketParser.parse(data, verify_checksums=self.verify_checksums)
        if parsed is None or (not parsed.has_tcp and not parsed.has_udp):
            self.forwarded += 1
            writer.write_packet(raw["ts_sec"], raw["ts_usec"], data, raw["orig_len"])
            return

        if parsed.vlan_tags:
            self.vlan_tagged_packets += 1
        if parsed.ip_checksum_valid is False or parsed.l4_checksum_valid is False:
            self.checksum_mismatches += 1

        if parsed.has_tcp:
            self.tcp_packets += 1
        else:
            self.udp_packets += 1

        # ---- Canonical five-tuple + flow lookup (bidirectional) ----
        tuple_ = canonical_five_tuple(parsed.src_ip, parsed.dest_ip, parsed.src_port, parsed.dest_port, parsed.protocol)
        flow = self.flows.get(tuple_)
        if flow is None:
            flow = Flow(tuple=tuple_)
            self.flows[tuple_] = flow
        flow.packet_count += 1

        # ---- SNI / Host / DNS extraction ----
        payload = data[parsed.payload_offset: parsed.payload_offset + parsed.payload_length]

        if not flow.sni and not flow.reassembly_abandoned and payload:
            if parsed.dest_port == 443:
                self._extract_tls_sni(parsed, payload, flow)
            elif parsed.dest_port == 80:
                sni = HTTPHostExtractor.extract(payload)
                if sni:
                    flow.sni = sni
                    flow.app_type = sni_to_app_type(sni)
                else:
                    flow.app_type = AppType.HTTP
            elif parsed.dest_port == 53 or parsed.src_port == 53:
                sni = DNSQueryExtractor.extract(payload)
                if sni:
                    flow.sni = sni
                    flow.app_type = sni_to_app_type(sni) if sni_to_app_type(sni) != AppType.UNKNOWN else AppType.DNS
                else:
                    flow.app_type = AppType.DNS

        # ---- Check blocking rules (both endpoints) ----
        if not flow.blocked and self.rules.is_blocked(parsed.src_ip, parsed.dest_ip, flow.app_type, flow.sni):
            flow.blocked = True

        # ---- Forward or drop ----
        if flow.blocked:
            self.dropped += 1
        else:
            self.forwarded += 1
            writer.write_packet(raw["ts_sec"], raw["ts_usec"], data, raw["orig_len"])

    def _extract_tls_sni(self, parsed: ParsedPacket, payload: bytes, flow: Flow):
        """Buffers TLS Client Hello bytes across TCP segments (bounded) and
        attempts extraction once enough data has arrived."""
        key = (parsed.src_ip, parsed.src_port, parsed.dest_ip, parsed.dest_port)
        buf = self._tls_buffers.get(key)
        buf = (buf or bytearray()) + payload

        if len(buf) > MAX_TLS_REASSEMBLY_BYTES:
            self._tls_buffers.pop(key, None)
            flow.app_type = AppType.HTTPS
            flow.reassembly_abandoned = True
            return

        status, sni = extract_sni_status(bytes(buf))
        if status == SNIResult.OK:
            self._tls_buffers.pop(key, None)
            if sni:
                flow.sni = sni
                flow.app_type = sni_to_app_type(sni)
            else:
                flow.app_type = AppType.HTTPS
        elif status == SNIResult.INVALID:
            self._tls_buffers.pop(key, None)
            flow.app_type = AppType.HTTPS
            flow.reassembly_abandoned = True
        else:  # INCOMPLETE — keep buffering, wait for the next segment
            self._tls_buffers[key] = buf

    # ---- Report ----
    def _app_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for flow in self.flows.values():
            counts[flow.app_type] = counts.get(flow.app_type, 0) + flow.packet_count
        return counts

    def build_report_text(self) -> str:
        lines = ["", "=" * 66, "                      PROCESSING REPORT", "=" * 66]
        lines.append(f"Total Packets:        {self.total_packets}")
        lines.append(f"Total Bytes:          {self.total_bytes}")
        lines.append(f"TCP Packets:          {self.tcp_packets}")
        lines.append(f"UDP Packets:          {self.udp_packets}")
        lines.append(f"VLAN-tagged Packets:  {self.vlan_tagged_packets}")
        lines.append(f"Checksum Mismatches:  {self.checksum_mismatches}  (diagnostic only — see README)")
        lines.append(f"Parse Errors:         {self.parse_errors}  ({'fail-closed: dropped' if self.fail_closed else 'fail-open: forwarded'})")
        lines.append("-" * 66)
        lines.append(f"Forwarded:            {self.forwarded}")
        lines.append(f"Dropped:              {self.dropped}")
        lines.append("-" * 66)
        lines.append("                   APPLICATION BREAKDOWN")
        lines.append("-" * 66)

        app_counts = self._app_counts()
        total = sum(app_counts.values()) or 1
        for app, count in sorted(app_counts.items(), key=lambda kv: kv[1], reverse=True):
            pct = 100.0 * count / total
            bar = "#" * int(pct / 10)
            blocked_tag = " (BLOCKED)" if app in self.rules.blocked_apps else ""
            lines.append(f"{app:<15} {count:>6}  {pct:5.1f}% {bar}{blocked_tag}")

        lines.append("=" * 66)
        lines.append("")
        lines.append("[Detected Domains/SNIs]")
        seen = set()
        for flow in self.flows.values():
            if flow.sni and flow.sni not in seen:
                seen.add(flow.sni)
                lines.append(f"  - {flow.sni} -> {flow.app_type}")
        return "\n".join(lines)

    def build_report_dict(self) -> dict:
        app_counts = self._app_counts()
        total = sum(app_counts.values()) or 1
        domains = []
        seen = set()
        for flow in self.flows.values():
            if flow.sni and flow.sni not in seen:
                seen.add(flow.sni)
                domains.append({"sni": flow.sni, "app_type": flow.app_type})
        return {
            "version": VERSION,
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "tcp_packets": self.tcp_packets,
            "udp_packets": self.udp_packets,
            "vlan_tagged_packets": self.vlan_tagged_packets,
            "checksum_mismatches": self.checksum_mismatches,
            "parse_errors": self.parse_errors,
            "forwarded": self.forwarded,
            "dropped": self.dropped,
            "app_breakdown": [
                {"app": app, "count": count, "percent": round(100.0 * count / total, 1),
                 "blocked": app in self.rules.blocked_apps}
                for app, count in sorted(app_counts.items(), key=lambda kv: kv[1], reverse=True)
            ],
            "detected_domains": domains,
        }

    def print_report(self):
        print(self.build_report_text())


# ============================================================
# main
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="DPI Engine - Deep Packet Inspection System (Python, hardened build)"
    )
    parser.add_argument("input_pcap", help="Path to input PCAP file")
    parser.add_argument("output_pcap", help="Path to output PCAP file")
    parser.add_argument("--block-app", action="append", default=[], metavar="APP")
    parser.add_argument("--block-ip", action="append", default=[], metavar="IP")
    parser.add_argument("--block-domain", action="append", default=[], metavar="DOMAIN")
    parser.add_argument("--rules-file", metavar="PATH")
    parser.add_argument("--report-file", metavar="PATH")
    parser.add_argument("--json-report", metavar="PATH")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--no-checksum-check", action="store_true",
                         help="Skip checksum computation entirely (small perf gain; you lose the diagnostic counter).")
    parser.add_argument("--fail-closed", action="store_true",
                         help="Drop packets that raise a parse error instead of forwarding them. "
                              "Default is fail-open (forward on parse error) to avoid silently "
                              "blackholing traffic on an unexpected malformed packet.")
    parser.add_argument("--threads", type=int, default=1,
                         help="Present for CLI parity with the C++ build. Python is intentionally "
                              "single-threaded (the GIL means extra threads wouldn't parallelize "
                              "CPU-bound parsing anyway) — use dpi_engine.cpp --threads for real "
                              "parallelism. Any value other than 1 here prints a warning and is ignored.")
    parser.add_argument("--version", action="version", version=f"dpi-engine {VERSION}")
    args = parser.parse_args()

    if args.threads != 1 and not args.quiet:
        print(f"[Engine] Note: --threads {args.threads} ignored — the Python build is single-threaded "
              f"by design. Use the C++ build for multi-threaded processing.", file=sys.stderr)

    if not args.quiet:
        print("=" * 66)
        print(f"              DPI ENGINE (Python {VERSION} - hardened build)")
        print("=" * 66)

    rules = RuleManager(quiet=args.quiet)
    if args.rules_file:
        rules.load_from_file(args.rules_file)
    for app in args.block_app:
        rules.block_app(app)
    for ip in args.block_ip:
        rules.block_ip(ip)
    for domain in args.block_domain:
        rules.block_domain(domain)

    engine = DPIEngine(
        rules, quiet=args.quiet,
        verify_checksums=not args.no_checksum_check,
        fail_closed=args.fail_closed,
    )
    try:
        engine.process(args.input_pcap, args.output_pcap)
    except (FileNotFoundError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    engine.print_report()

    if args.report_file:
        with open(args.report_file, "w") as f:
            f.write(engine.build_report_text() + "\n")
        if not args.quiet:
            print(f"\n[Report] Text report saved to: {args.report_file}")

    if args.json_report:
        import json
        with open(args.json_report, "w") as f:
            json.dump(engine.build_report_dict(), f, indent=2)
        if not args.quiet:
            print(f"[Report] JSON report saved to: {args.json_report}")


if __name__ == "__main__":
    main()
