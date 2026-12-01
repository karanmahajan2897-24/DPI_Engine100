#!/usr/bin/env python3
"""
generate_test_pcap.py

Creates test_dpi.pcap: a small synthetic PCAP capture containing TLS Client
Hello packets for a handful of well-known sites, so you can try out
dpi_engine.py / dpi_engine.cpp without needing a real network capture.

Usage:
    python3 generate_test_pcap.py
"""

import struct

PCAP_MAGIC = 0xA1B2C3D4


def eth_header(dst_mac: str, src_mac: str, ethertype: int) -> bytes:
    dst = bytes.fromhex(dst_mac.replace(":", ""))
    src = bytes.fromhex(src_mac.replace(":", ""))
    return dst + src + struct.pack(">H", ethertype)


def ipv4_header(src_ip: str, dst_ip: str, protocol: int, payload_len: int, ident: int = 1) -> bytes:
    total_len = 20 + payload_len
    src_b = bytes(int(o) for o in src_ip.split("."))
    dst_b = bytes(int(o) for o in dst_ip.split("."))
    header = struct.pack(">BBHHHBB", 0x45, 0, total_len, ident, 0, 64, protocol)
    header += b"\x00\x00"  # checksum (not validated by our engine)
    header += src_b + dst_b
    return header


def tcp_header(sport: int, dport: int, seq: int = 1000, ack: int = 0, flags: int = 0x18, window: int = 8192) -> bytes:
    offset_flags = (5 << 12) | flags  # data offset = 5 (20 bytes, no options)
    return struct.pack(">HHIIHHHH", sport, dport, seq, ack, offset_flags, window, 0, 0)


def make_tls_client_hello(sni: str) -> bytes:
    """Builds a minimal (but structurally valid) TLS Client Hello containing an SNI extension."""
    sni_bytes = sni.encode()

    server_name_entry = b"\x00" + struct.pack(">H", len(sni_bytes)) + sni_bytes
    server_name_list = struct.pack(">H", len(server_name_entry)) + server_name_entry
    sni_ext = struct.pack(">HH", 0x0000, len(server_name_list)) + server_name_list
    extensions = sni_ext

    session_id = b""
    cipher_suites = b"\x00\x02\x00\x2f"  # one cipher suite
    compression = b"\x00"

    body = struct.pack(">H", 0x0303)          # client version (TLS 1.2)
    body += b"\x00" * 32                       # random
    body += bytes([len(session_id)]) + session_id
    body += cipher_suites
    body += bytes([len(compression)]) + compression
    body += struct.pack(">H", len(extensions)) + extensions

    handshake = struct.pack(">B", 0x01) + struct.pack(">I", len(body))[1:] + body
    record = struct.pack(">B", 0x16) + struct.pack(">H", 0x0301) + struct.pack(">H", len(handshake)) + handshake
    return record


def build_https_packet(dst_mac, src_mac, src_ip, dst_ip, sport, dport, sni):
    tls = make_tls_client_hello(sni)
    tcp = tcp_header(sport, dport)
    ip = ipv4_header(src_ip, dst_ip, 6, len(tcp) + len(tls))
    return eth_header(dst_mac, src_mac, 0x0800) + ip + tcp + tls


def build_dns_packet(dst_mac, src_mac, src_ip, dst_ip, sport, dport, domain):
    """A minimal, not-fully-valid-but-parseable DNS-looking UDP packet on port 53."""
    payload = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    for part in domain.split("."):
        payload += bytes([len(part)]) + part.encode()
    payload += b"\x00\x00\x01\x00\x01"

    udp_len = 8 + len(payload)
    udp = struct.pack(">HHHH", sport, dport, udp_len, 0) + payload
    ip = ipv4_header(src_ip, dst_ip, 17, len(udp))
    return eth_header(dst_mac, src_mac, 0x0800) + ip + udp


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Generate a synthetic PCAP file with TLS Client Hello packets for testing dpi_engine."
    )
    parser.add_argument("-o", "--output", default="test_dpi.pcap", metavar="PATH",
                         help="Output PCAP file path (default: test_dpi.pcap)")
    parser.add_argument("--site", action="append", default=[], metavar="DOMAIN",
                         help="Add an HTTPS site with this SNI. Repeatable. "
                              "If omitted, a default set of sites is used.")
    parser.add_argument("--src-ip", default="192.168.1.100", metavar="IP",
                         help="Base source IP for generated packets (default: 192.168.1.100). "
                              "The last octet increases per packet.")
    parser.add_argument("--no-dns", action="store_true",
                         help="Skip generating the sample DNS packet.")
    args = parser.parse_args()

    default_sites = [
        ("www.youtube.com", "142.250.185.206"),
        ("www.facebook.com", "31.13.71.36"),
        ("github.com", "140.82.112.3"),
        ("www.google.com", "142.250.72.14"),
    ]

    sites = [(site, None) for site in args.site] if args.site else default_sites

    base_octets = [int(o) for o in args.src_ip.split(".")]

    packets = []
    for i, (sni, dst_ip) in enumerate(sites):
        src_octets = base_octets[:3] + [min(255, base_octets[3] + i)]
        src_ip = ".".join(str(o) for o in src_octets)
        dst_ip = dst_ip or f"93.184.{100 + i}.{10 + i}"
        mac_suffix = f"{0x55 + i:02x}"
        packets.append(build_https_packet(
            "aa:bb:cc:dd:ee:ff", f"00:11:22:33:44:{mac_suffix}",
            src_ip, dst_ip, 54321 + i, 443, sni,
        ))

    if not args.no_dns:
        dns_octets = base_octets[:3] + [min(255, base_octets[3] + len(sites))]
        dns_src_ip = ".".join(str(o) for o in dns_octets)
        packets.append(build_dns_packet(
            "aa:bb:cc:dd:ee:ff", "00:11:22:33:44:99",
            dns_src_ip, "8.8.8.8", 55000 + len(sites), 53, "www.example.com",
        ))

    with open(args.output, "wb") as f:
        f.write(struct.pack("<IHHiIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, 1))
        for i, pkt in enumerate(packets):
            f.write(struct.pack("<IIII", 1700000000 + i, 0, len(pkt), len(pkt)))
            f.write(pkt)

    print(f"Created {args.output} with {len(packets)} packets")
    for sni, _ in sites:
        print(f"  - HTTPS Client Hello: {sni}")
    if not args.no_dns:
        print(f"  - DNS query: www.example.com")


if __name__ == "__main__":
    main()
