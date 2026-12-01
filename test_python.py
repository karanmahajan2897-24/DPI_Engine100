"""
pytest suite for dpi_engine.py.

Run with:  pytest tests/test_python.py -v

Covers:
  - canonical five-tuple: both directions of a flow share one blocking decision
  - TCP reassembly: SNI extraction survives a Client Hello split across
    2+ TCP segments
  - checksum diagnostics are counted, not used to silently drop packets
  - VLAN tag unwrapping
  - fail-open vs fail-closed behavior on a malformed packet
  - fuzz smoke test: random bytes must never crash the engine
  - basic classification correctness (including the netflix/x.com fix)
"""
import struct
import random
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dpi_engine import (
    PcapWriter, PcapReader, DPIEngine, RuleManager, canonical_five_tuple,
    sni_to_app_type, AppType, PacketParser,
)


# ---------------------------------------------------------------
# Packet-building helpers (shared by all tests below)
# ---------------------------------------------------------------

def eth(dst, src, ethertype=0x0800):
    return bytes.fromhex(dst.replace(":", "")) + bytes.fromhex(src.replace(":", "")) + struct.pack(">H", ethertype)


def ipv4(src, dst, proto, payload_len, ident=1):
    header = struct.pack(">BBHHHBB", 0x45, 0, 20 + payload_len, ident, 0, 64, proto) + b"\x00\x00"
    header += bytes(int(x) for x in src.split("."))
    header += bytes(int(x) for x in dst.split("."))
    return header


def tcp(sport, dport, seq=1000, ack=0, flags=0x18):
    return struct.pack(">HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 8192, 0, 0)


def tls_client_hello(sni):
    sni_b = sni.encode()
    entry = b"\x00" + struct.pack(">H", len(sni_b)) + sni_b
    lst = struct.pack(">H", len(entry)) + entry
    sni_ext = struct.pack(">HH", 0x0000, len(lst)) + lst
    extensions = sni_ext
    body = struct.pack(">H", 0x0303) + b"\x00" * 32 + b"\x00"
    body += b"\x00\x02\x00\x2f" + b"\x01\x00"
    body += struct.pack(">H", len(extensions)) + extensions
    handshake = struct.pack(">B", 0x01) + struct.pack(">I", len(body))[1:] + body
    record = struct.pack(">B", 0x16) + struct.pack(">H", 0x0301) + struct.pack(">H", len(handshake)) + handshake
    return record


def write_pcap(path, packets):
    w = PcapWriter()
    w.open(str(path))
    for i, pkt in enumerate(packets):
        w.write_packet(1700000000 + i, 0, pkt, len(pkt))
    w.close()


# ---------------------------------------------------------------
# Tests
# ---------------------------------------------------------------

def test_canonical_five_tuple_is_direction_independent():
    t1 = canonical_five_tuple("10.0.0.5", "93.184.216.34", 55000, 443, 6)
    t2 = canonical_five_tuple("93.184.216.34", "10.0.0.5", 443, 55000, 6)
    assert t1 == t2


def test_bidirectional_blocking(tmp_path):
    client_ip, server_ip = "10.0.0.5", "93.184.216.34"
    client_port, server_port = 55000, 443

    tls = tls_client_hello("example.org")
    pkt_out = eth("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb") + \
        ipv4(client_ip, server_ip, 6, len(tcp(client_port, server_port)) + len(tls)) + \
        tcp(client_port, server_port) + tls
    pkt_in = eth("bb:bb:bb:bb:bb:bb", "aa:aa:aa:aa:aa:aa") + \
        ipv4(server_ip, client_ip, 6, len(tcp(server_port, client_port, seq=2000, ack=1001, flags=0x10))) + \
        tcp(server_port, client_port, seq=2000, ack=1001, flags=0x10)

    pcap_path = tmp_path / "t.pcap"
    write_pcap(pcap_path, [pkt_out, pkt_in])

    rules = RuleManager(quiet=True)
    rules.block_ip(server_ip)
    engine = DPIEngine(rules, quiet=True)
    engine.process(str(pcap_path), str(tmp_path / "out.pcap"))

    assert len(engine.flows) == 1, "both directions should merge into ONE flow"
    assert engine.dropped == 2, "blocking the server IP should drop BOTH directions"
    assert engine.forwarded == 0


def test_tcp_reassembly_across_two_segments(tmp_path):
    sni_host = "reassembled-example.com"
    full_tls = tls_client_hello(sni_host)
    split = len(full_tls) // 2
    part1, part2 = full_tls[:split], full_tls[split:]

    c_ip, s_ip = "10.0.0.9", "203.0.113.5"
    c_port, s_port = 55123, 443

    seg1 = eth("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb") + \
        ipv4(c_ip, s_ip, 6, len(tcp(c_port, s_port, seq=1000)) + len(part1)) + \
        tcp(c_port, s_port, seq=1000) + part1
    seg2 = eth("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb") + \
        ipv4(c_ip, s_ip, 6, len(tcp(c_port, s_port, seq=1000 + len(part1))) + len(part2)) + \
        tcp(c_port, s_port, seq=1000 + len(part1)) + part2

    pcap_path = tmp_path / "t.pcap"
    write_pcap(pcap_path, [seg1, seg2])

    rules = RuleManager(quiet=True)
    engine = DPIEngine(rules, quiet=True)
    engine.process(str(pcap_path), str(tmp_path / "out.pcap"))

    assert len(engine.flows) == 1
    flow = list(engine.flows.values())[0]
    assert flow.sni == sni_host


def test_tcp_reassembly_three_segments(tmp_path):
    """Same as above but split into three pieces, to make sure the buffer
    correctly accumulates across more than one extra segment."""
    sni_host = "three-part-handshake.example"
    full_tls = tls_client_hello(sni_host)
    a, b = len(full_tls) // 3, 2 * len(full_tls) // 3
    parts = [full_tls[:a], full_tls[a:b], full_tls[b:]]

    c_ip, s_ip = "10.0.0.10", "203.0.113.9"
    c_port, s_port = 56000, 443
    seq = 2000
    segs = []
    for part in parts:
        segs.append(
            eth("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb") +
            ipv4(c_ip, s_ip, 6, len(tcp(c_port, s_port, seq=seq)) + len(part)) +
            tcp(c_port, s_port, seq=seq) + part
        )
        seq += len(part)

    pcap_path = tmp_path / "t.pcap"
    write_pcap(pcap_path, segs)

    rules = RuleManager(quiet=True)
    engine = DPIEngine(rules, quiet=True)
    engine.process(str(pcap_path), str(tmp_path / "out.pcap"))

    flow = list(engine.flows.values())[0]
    assert flow.sni == sni_host


def test_malformed_client_hello_does_not_hang_or_misfire(tmp_path):
    """A packet that LOOKS like it might be a Client Hello (correct first
    bytes) but is actually garbage past that point should be classified as
    generic HTTPS, not crash, and not be treated as an infinite reassembly
    target."""
    garbage = bytes([0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0xFF, 0xFF, 0xFF, 0xFF])
    pkt = eth("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb") + \
        ipv4("10.0.0.1", "10.0.0.2", 6, len(tcp(1234, 443)) + len(garbage)) + \
        tcp(1234, 443) + garbage

    pcap_path = tmp_path / "t.pcap"
    write_pcap(pcap_path, [pkt])
    rules = RuleManager(quiet=True)
    engine = DPIEngine(rules, quiet=True)
    engine.process(str(pcap_path), str(tmp_path / "out.pcap"))
    assert engine.total_packets == 1
    assert engine.parse_errors == 0  # handled gracefully, not an exception


def test_fuzz_random_bytes_never_crash(tmp_path):
    random.seed(1234)
    packets = [bytes(random.randint(0, 255) for _ in range(random.randint(0, 200))) for _ in range(300)]
    pcap_path = tmp_path / "fuzz.pcap"
    write_pcap(pcap_path, packets)

    rules = RuleManager(quiet=True)
    engine = DPIEngine(rules, quiet=True)
    engine.process(str(pcap_path), str(tmp_path / "out.pcap"))  # must not raise
    assert engine.total_packets == 300


def test_fail_closed_drops_on_parse_error(tmp_path, monkeypatch):
    """Force a parse error and confirm --fail-closed drops instead of forwards."""
    pkt = eth("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb") + \
        ipv4("10.0.0.1", "10.0.0.2", 6, len(tcp(1234, 443))) + tcp(1234, 443)
    pcap_path = tmp_path / "t.pcap"
    write_pcap(pcap_path, [pkt])

    def boom(*args, **kwargs):
        raise RuntimeError("forced failure for testing")

    monkeypatch.setattr(PacketParser, "parse", staticmethod(boom))

    rules = RuleManager(quiet=True)
    engine = DPIEngine(rules, quiet=True, fail_closed=True)
    engine.process(str(pcap_path), str(tmp_path / "out.pcap"))
    assert engine.parse_errors == 1
    assert engine.dropped == 1
    assert engine.forwarded == 0


def test_fail_open_is_the_default(tmp_path, monkeypatch):
    pkt = eth("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb") + \
        ipv4("10.0.0.1", "10.0.0.2", 6, len(tcp(1234, 443))) + tcp(1234, 443)
    pcap_path = tmp_path / "t.pcap"
    write_pcap(pcap_path, [pkt])

    def boom(*args, **kwargs):
        raise RuntimeError("forced failure for testing")

    monkeypatch.setattr(PacketParser, "parse", staticmethod(boom))

    rules = RuleManager(quiet=True)
    engine = DPIEngine(rules, quiet=True)  # fail_closed defaults to False
    engine.process(str(pcap_path), str(tmp_path / "out.pcap"))
    assert engine.parse_errors == 1
    assert engine.forwarded == 1
    assert engine.dropped == 0


def test_vlan_tag_is_unwrapped(tmp_path):
    tls = tls_client_hello("vlan-test.example.com")
    inner = ipv4("10.0.0.1", "10.0.0.2", 6, len(tcp(1234, 443)) + len(tls)) + tcp(1234, 443) + tls
    # 802.1Q tag: TPID 0x8100, TCI (priority/vlan id), then the real ethertype
    vlan_tag = struct.pack(">HH", 0x8100, 0x0064) + struct.pack(">H", 0x0800)
    pkt = eth("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb", ethertype=0x8100)[:12] + vlan_tag + inner

    pcap_path = tmp_path / "t.pcap"
    write_pcap(pcap_path, [pkt])
    rules = RuleManager(quiet=True)
    engine = DPIEngine(rules, quiet=True)
    engine.process(str(pcap_path), str(tmp_path / "out.pcap"))

    assert engine.vlan_tagged_packets == 1
    flow = list(engine.flows.values())[0]
    assert flow.sni == "vlan-test.example.com"


def test_netflix_is_not_misclassified_as_twitter():
    """Regression test for the x.com substring bug found during manual testing."""
    assert sni_to_app_type("www.netflix.com") == AppType.NETFLIX
    assert sni_to_app_type("twitter.com") == AppType.TWITTER
    assert sni_to_app_type("x.com") == AppType.TWITTER
    assert sni_to_app_type("api.x.com") == AppType.TWITTER


def test_checksum_mismatch_is_counted_not_dropped(tmp_path):
    """Our synthetic test packets never compute real checksums, so they
    should ALL show as checksum mismatches — but still get forwarded, since
    checksum validation is diagnostic-only (see verify_l4_checksum docstring
    for the NIC-offload rationale)."""
    tls = tls_client_hello("checksum-test.example.com")
    pkt = eth("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb") + \
        ipv4("10.0.0.1", "10.0.0.2", 6, len(tcp(1234, 443)) + len(tls)) + tcp(1234, 443) + tls
    pcap_path = tmp_path / "t.pcap"
    write_pcap(pcap_path, [pkt])

    rules = RuleManager(quiet=True)
    engine = DPIEngine(rules, quiet=True, verify_checksums=True)
    engine.process(str(pcap_path), str(tmp_path / "out.pcap"))

    assert engine.checksum_mismatches == 1
    assert engine.forwarded == 1  # NOT dropped just because checksum looked bad
