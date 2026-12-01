"""Generates a larger, more adversarial test capture:
   - many concurrent flows (to actually exercise sharding across threads)
   - some TLS Client Hellos split across 2-3 TCP segments
   - some UDP/DNS
   - some malformed/truncated packets mixed in
   - packets from both directions of each flow, interleaved with OTHER
     flows' packets in between (to make sure per-flow state survives
     being revisited later in the stream)
"""
import struct
import random
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from dpi_engine import PcapWriter


def eth(dst, src, ethertype=0x0800):
    return bytes.fromhex(dst.replace(":", "")) + bytes.fromhex(src.replace(":", "")) + struct.pack(">H", ethertype)


def ipv4(src, dst, proto, payload_len, ident=1):
    header = struct.pack(">BBHHHBB", 0x45, 0, 20 + payload_len, ident, 0, 64, proto) + b"\x00\x00"
    header += bytes(int(x) for x in src.split("."))
    header += bytes(int(x) for x in dst.split("."))
    return header


def tcp(sport, dport, seq=1000, ack=0, flags=0x18):
    return struct.pack(">HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 8192, 0, 0)


def udp(sport, dport, payload_len):
    return struct.pack(">HHHH", sport, dport, 8 + payload_len, 0)


def tls_client_hello(sni):
    sni_b = sni.encode()
    entry = b"\x00" + struct.pack(">H", len(sni_b)) + sni_b
    lst = struct.pack(">H", len(entry)) + entry
    sni_ext = struct.pack(">HH", 0x0000, len(lst)) + lst
    extensions = sni_ext
    body = struct.pack(">H", 0x0303) + bytes(random.randint(0, 255) for _ in range(32)) + b"\x00"
    body += b"\x00\x02\x00\x2f" + b"\x01\x00"
    body += struct.pack(">H", len(extensions)) + extensions
    handshake = struct.pack(">B", 0x01) + struct.pack(">I", len(body))[1:] + body
    record = struct.pack(">B", 0x16) + struct.pack(">H", 0x0301) + struct.pack(">H", len(handshake)) + handshake
    return record


def dns_query(domain):
    txid = struct.pack(">H", random.randint(1, 65535))
    flags = struct.pack(">H", 0x0100)
    counts = struct.pack(">HHHH", 1, 0, 0, 0)
    q = b"".join(struct.pack("B", len(p)) + p.encode() for p in domain.split(".")) + b"\x00" + struct.pack(">HH", 1, 1)
    return txid + flags + counts + q


random.seed(2024)
packets = []
sites = ["www.youtube.com", "www.facebook.com", "github.com", "www.netflix.com", "twitter.com",
         "www.tiktok.com", "www.instagram.com", "www.google.com", "www.amazon.com", "discord.com",
         "example.org", "test-site-1.com", "test-site-2.com", "another-domain.net", "yet-another.io"]

flows = []  # (client_ip, client_port, server_ip, sni)
for i, site in enumerate(sites):
    flows.append((f"10.0.{i//250}.{i%250+1}", 50000 + i, f"93.184.{i}.10", site))

# Build all packets for all flows, then SHUFFLE their relative order to
# simulate real interleaved traffic (packets from many flows arriving
# out of "per-flow" order, all mixed together in the capture).
all_events = []  # (flow_idx, packet_bytes)
for idx, (cip, cport, sip, sni) in enumerate(flows):
    full_tls = tls_client_hello(sni)
    if idx % 3 == 0:
        # split into 2 segments
        mid = len(full_tls) // 2
        parts = [full_tls[:mid], full_tls[mid:]]
    elif idx % 3 == 1:
        # split into 3 segments
        third = len(full_tls) // 3
        parts = [full_tls[:third], full_tls[third:2*third], full_tls[2*third:]]
    else:
        parts = [full_tls]

    seq = 1000
    for part in parts:
        pkt = eth("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb") + \
            ipv4(cip, sip, 6, len(tcp(cport, 443, seq=seq)) + len(part)) + \
            tcp(cport, 443, seq=seq) + part
        all_events.append((idx, pkt))
        seq += len(part)

    # reply packet (other direction) — should merge into the same canonical flow
    reply = eth("bb:bb:bb:bb:bb:bb", "aa:aa:aa:aa:aa:aa") + \
        ipv4(sip, cip, 6, len(tcp(443, cport, seq=5000, ack=seq, flags=0x10))) + \
        tcp(443, cport, seq=5000, ack=seq, flags=0x10)
    all_events.append((idx, reply))

# a few DNS queries
for i, domain in enumerate(["www.google.com", "www.youtube.com"]):
    d = dns_query(domain)
    pkt = eth("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb") + \
        ipv4(f"10.0.9.{i+1}", "8.8.8.8", 17, len(udp(60000+i, 53, len(d))) + len(d)) + \
        udp(60000+i, 53, len(d)) + d
    all_events.append((1000+i, pkt))

# a few malformed/truncated packets mixed in
for i in range(5):
    all_events.append((2000+i, bytes(random.randint(0, 255) for _ in range(random.randint(0, 40)))))

# Shuffle keeping segments of the SAME flow in relative order (can't reorder
# TCP segments within a flow — that's a different, harder problem this
# engine doesn't claim to solve — but DIFFERENT flows can interleave freely).
by_flow = {}
for flow_idx, pkt in all_events:
    by_flow.setdefault(flow_idx, []).append(pkt)

flow_ids = list(by_flow.keys())
random.shuffle(flow_ids)
# round-robin interleave across flows
queues = {fid: list(by_flow[fid]) for fid in flow_ids}
final_packets = []
while queues:
    for fid in list(queues.keys()):
        if queues[fid]:
            final_packets.append(queues[fid].pop(0))
        if not queues[fid]:
            del queues[fid]

w = PcapWriter()
w.open("stress.pcap")
for i, pkt in enumerate(final_packets):
    w.write_packet(1700000000 + i, 0, pkt, len(pkt))
w.close()

print(f"Generated stress.pcap: {len(final_packets)} packets across {len(flows)} TLS flows "
      f"(some split into 2-3 TCP segments), interleaved with DNS + malformed packets.")
