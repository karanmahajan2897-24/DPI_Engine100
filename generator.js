// generator.js — builds a synthetic PCAP entirely in JS (port of generate_test_pcap.py)

function ethHeader(dstMac, srcMac, ethertype) {
  const dst = dstMac.split(":").map((h) => parseInt(h, 16));
  const src = srcMac.split(":").map((h) => parseInt(h, 16));
  const buf = new Uint8Array(14);
  buf.set(dst, 0);
  buf.set(src, 6);
  buf[12] = (ethertype >> 8) & 0xff;
  buf[13] = ethertype & 0xff;
  return buf;
}

function ipHeader(srcIp, dstIp, protocol, payloadLen) {
  const buf = new Uint8Array(20);
  const view = new DataView(buf.buffer);
  buf[0] = 0x45; // version/ihl
  buf[1] = 0; // tos
  view.setUint16(2, 20 + payloadLen, false);
  view.setUint16(4, Math.floor(Math.random() * 65535) + 1, false); // ident
  view.setUint16(6, 0x4000, false); // flags/frag: DF
  buf[8] = 64; // ttl
  buf[9] = protocol;
  view.setUint16(10, 0, false); // checksum
  const srcOctets = srcIp.split(".").map(Number);
  const dstOctets = dstIp.split(".").map(Number);
  buf.set(srcOctets, 12);
  buf.set(dstOctets, 16);
  return buf;
}

function tcpHeader(srcPort, dstPort, seq, ack, flags) {
  const buf = new Uint8Array(20);
  const view = new DataView(buf.buffer);
  view.setUint16(0, srcPort, false);
  view.setUint16(2, dstPort, false);
  view.setUint32(4, seq >>> 0, false);
  view.setUint32(8, ack >>> 0, false);
  buf[12] = 5 << 4; // data offset = 5 (20 bytes)
  buf[13] = flags;
  view.setUint16(14, 65535, false); // window
  view.setUint16(16, 0, false); // checksum
  view.setUint16(18, 0, false); // urgent
  return buf;
}

function udpHeader(srcPort, dstPort, payloadLen) {
  const buf = new Uint8Array(8);
  const view = new DataView(buf.buffer);
  view.setUint16(0, srcPort, false);
  view.setUint16(2, dstPort, false);
  view.setUint16(4, 8 + payloadLen, false);
  view.setUint16(6, 0, false);
  return buf;
}

function concatBytes(...arrs) {
  let total = 0;
  for (const a of arrs) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
}

function u8(...vals) { return new Uint8Array(vals); }

function tlsClientHello(sni) {
  const sniBytes = new TextEncoder().encode(sni);
  // server_name entry: type(1)=0 + len(2) + name
  const nameLenBuf = u8((sniBytes.length >> 8) & 0xff, sniBytes.length & 0xff);
  const sniEntry = concatBytes(u8(0), nameLenBuf, sniBytes);
  const listLenBuf = u8((sniEntry.length >> 8) & 0xff, sniEntry.length & 0xff);
  const sniList = concatBytes(listLenBuf, sniEntry);
  const sniExtLenBuf = u8((sniList.length >> 8) & 0xff, sniList.length & 0xff);
  const sniExt = concatBytes(u8(0x00, 0x00), sniExtLenBuf, sniList);

  // supported_versions extension (TLS 1.3): ext_type=0x002b, ext_len=3, list_len=2, version=0x0304
  const supportedVersions = u8(0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04);

  const extensions = concatBytes(sniExt, supportedVersions);
  const extLenBuf = u8((extensions.length >> 8) & 0xff, extensions.length & 0xff);
  const extensionsData = concatBytes(extLenBuf, extensions);

  const clientVersion = u8(0x03, 0x03);
  const randomBytes = new Uint8Array(32).map(() => Math.floor(Math.random() * 256));
  const sessionId = u8(0);
  const cipherSuites = concatBytes(u8(0x00, 0x04), u8(0x13, 0x01), u8(0x13, 0x02));
  const compression = u8(1, 0);

  const body = concatBytes(clientVersion, randomBytes, sessionId, cipherSuites, compression, extensionsData);
  const handshakeLen = body.length;
  const handshake = concatBytes(
    u8(0x01),
    u8((handshakeLen >> 16) & 0xff, (handshakeLen >> 8) & 0xff, handshakeLen & 0xff),
    body
  );
  const record = concatBytes(u8(0x16), u8(0x03, 0x01), u8((handshake.length >> 8) & 0xff, handshake.length & 0xff), handshake);
  return record;
}

function httpRequest(host, path = "/") {
  const text = `GET ${path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: DPI-Test/1.0\r\nAccept: */*\r\n\r\n`;
  return new TextEncoder().encode(text);
}

function dnsQuery(domain) {
  const txid = u8(Math.floor(Math.random() * 256), Math.floor(Math.random() * 256));
  const flags = u8(0x01, 0x00);
  const counts = u8(0, 1, 0, 0, 0, 0, 0, 0);
  const labels = domain.split(".").map((label) => {
    const bytes = new TextEncoder().encode(label);
    return concatBytes(u8(bytes.length), bytes);
  });
  const question = concatBytes(...labels, u8(0), u8(0, 1, 0, 1));
  return concatBytes(txid, flags, counts, question);
}

function generateTestPcap() {
  const packets = []; // { ts_sec, ts_usec, data }
  let timestamp = 1700000000;
  const pushPacket = (data) => {
    packets.push({ ts_sec: timestamp, ts_usec: Math.floor(Math.random() * 999999), data, orig_len: data.length });
    timestamp += 1;
  };

  const userMac = "00:11:22:33:44:55";
  const userIp = "192.168.1.100";
  const gatewayMac = "aa:bb:cc:dd:ee:ff";

  const tlsConnections = [
    ["142.250.185.206", "www.google.com", 443],
    ["142.250.185.110", "www.youtube.com", 443],
    ["157.240.1.35", "www.facebook.com", 443],
    ["157.240.1.174", "www.instagram.com", 443],
    ["104.244.42.65", "twitter.com", 443],
    ["52.94.236.248", "www.amazon.com", 443],
    ["23.52.167.61", "www.netflix.com", 443],
    ["140.82.114.4", "github.com", 443],
    ["104.16.85.20", "discord.com", 443],
    ["35.186.224.25", "zoom.us", 443],
    ["35.186.227.140", "web.telegram.org", 443],
    ["99.86.0.100", "www.tiktok.com", 443],
    ["35.186.224.47", "open.spotify.com", 443],
    ["192.0.78.24", "www.cloudflare.com", 443],
    ["13.107.42.14", "www.microsoft.com", 443],
    ["17.253.144.10", "www.apple.com", 443],
  ];

  const httpConnections = [
    ["93.184.216.34", "example.com", 80],
    ["185.199.108.153", "httpbin.org", 80],
  ];

  const dnsQueries = ["www.google.com", "www.youtube.com", "www.facebook.com", "api.twitter.com"];

  let seqBase = 1000;

  for (const [dstIp, sni, dstPort] of tlsConnections) {
    const srcPort = 49152 + Math.floor(Math.random() * 16383);

    let eth = ethHeader(gatewayMac, userMac, 0x0800);
    let tcp = tcpHeader(srcPort, dstPort, seqBase, 0, 0x02);
    let ip = ipHeader(userIp, dstIp, 6, tcp.length);
    pushPacket(concatBytes(eth, ip, tcp));

    tcp = tcpHeader(dstPort, srcPort, seqBase + 1000, seqBase + 1, 0x12);
    ip = ipHeader(dstIp, userIp, 6, tcp.length);
    eth = ethHeader(userMac, gatewayMac, 0x0800);
    pushPacket(concatBytes(eth, ip, tcp));

    eth = ethHeader(gatewayMac, userMac, 0x0800);
    tcp = tcpHeader(srcPort, dstPort, seqBase + 1, seqBase + 1001, 0x10);
    ip = ipHeader(userIp, dstIp, 6, tcp.length);
    pushPacket(concatBytes(eth, ip, tcp));

    const tlsData = tlsClientHello(sni);
    tcp = tcpHeader(srcPort, dstPort, seqBase + 1, seqBase + 1001, 0x18);
    ip = ipHeader(userIp, dstIp, 6, tcp.length + tlsData.length);
    pushPacket(concatBytes(eth, ip, tcp, tlsData));

    seqBase += 10000;
  }

  for (const [dstIp, host, dstPort] of httpConnections) {
    const srcPort = 49152 + Math.floor(Math.random() * 16383);
    let eth = ethHeader(gatewayMac, userMac, 0x0800);
    let tcp = tcpHeader(srcPort, dstPort, seqBase, 0, 0x02);
    let ip = ipHeader(userIp, dstIp, 6, tcp.length);
    pushPacket(concatBytes(eth, ip, tcp));

    const httpData = httpRequest(host);
    tcp = tcpHeader(srcPort, dstPort, seqBase + 1, 1, 0x18);
    ip = ipHeader(userIp, dstIp, 6, tcp.length + httpData.length);
    pushPacket(concatBytes(eth, ip, tcp, httpData));

    seqBase += 10000;
  }

  const dnsServer = "8.8.8.8";
  for (const domain of dnsQueries) {
    const srcPort = 49152 + Math.floor(Math.random() * 16383);
    const dnsData = dnsQuery(domain);
    const eth = ethHeader(gatewayMac, userMac, 0x0800);
    const udp = udpHeader(srcPort, 53, dnsData.length);
    const ip = ipHeader(userIp, dnsServer, 17, udp.length + dnsData.length);
    pushPacket(concatBytes(eth, ip, udp, dnsData));
  }

  const blockedSourceIp = "192.168.1.50";
  for (let i = 0; i < 5; i++) {
    const srcPort = 49152 + Math.floor(Math.random() * 16383);
    const dstIp = "172.217.0.100";
    const eth = ethHeader(gatewayMac, "00:11:22:33:44:56", 0x0800);
    const tcp = tcpHeader(srcPort, 443, seqBase, 0, 0x02);
    const ip = ipHeader(blockedSourceIp, dstIp, 6, tcp.length);
    pushPacket(concatBytes(eth, ip, tcp));
    seqBase += 1000;
  }

  return packets;
}

if (typeof module === "object" && module.exports) {
  module.exports = { generateTestPcap };
} else {
  this.generateTestPcap = generateTestPcap;
}
