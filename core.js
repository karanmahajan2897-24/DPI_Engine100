// core.js — DPI engine core logic (JS build), v1.1.0
//
// This file is loaded BOTH by the website (via <script src="core.js">) and
// by the Node test suite (tests/test_js.js, via require("./core.js")) — one
// file, one source of truth, instead of logic duplicated between the site
// and its tests.
//
// Fixed in this version:
//   - Canonical (direction-independent) five-tuple flow tracking, matching
//     the fix applied to dpi_engine.py / dpi_engine.cpp.
//   - Blocking rules now check BOTH flow endpoints against blocked IPs.
//
// Known, DELIBERATE scope limitation versus the Python/C++ engines: this
// browser build does NOT reassemble TLS Client Hellos split across TCP
// segments. That reassembly logic (buffering + tri-state parse result) adds
// real complexity for a demo that's meant to be read and understood in a
// browser tab. The Python and C++ builds implement it; this one does not.
// A Client Hello split across segments will be classified as generic HTTPS
// here, not misclassified — it just won't get an SNI. This is called out
// explicitly rather than left as a silent inconsistency.

(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.DPICore = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {

  const APP_PATTERNS = [
    ["youtube", "YouTube"], ["ytimg", "YouTube"],
    ["facebook", "Facebook"], ["fbcdn", "Facebook"],
    ["tiktok", "TikTok"],
    ["twitter", "Twitter"],
    ["instagram", "Instagram"],
    ["netflix", "Netflix"],
    ["amazon", "Amazon"],
    ["github", "GitHub"],
    ["discord", "Discord"],
    ["zoom.us", "Zoom"],
    ["telegram", "Telegram"],
    ["spotify", "Spotify"],
    ["cloudflare", "Cloudflare"],
    ["microsoft", "Microsoft"],
    ["apple", "Apple"],
    ["google", "Google"],
  ];
  const COMMON_APPS = ["YouTube","TikTok","Facebook","Instagram","Twitter","Netflix","Amazon","GitHub","Google"];

  function sniToAppType(sni) {
    const s = sni.toLowerCase();
    if (s === "x.com" || s.endsWith(".x.com")) return "Twitter";
    for (const [pattern, app] of APP_PATTERNS) if (s.includes(pattern)) return app;
    return "Unknown";
  }

  const PCAP_MAGIC = 0xa1b2c3d4;

  function parsePcap(arrayBuffer) {
    const view = new DataView(arrayBuffer);
    if (view.byteLength < 24) throw new Error("Invalid PCAP file: too short");
    let little;
    if (view.getUint32(0, true) === PCAP_MAGIC) little = true;
    else if (view.getUint32(0, false) === PCAP_MAGIC) little = false;
    else throw new Error("Invalid PCAP file: bad magic number. Is this really a .pcap capture?");

    const packets = [];
    let offset = 24;
    while (offset + 16 <= view.byteLength) {
      const ts_sec = view.getUint32(offset, little);
      const ts_usec = view.getUint32(offset + 4, little);
      const incl_len = view.getUint32(offset + 8, little);
      offset += 16;
      if (offset + incl_len > view.byteLength) break;
      const data = new Uint8Array(arrayBuffer.slice(offset, offset + incl_len));
      packets.push({ ts_sec, ts_usec, incl_len, orig_len: incl_len, data });
      offset += incl_len;
    }
    return packets;
  }

  function writePcap(packets) {
    let total = 24;
    for (const p of packets) total += 16 + p.data.length;
    const buf = new ArrayBuffer(total);
    const view = new DataView(buf);
    view.setUint32(0, PCAP_MAGIC, true);
    view.setUint16(4, 2, true);
    view.setUint16(6, 4, true);
    view.setInt32(8, 0, true);
    view.setUint32(12, 0, true);
    view.setUint32(16, 65535, true);
    view.setUint32(20, 1, true);
    let offset = 24;
    const bytes = new Uint8Array(buf);
    for (const p of packets) {
      view.setUint32(offset, p.ts_sec, true);
      view.setUint32(offset + 4, p.ts_usec, true);
      view.setUint32(offset + 8, p.data.length, true);
      view.setUint32(offset + 12, p.orig_len ?? p.data.length, true);
      offset += 16;
      bytes.set(p.data, offset);
      offset += p.data.length;
    }
    return buf;
  }

  function ipToString(b, o) { return `${b[o]}.${b[o+1]}.${b[o+2]}.${b[o+3]}`; }
  function ipToInt(ipStr) {
    const parts = ipStr.split(".").map(Number);
    return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
  }

  function parsePacket(data) {
    const parsed = { valid:false, hasTcp:false, hasUdp:false, vlanTags:0, srcIp:"", destIp:"", protocol:0,
                      srcPort:0, destPort:0, payloadOffset:0, payloadLength:0 };
    if (data.length < 14) return parsed;
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);

    let offset = 12;
    let ethertype = view.getUint16(offset, false);
    offset += 2;
    let vlanCount = 0;
    while ((ethertype === 0x8100 || ethertype === 0x88A8) && vlanCount < 2 && data.length >= offset + 4) {
      ethertype = view.getUint16(offset + 2, false);
      offset += 4;
      vlanCount++;
    }
    parsed.valid = true;
    parsed.vlanTags = vlanCount;
    if (ethertype !== 0x0800) return parsed;

    const ipStart = offset;
    if (data.length < ipStart + 20) return parsed;
    const versionIhl = data[ipStart];
    if ((versionIhl >> 4) !== 4) return parsed;
    const ihl = (versionIhl & 0x0f) * 4;
    if (ihl < 20 || data.length < ipStart + ihl) return parsed;

    parsed.protocol = data[ipStart + 9];
    parsed.srcIp = ipToString(data, ipStart + 12);
    parsed.destIp = ipToString(data, ipStart + 16);

    const t = ipStart + ihl;
    const totalLen = view.getUint16(ipStart + 2, false);
    const ipPayloadEnd = totalLen >= ihl ? Math.min(data.length, ipStart + totalLen) : data.length;

    if (parsed.protocol === 6 && data.length >= t + 20) {
      parsed.hasTcp = true;
      parsed.srcPort = view.getUint16(t, false);
      parsed.destPort = view.getUint16(t + 2, false);
      const dOff = (data[t + 12] >> 4) * 4;
      if (dOff < 20) return parsed;
      parsed.payloadOffset = t + dOff;
      const end = Math.min(data.length, ipPayloadEnd);
      parsed.payloadLength = Math.max(0, end - parsed.payloadOffset);
    } else if (parsed.protocol === 17 && data.length >= t + 8) {
      parsed.hasUdp = true;
      parsed.srcPort = view.getUint16(t, false);
      parsed.destPort = view.getUint16(t + 2, false);
      parsed.payloadOffset = t + 8;
      const end = Math.min(data.length, ipPayloadEnd);
      parsed.payloadLength = Math.max(0, end - parsed.payloadOffset);
    }
    return parsed;
  }

  function extractSni(payload) {
    try {
      if (payload.length < 6 || payload[0] !== 0x16 || payload[5] !== 0x01) return null;
      const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
      let o = 43;
      if (o >= payload.length) return null;
      o += 1 + payload[o];
      if (o + 2 > payload.length) return null;
      const cipherLen = view.getUint16(o, false); o += 2 + cipherLen;
      if (o + 1 > payload.length) return null;
      o += 1 + payload[o];
      if (o + 2 > payload.length) return null;
      const extLen = view.getUint16(o, false); o += 2;
      const extEnd = o + extLen;
      while (o + 4 <= extEnd && o + 4 <= payload.length) {
        const extType = view.getUint16(o, false);
        const extDataLen = view.getUint16(o + 2, false);
        o += 4;
        if (extType === 0x0000) {
          if (o + 5 > payload.length) return null;
          const sniLen = view.getUint16(o + 3, false);
          const nameStart = o + 5;
          if (nameStart + sniLen > payload.length) return null;
          return new TextDecoder("ascii").decode(payload.slice(nameStart, nameStart + sniLen));
        }
        o += extDataLen;
      }
      return null;
    } catch (e) { return null; }
  }

  function extractHttpHost(payload) {
    const text = new TextDecoder("utf-8", { fatal:false }).decode(payload);
    if (!["GET ","POST ","HEAD ","PUT ","DELETE ","OPTIONS "].some(m => text.startsWith(m))) return null;
    const idx = text.indexOf("Host: ");
    if (idx === -1) return null;
    const start = idx + 6;
    let end = text.indexOf("\r\n", start);
    if (end === -1) end = text.length;
    return text.slice(start, end).trim();
  }

  function extractDnsQuery(payload) {
    try {
      if (payload.length < 13) return null;
      let o = 12; const labels = [];
      while (o < payload.length) {
        const len = payload[o];
        if (len === 0) { o += 1; break; }
        o += 1;
        if (o + len > payload.length) return null;
        labels.push(new TextDecoder("ascii").decode(payload.slice(o, o + len)));
        o += len;
      }
      return labels.length ? labels.join(".") : null;
    } catch (e) { return null; }
  }

  // Direction-independent flow key — see file header for why this matters.
  function canonicalKey(srcIp, destIp, srcPort, destPort, protocol) {
    const a = ipToInt(srcIp), b = ipToInt(destIp);
    if (a < b || (a === b && srcPort <= destPort)) {
      return `${srcIp}:${srcPort}-${destIp}:${destPort}-${protocol}`;
    }
    return `${destIp}:${destPort}-${srcIp}:${srcPort}-${protocol}`;
  }

  class RuleManager {
    constructor() { this.blockedIps = new Set(); this.blockedApps = new Set(); this.blockedDomains = []; }
    isBlocked(ipA, ipB, appType, sni) {
      if (this.blockedIps.has(ipA) || this.blockedIps.has(ipB)) return true;
      if (this.blockedApps.has(appType)) return true;
      if (sni) { const s = sni.toLowerCase(); for (const d of this.blockedDomains) if (d && s.includes(d)) return true; }
      return false;
    }
  }

  function runEngine(packets, rules) {
    const flows = new Map();
    const stats = { totalPackets:0, totalBytes:0, tcpPackets:0, udpPackets:0, forwarded:0, dropped:0, vlanTaggedPackets:0 };
    const forwardedPackets = [];

    for (const raw of packets) {
      stats.totalPackets++; stats.totalBytes += raw.incl_len;
      const parsed = parsePacket(raw.data);
      if (!parsed.valid || (!parsed.hasTcp && !parsed.hasUdp)) {
        stats.forwarded++; forwardedPackets.push(raw); continue;
      }
      if (parsed.vlanTags) stats.vlanTaggedPackets++;
      parsed.hasTcp ? stats.tcpPackets++ : stats.udpPackets++;

      const key = canonicalKey(parsed.srcIp, parsed.destIp, parsed.srcPort, parsed.destPort, parsed.protocol);
      let flow = flows.get(key);
      if (!flow) { flow = { sni:null, appType:"Unknown", blocked:false, packetCount:0 }; flows.set(key, flow); }
      flow.packetCount++;

      if (!flow.sni && parsed.payloadLength > 0) {
        const payload = raw.data.slice(parsed.payloadOffset, parsed.payloadOffset + parsed.payloadLength);
        let sni = null;
        if (parsed.destPort === 443 && payload.length > 5) sni = extractSni(payload); // single-segment only — see file header
        else if (parsed.destPort === 80) sni = extractHttpHost(payload);
        else if (parsed.destPort === 53 || parsed.srcPort === 53) sni = extractDnsQuery(payload);

        if (sni) { flow.sni = sni; flow.appType = sniToAppType(sni); }
        else if (parsed.destPort === 443) flow.appType = "HTTPS";
        else if (parsed.destPort === 80) flow.appType = "HTTP";
        else if (parsed.destPort === 53 || parsed.srcPort === 53) flow.appType = "DNS";
      }

      if (!flow.blocked && rules.isBlocked(parsed.srcIp, parsed.destIp, flow.appType, flow.sni)) flow.blocked = true;

      if (flow.blocked) stats.dropped++;
      else { stats.forwarded++; forwardedPackets.push(raw); }
    }

    const appCounts = {};
    for (const f of flows.values()) appCounts[f.appType] = (appCounts[f.appType]||0) + f.packetCount;
    const total = Object.values(appCounts).reduce((a,b)=>a+b,0) || 1;
    const appBreakdown = Object.entries(appCounts)
      .map(([app,count]) => ({ app, count, percent: Math.round((count/total)*1000)/10, blocked: rules.blockedApps.has(app) }))
      .sort((a,b) => b.count - a.count);

    const seen = new Set(); const detectedDomains = [];
    for (const f of flows.values()) if (f.sni && !seen.has(f.sni)) { seen.add(f.sni); detectedDomains.push({ sni:f.sni, appType:f.appType, blocked:f.blocked }); }

    return { stats, appBreakdown, detectedDomains, forwardedPackets };
  }

  return {
    APP_PATTERNS, COMMON_APPS, sniToAppType, parsePcap, writePcap, parsePacket,
    extractSni, extractHttpHost, extractDnsQuery, canonicalKey, ipToInt,
    RuleManager, runEngine,
  };
});
