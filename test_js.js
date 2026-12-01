// tests/test_js.js — run with: node tests/test_js.js
// Tests the SAME core.js file the website loads (no duplicated logic).

const path = require("path");
const DPICore = require(path.join(__dirname, "..", "website", "core.js"));
const { generateTestPcap } = require(path.join(__dirname, "..", "website", "generator.js"));

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { console.log(`  PASS: ${name}`); passed++; }
  else { console.error(`  FAIL: ${name}`); failed++; }
}

console.log("=== JS core engine tests ===\n");

// --- canonical five-tuple ---
console.log("canonical five-tuple:");
const k1 = DPICore.canonicalKey("10.0.0.1", "10.0.0.2", 5000, 443, 6);
const k2 = DPICore.canonicalKey("10.0.0.2", "10.0.0.1", 443, 5000, 6);
check("both directions produce the same key", k1 === k2);

// --- classification regression (netflix/x.com bug) ---
console.log("\nclassification:");
check("netflix.com -> Netflix (not Twitter)", DPICore.sniToAppType("www.netflix.com") === "Netflix");
check("twitter.com -> Twitter", DPICore.sniToAppType("twitter.com") === "Twitter");
check("x.com -> Twitter", DPICore.sniToAppType("x.com") === "Twitter");
check("api.x.com -> Twitter", DPICore.sniToAppType("api.x.com") === "Twitter");

// --- full generated-capture round trip ---
console.log("\nfull generated capture:");
const packets = generateTestPcap();
const buf = DPICore.writePcap(packets);
const reparsed = DPICore.parsePcap(buf);
check("round-trips through writePcap/parsePcap with same count", reparsed.length === packets.length);

const rules = new DPICore.RuleManager();
rules.blockedApps.add("YouTube");
rules.blockedIps.add("192.168.1.50");
rules.blockedDomains.push("facebook");
const result = DPICore.runEngine(reparsed, rules);

check("forwardedPackets.length matches stats.forwarded",
      result.forwardedPackets.length === result.stats.forwarded);

const bySni = Object.fromEntries(result.detectedDomains.map(d => [d.sni, d]));
check("youtube flow is blocked", bySni["www.youtube.com"] && bySni["www.youtube.com"].blocked === true);
check("facebook flow is blocked (domain rule)", bySni["www.facebook.com"] && bySni["www.facebook.com"].blocked === true);
check("github flow is NOT blocked", bySni["github.com"] && bySni["github.com"].blocked === false);

// --- bidirectional blocking with a hand-built two-packet flow ---
console.log("\nbidirectional blocking:");
function ethHeader(dstMac, srcMac, ethertype) {
  const dst = dstMac.split(":").map((h) => parseInt(h, 16));
  const src = srcMac.split(":").map((h) => parseInt(h, 16));
  const buf = new Uint8Array(14);
  buf.set(dst, 0); buf.set(src, 6);
  buf[12] = (ethertype >> 8) & 0xff; buf[13] = ethertype & 0xff;
  return buf;
}
function ipHeader(srcIp, dstIp, protocol, payloadLen) {
  const buf = new Uint8Array(20); const view = new DataView(buf.buffer);
  buf[0] = 0x45; view.setUint16(2, 20 + payloadLen, false);
  view.setUint16(4, 1, false); view.setUint16(6, 0, false);
  buf[8] = 64; buf[9] = protocol; view.setUint16(10, 0, false);
  buf.set(srcIp.split(".").map(Number), 12);
  buf.set(dstIp.split(".").map(Number), 16);
  return buf;
}
function tcpHeader(sport, dport, seq, ack, flags) {
  const buf = new Uint8Array(20); const view = new DataView(buf.buffer);
  view.setUint16(0, sport, false); view.setUint16(2, dport, false);
  view.setUint32(4, seq >>> 0, false); view.setUint32(8, ack >>> 0, false);
  buf[12] = 5 << 4; buf[13] = flags;
  view.setUint16(14, 8192, false);
  return buf;
}
function concat(...arrs) {
  let total = 0; for (const a of arrs) total += a.length;
  const out = new Uint8Array(total); let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}

const clientIp = "10.0.0.5", serverIp = "93.184.216.34";
const clientPort = 55000, serverPort = 443;

const pktOut = concat(
  ethHeader("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb", 0x0800),
  ipHeader(clientIp, serverIp, 6, 20),
  tcpHeader(clientPort, serverPort, 1000, 0, 0x02)
);
const pktIn = concat(
  ethHeader("bb:bb:bb:bb:bb:bb", "aa:aa:aa:aa:aa:aa", 0x0800),
  ipHeader(serverIp, clientIp, 6, 20),
  tcpHeader(serverPort, clientPort, 2000, 1001, 0x12)
);

const biPackets = [
  { ts_sec: 1700000000, ts_usec: 0, incl_len: pktOut.length, orig_len: pktOut.length, data: pktOut },
  { ts_sec: 1700000001, ts_usec: 0, incl_len: pktIn.length, orig_len: pktIn.length, data: pktIn },
];
const biRules = new DPICore.RuleManager();
biRules.blockedIps.add(serverIp);
const biResult = DPICore.runEngine(biPackets, biRules);
check("blocking server IP drops BOTH directions", biResult.stats.dropped === 2 && biResult.stats.forwarded === 0);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
