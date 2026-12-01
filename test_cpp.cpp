// tests/test_cpp.cpp — assertion-based tests against the real engine code.
//
// Build:  g++ -std=c++17 -O2 -pthread -o test_cpp tests/test_cpp.cpp
// Run:    ./test_cpp
//
// Uses the same #define-main trick as trace_demo.cpp to reuse dpi_engine.cpp's
// classes directly, rather than re-implementing test doubles.

#define main dpi_engine_original_main
#include "../dpi_engine.cpp"
#undef main

#include <cassert>
#include <random>
#include <cstdio>

static int g_passed = 0, g_failed = 0;
#define CHECK(name, cond) do { \
    if (cond) { std::cout << "  PASS: " << name << "\n"; g_passed++; } \
    else { std::cout << "  FAIL: " << name << "\n"; g_failed++; } \
} while (0)

// ---------------- packet-building helpers ----------------

static std::vector<uint8_t> ethHdr(const std::string& dstMac, const std::string& srcMac, uint16_t ethertype) {
    std::vector<uint8_t> out;
    auto pushMac = [&](const std::string& mac) {
        std::stringstream ss(mac); std::string byteStr;
        while (std::getline(ss, byteStr, ':')) out.push_back((uint8_t)std::stoi(byteStr, nullptr, 16));
    };
    pushMac(dstMac); pushMac(srcMac);
    out.push_back((ethertype >> 8) & 0xff); out.push_back(ethertype & 0xff);
    return out;
}
static std::vector<uint8_t> ipv4Hdr(const std::string& src, const std::string& dst, uint8_t proto, size_t payloadLen) {
    std::vector<uint8_t> out(20, 0);
    out[0] = 0x45;
    uint16_t totalLen = 20 + (uint16_t)payloadLen;
    out[2] = (totalLen >> 8) & 0xff; out[3] = totalLen & 0xff;
    out[8] = 64; out[9] = proto;
    auto pushIp = [&](const std::string& ip, size_t offset) {
        std::stringstream ss(ip); std::string part; size_t i = offset;
        while (std::getline(ss, part, '.')) out[i++] = (uint8_t)std::stoi(part);
    };
    pushIp(src, 12); pushIp(dst, 16);
    return out;
}
static std::vector<uint8_t> tcpHdr(uint16_t sport, uint16_t dport, uint32_t seq, uint32_t ack, uint8_t flags) {
    std::vector<uint8_t> out(20, 0);
    out[0] = (sport >> 8) & 0xff; out[1] = sport & 0xff;
    out[2] = (dport >> 8) & 0xff; out[3] = dport & 0xff;
    out[4] = (seq>>24)&0xff; out[5] = (seq>>16)&0xff; out[6] = (seq>>8)&0xff; out[7] = seq&0xff;
    out[8] = (ack>>24)&0xff; out[9] = (ack>>16)&0xff; out[10] = (ack>>8)&0xff; out[11] = ack&0xff;
    out[12] = 5 << 4; out[13] = flags;
    out[14] = 0x20; out[15] = 0x00; // window
    return out;
}
static std::vector<uint8_t> concatAll(std::initializer_list<std::vector<uint8_t>> parts) {
    std::vector<uint8_t> out;
    for (auto& p : parts) out.insert(out.end(), p.begin(), p.end());
    return out;
}
static std::vector<uint8_t> tlsClientHello(const std::string& sni) {
    std::vector<uint8_t> sniBytes(sni.begin(), sni.end());
    std::vector<uint8_t> entry = {0};
    entry.push_back((sniBytes.size() >> 8) & 0xff); entry.push_back(sniBytes.size() & 0xff);
    entry.insert(entry.end(), sniBytes.begin(), sniBytes.end());
    std::vector<uint8_t> list = {(uint8_t)((entry.size()>>8)&0xff), (uint8_t)(entry.size()&0xff)};
    list.insert(list.end(), entry.begin(), entry.end());
    std::vector<uint8_t> sniExt = {0x00,0x00, (uint8_t)((list.size()>>8)&0xff), (uint8_t)(list.size()&0xff)};
    sniExt.insert(sniExt.end(), list.begin(), list.end());
    std::vector<uint8_t> extensions = sniExt;
    std::vector<uint8_t> extData = {(uint8_t)((extensions.size()>>8)&0xff), (uint8_t)(extensions.size()&0xff)};
    extData.insert(extData.end(), extensions.begin(), extensions.end());

    std::vector<uint8_t> body = {0x03, 0x03};
    for (int i=0;i<32;i++) body.push_back(0);
    body.push_back(0); // session id len
    body.insert(body.end(), {0x00,0x02,0x00,0x2f}); // cipher suites
    body.insert(body.end(), {0x01,0x00}); // compression
    body.insert(body.end(), extData.begin(), extData.end());

    std::vector<uint8_t> handshake = {0x01, (uint8_t)((body.size()>>16)&0xff), (uint8_t)((body.size()>>8)&0xff), (uint8_t)(body.size()&0xff)};
    handshake.insert(handshake.end(), body.begin(), body.end());
    std::vector<uint8_t> record = {0x16, 0x03, 0x01, (uint8_t)((handshake.size()>>8)&0xff), (uint8_t)(handshake.size()&0xff)};
    record.insert(record.end(), handshake.begin(), handshake.end());
    return record;
}

static void writeTestPcap(const std::string& path, const std::vector<std::vector<uint8_t>>& packets) {
    PcapWriter w; w.open(path);
    uint32_t ts = 1700000000;
    for (auto& pkt : packets) {
        PcapPacketHeader h{ts++, 0, (uint32_t)pkt.size(), (uint32_t)pkt.size()};
        w.writePacket(h, pkt.data(), pkt.size());
    }
    w.close();
}

// ---------------- tests ----------------

static void test_canonical_tuple() {
    std::cout << "canonical five-tuple:\n";
    FiveTuple t1 = canonicalFiveTuple("10.0.0.1", "10.0.0.2", 5000, 443, 6);
    FiveTuple t2 = canonicalFiveTuple("10.0.0.2", "10.0.0.1", 443, 5000, 6);
    CHECK("both directions produce the same key", t1 == t2);
}

static void test_bidirectional_blocking() {
    std::cout << "\nbidirectional blocking:\n";
    std::string clientIp = "10.0.0.5", serverIp = "93.184.216.34";
    uint16_t clientPort = 55000, serverPort = 443;

    auto tls = tlsClientHello("example.org");
    auto pktOut = concatAll({
        ethHdr("aa:aa:aa:aa:aa:aa","bb:bb:bb:bb:bb:bb",0x0800),
        ipv4Hdr(clientIp, serverIp, 6, tcpHdr(clientPort,serverPort,1000,0,0x18).size() + tls.size()),
        tcpHdr(clientPort, serverPort, 1000, 0, 0x18), tls});
    auto pktIn = concatAll({
        ethHdr("bb:bb:bb:bb:bb:bb","aa:aa:aa:aa:aa:aa",0x0800),
        ipv4Hdr(serverIp, clientIp, 6, tcpHdr(serverPort,clientPort,2000,1001,0x10).size()),
        tcpHdr(serverPort, clientPort, 2000, 1001, 0x10)});

    writeTestPcap("/tmp/cpp_test_bidir.pcap", {pktOut, pktIn});

    RuleManager rules;
    rules.blockIp(serverIp);
    DPIEngine engine(rules, 1, true, false);
    engine.process("/tmp/cpp_test_bidir.pcap", "/tmp/cpp_test_bidir_out.pcap");

    CHECK("both directions dropped", engine.dropped() == 2 && engine.forwarded() == 0);
    CHECK("exactly one merged flow", engine.flowCount() == 1);
}

static void test_reassembly() {
    std::cout << "\nTCP reassembly:\n";
    std::string sniHost = "reassembled-example.com";
    auto full = tlsClientHello(sniHost);
    size_t mid = full.size() / 2;
    std::vector<uint8_t> part1(full.begin(), full.begin()+mid), part2(full.begin()+mid, full.end());

    std::string cIp = "10.0.0.9", sIp = "203.0.113.5";
    uint16_t cPort = 55123, sPort = 443;

    auto seg1 = concatAll({
        ethHdr("aa:aa:aa:aa:aa:aa","bb:bb:bb:bb:bb:bb",0x0800),
        ipv4Hdr(cIp, sIp, 6, tcpHdr(cPort,sPort,1000,0,0x18).size()+part1.size()),
        tcpHdr(cPort, sPort, 1000, 0, 0x18), part1});
    auto seg2 = concatAll({
        ethHdr("aa:aa:aa:aa:aa:aa","bb:bb:bb:bb:bb:bb",0x0800),
        ipv4Hdr(cIp, sIp, 6, tcpHdr(cPort,sPort,1000+(uint32_t)part1.size(),0,0x18).size()+part2.size()),
        tcpHdr(cPort, sPort, 1000+(uint32_t)part1.size(), 0, 0x18), part2});

    writeTestPcap("/tmp/cpp_test_reasm.pcap", {seg1, seg2});

    RuleManager rules;
    DPIEngine engine(rules, 1, true, false);
    engine.process("/tmp/cpp_test_reasm.pcap", "/tmp/cpp_test_reasm_out.pcap");
    CHECK("exactly one flow", engine.flowCount() == 1);
    CHECK("forwarded both segments (nothing blocked)", engine.forwarded() == 2);
}

static void test_netflix_classification() {
    std::cout << "\nclassification regression:\n";
    CHECK("netflix.com -> Netflix", sniToAppType("www.netflix.com") == AppType::NETFLIX);
    CHECK("twitter.com -> Twitter", sniToAppType("twitter.com") == AppType::TWITTER);
    CHECK("x.com -> Twitter", sniToAppType("x.com") == AppType::TWITTER);
}

static void test_fuzz() {
    std::cout << "\nfuzz smoke test:\n";
    std::mt19937 rng(1234);
    std::uniform_int_distribution<int> lenDist(0, 200), byteDist(0, 255);
    std::vector<std::vector<uint8_t>> packets;
    for (int i = 0; i < 300; i++) {
        int len = lenDist(rng);
        std::vector<uint8_t> pkt(len);
        for (auto& b : pkt) b = (uint8_t)byteDist(rng);
        packets.push_back(pkt);
    }
    writeTestPcap("/tmp/cpp_test_fuzz.pcap", packets);
    RuleManager rules;
    DPIEngine engine(rules, 1, true, false);
    bool crashed = false;
    try {
        engine.process("/tmp/cpp_test_fuzz.pcap", "/tmp/cpp_test_fuzz_out.pcap");
    } catch (...) {
        crashed = true;
    }
    CHECK("300 random/malformed packets processed without crashing", !crashed);
}

static void test_threading_determinism() {
    std::cout << "\nthreading determinism (1 vs 8 threads, same output):\n";
    // Build ~20 flows so there's something to actually shard.
    std::vector<std::vector<uint8_t>> packets;
    for (int i = 0; i < 20; i++) {
        std::string cIp = "10.0." + std::to_string(i / 250) + "." + std::to_string(i % 250 + 1);
        std::string sIp = "93.184." + std::to_string(i) + ".10";
        std::string sni = "site" + std::to_string(i) + ".example.com";
        auto tls = tlsClientHello(sni);
        auto pkt = concatAll({
            ethHdr("aa:aa:aa:aa:aa:aa","bb:bb:bb:bb:bb:bb",0x0800),
            ipv4Hdr(cIp, sIp, 6, tcpHdr(50000+i,443,1000,0,0x18).size()+tls.size()),
            tcpHdr(50000+i, 443, 1000, 0, 0x18), tls});
        packets.push_back(pkt);
    }
    writeTestPcap("/tmp/cpp_test_threads.pcap", packets);

    RuleManager rules;
    rules.blockApp("YouTube"); // won't match anything here, just exercising the path

    DPIEngine e1(rules, 1, true, false);
    e1.process("/tmp/cpp_test_threads.pcap", "/tmp/cpp_out_t1.pcap");
    DPIEngine e8(rules, 8, true, false);
    e8.process("/tmp/cpp_test_threads.pcap", "/tmp/cpp_out_t8.pcap");

    CHECK("same forwarded count at 1 vs 8 threads", e1.forwarded() == e8.forwarded());
    CHECK("same dropped count at 1 vs 8 threads", e1.dropped() == e8.dropped());
    CHECK("same flow count at 1 vs 8 threads", e1.flowCount() == e8.flowCount());

    // byte-identical output files
    std::ifstream f1("/tmp/cpp_out_t1.pcap", std::ios::binary);
    std::ifstream f8("/tmp/cpp_out_t8.pcap", std::ios::binary);
    std::vector<char> b1((std::istreambuf_iterator<char>(f1)), std::istreambuf_iterator<char>());
    std::vector<char> b8((std::istreambuf_iterator<char>(f8)), std::istreambuf_iterator<char>());
    CHECK("output pcap byte-identical at 1 vs 8 threads", b1 == b8);
}

int main() {
    test_canonical_tuple();
    test_bidirectional_blocking();
    test_reassembly();
    test_netflix_classification();
    test_fuzz();
    test_threading_determinism();

    std::cout << "\n" << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed > 0 ? 1 : 0;
}
