// dpi_engine.cpp — DPI Engine (C++, hardened build) v1.1.0
//
// Changes from 1.0.0 (see CHANGELOG.md):
//   - Canonical (direction-independent) five-tuple flow tracking, so both
//     legs of a conversation share one flow and one block decision.
//   - TLS Client Hello / SNI extraction now reassembles across TCP segments
//     (bounded buffer), instead of assuming one packet = one Client Hello.
//   - IP/TCP/UDP checksum verification as a DIAGNOSTIC counter (see the
//     comment on verifyL4Checksum for why this isn't used to drop packets).
//   - 802.1Q/QinQ VLAN tag unwrapping (up to 2 levels).
//   - Per-packet try/catch hardening with configurable fail-open/fail-closed.
//   - REAL multi-threading via --threads N: packets are sharded across
//     worker threads by a hash of their canonical five-tuple, so every
//     packet belonging to the same flow is guaranteed to land on the same
//     thread (no cross-thread flow-state races, no locks needed). Output
//     order is preserved via an index-addressed decision vector.
//
// Known limitations (see README): no IPv6, reassembly assumes in-order TCP
// segments (no true sequence-number-based reordering), whole capture is
// read into memory up front (trades streaming/low-memory operation for the
// ability to shard work across threads).
//
// Build:
//   g++ -std=c++17 -O2 -pthread -o dpi_engine dpi_engine.cpp

#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <optional>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <algorithm>
#include <cctype>
#include <thread>
#include <stdexcept>

static const std::string VERSION = "1.1.0";

// ============================================================
// AppType
// ============================================================

enum class AppType {
    UNKNOWN, HTTP, HTTPS, DNS, GOOGLE, YOUTUBE,
    FACEBOOK, TIKTOK, TWITTER, INSTAGRAM, NETFLIX, AMAZON, GITHUB
};

std::string appTypeToString(AppType t) {
    switch (t) {
        case AppType::HTTP:      return "HTTP";
        case AppType::HTTPS:     return "HTTPS";
        case AppType::DNS:       return "DNS";
        case AppType::GOOGLE:    return "Google";
        case AppType::YOUTUBE:   return "YouTube";
        case AppType::FACEBOOK:  return "Facebook";
        case AppType::TIKTOK:    return "TikTok";
        case AppType::TWITTER:   return "Twitter";
        case AppType::INSTAGRAM: return "Instagram";
        case AppType::NETFLIX:   return "Netflix";
        case AppType::AMAZON:    return "Amazon";
        case AppType::GITHUB:    return "GitHub";
        default:                 return "Unknown";
    }
}

static std::string toLower(const std::string& s) {
    std::string out = s;
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) { return std::tolower(c); });
    return out;
}

AppType sniToAppType(const std::string& sni) {
    std::string s = toLower(sni);
    auto endsWith = [](const std::string& str, const std::string& suffix) {
        return str.size() >= suffix.size() && str.compare(str.size() - suffix.size(), suffix.size(), suffix) == 0;
    };
    if (s == "x.com" || endsWith(s, ".x.com")) return AppType::TWITTER;

    static const std::vector<std::pair<std::string, AppType>> patterns = {
        {"youtube", AppType::YOUTUBE}, {"ytimg", AppType::YOUTUBE},
        {"facebook", AppType::FACEBOOK}, {"fbcdn", AppType::FACEBOOK},
        {"tiktok", AppType::TIKTOK},
        {"twitter", AppType::TWITTER},
        {"instagram", AppType::INSTAGRAM},
        {"netflix", AppType::NETFLIX},
        {"amazon", AppType::AMAZON},
        {"github", AppType::GITHUB},
        {"google", AppType::GOOGLE},
    };
    for (const auto& [pattern, app] : patterns) if (s.find(pattern) != std::string::npos) return app;
    return AppType::UNKNOWN;
}

// ============================================================
// Five-tuple (canonical / direction-independent)
// ============================================================

static uint32_t ipStrToU32(const std::string& ip) {
    uint8_t octets[4] = {0, 0, 0, 0};
    int idx = 0, val = 0;
    for (char c : ip) {
        if (c == '.') { if (idx < 4) octets[idx++] = (uint8_t)val; val = 0; }
        else if (isdigit((unsigned char)c)) val = val * 10 + (c - '0');
    }
    if (idx < 4) octets[idx] = (uint8_t)val;
    return (static_cast<uint32_t>(octets[0]) << 24) | (static_cast<uint32_t>(octets[1]) << 16) |
           (static_cast<uint32_t>(octets[2]) << 8) | static_cast<uint32_t>(octets[3]);
}

struct FiveTuple {
    uint32_t ip_a = 0, ip_b = 0;
    uint16_t port_a = 0, port_b = 0;
    uint8_t protocol = 0;
    bool operator==(const FiveTuple& o) const {
        return ip_a == o.ip_a && ip_b == o.ip_b && port_a == o.port_a && port_b == o.port_b && protocol == o.protocol;
    }
};
struct FiveTupleHash {
    size_t operator()(const FiveTuple& t) const {
        size_t h = std::hash<uint32_t>()(t.ip_a);
        h ^= std::hash<uint32_t>()(t.ip_b) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint16_t>()(t.port_a) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint16_t>()(t.port_b) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint8_t>()(t.protocol) + 0x9e3779b9 + (h << 6) + (h >> 2);
        return h;
    }
};

// Direction-independent flow key: without this, packet A->B and reply B->A
// land in two different flows, and a block decision on one never affects
// the other. Endpoints are ordered by (ip,port) so both directions of the
// same conversation always produce the same key.
FiveTuple canonicalFiveTuple(const std::string& srcIp, const std::string& dstIp,
                              uint16_t srcPort, uint16_t dstPort, uint8_t protocol) {
    uint32_t a = ipStrToU32(srcIp), b = ipStrToU32(dstIp);
    FiveTuple t;
    t.protocol = protocol;
    if (a < b || (a == b && srcPort <= dstPort)) {
        t.ip_a = a; t.ip_b = b; t.port_a = srcPort; t.port_b = dstPort;
    } else {
        t.ip_a = b; t.ip_b = a; t.port_a = dstPort; t.port_b = srcPort;
    }
    return t;
}

// Directional key (used only for TLS reassembly buffers, which must track
// one specific direction's byte stream, not the canonical/merged flow).
struct DirectionalKey {
    uint32_t srcIp, dstIp; uint16_t srcPort, dstPort;
    bool operator==(const DirectionalKey& o) const {
        return srcIp==o.srcIp && dstIp==o.dstIp && srcPort==o.srcPort && dstPort==o.dstPort;
    }
};
struct DirectionalKeyHash {
    size_t operator()(const DirectionalKey& k) const {
        size_t h = std::hash<uint32_t>()(k.srcIp);
        h ^= std::hash<uint32_t>()(k.dstIp) + 0x9e3779b9 + (h<<6) + (h>>2);
        h ^= std::hash<uint16_t>()(k.srcPort) + 0x9e3779b9 + (h<<6) + (h>>2);
        h ^= std::hash<uint16_t>()(k.dstPort) + 0x9e3779b9 + (h<<6) + (h>>2);
        return h;
    }
};

struct Flow {
    std::optional<std::string> sni;
    AppType app_type = AppType::UNKNOWN;
    bool blocked = false;
    uint64_t packet_count = 0;
    bool reassembly_abandoned = false;
};

struct ParsedPacket {
    bool valid = false, hasTcp = false, hasUdp = false;
    int vlanTags = 0;
    std::string srcIp, destIp;
    uint8_t protocol = 0, ttl = 0;
    uint16_t srcPort = 0, destPort = 0;
    size_t payloadOffset = 0, payloadLength = 0;
    std::optional<bool> ipChecksumValid;
    std::optional<bool> l4ChecksumValid;
};

// ============================================================
// PCAP reader / writer
// ============================================================

static constexpr uint32_t PCAP_MAGIC = 0xa1b2c3d4;

#pragma pack(push, 1)
struct PcapGlobalHeader { uint32_t magic_number; uint16_t version_major, version_minor; int32_t thiszone; uint32_t sigfigs, snaplen, network; };
struct PcapPacketHeader { uint32_t ts_sec, ts_usec, incl_len, orig_len; };
#pragma pack(pop)

struct RawPacket {
    PcapPacketHeader header{};
    std::vector<uint8_t> data;
    size_t index = 0;
};

class PcapReader {
public:
    bool open(const std::string& filename) {
        file_.open(filename, std::ios::binary);
        if (!file_) throw std::runtime_error("Cannot open PCAP file: " + filename);
        PcapGlobalHeader gh{};
        file_.read(reinterpret_cast<char*>(&gh), sizeof(gh));
        if (!file_ || gh.magic_number != PCAP_MAGIC) throw std::runtime_error("Invalid PCAP file: bad magic number");
        return true;
    }
    bool readNextPacket(RawPacket& raw) {
        file_.read(reinterpret_cast<char*>(&raw.header), sizeof(PcapPacketHeader));
        if (!file_) return false;
        raw.data.resize(raw.header.incl_len);
        file_.read(reinterpret_cast<char*>(raw.data.data()), raw.header.incl_len);
        if (!file_) return false;
        return true;
    }
    void close() { file_.close(); }
private:
    std::ifstream file_;
};

class PcapWriter {
public:
    bool open(const std::string& filename, uint32_t snaplen = 65535, uint32_t network = 1) {
        file_.open(filename, std::ios::binary);
        if (!file_) throw std::runtime_error("Cannot open output PCAP file: " + filename);
        PcapGlobalHeader gh{PCAP_MAGIC, 2, 4, 0, 0, snaplen, network};
        file_.write(reinterpret_cast<char*>(&gh), sizeof(gh));
        return true;
    }
    void writePacket(const PcapPacketHeader& header, const uint8_t* data, size_t len) {
        file_.write(reinterpret_cast<const char*>(&header), sizeof(header));
        file_.write(reinterpret_cast<const char*>(data), len);
    }
    void close() { file_.close(); }
private:
    std::ofstream file_;
};

// ============================================================
// Checksum diagnostics
// ============================================================

static uint16_t checksum16(const uint8_t* data, size_t len) {
    uint32_t total = 0;
    size_t i = 0;
    for (; i + 1 < len; i += 2) total += (static_cast<uint32_t>(data[i]) << 8) + data[i + 1];
    if (i < len) total += static_cast<uint32_t>(data[i]) << 8;
    while (total >> 16) total = (total & 0xFFFF) + (total >> 16);
    return static_cast<uint16_t>(total);
}

static bool verifyIpChecksum(const uint8_t* ipHeader, size_t ihl) {
    return checksum16(ipHeader, ihl) == 0xFFFF;
}

// NOTE: on captures taken on the sending host, NIC/kernel checksum offload
// often means the captured bytes show an "invalid" checksum for otherwise
// perfectly fine outgoing packets (the real checksum is computed by hardware
// after libpcap already grabbed the frame). That's why this is surfaced as a
// diagnostic counter in the report rather than used to drop packets — a
// naive "drop on bad checksum" policy would blackhole huge amounts of
// legitimate local-host traffic. It's much more meaningful on captures taken
// from a network TAP/SPAN port rather than the sending host itself.
static std::optional<bool> verifyL4Checksum(const std::string& srcIp, const std::string& dstIp,
                                             uint8_t protocol, const uint8_t* segment, size_t len) {
    if (protocol == 17 && len >= 8 && segment[6] == 0 && segment[7] == 0) {
        return std::nullopt; // UDP checksum "not used" is valid by definition
    }
    std::vector<uint8_t> pseudo;
    uint32_t s = ipStrToU32(srcIp), d = ipStrToU32(dstIp);
    pseudo.push_back((s >> 24) & 0xff); pseudo.push_back((s >> 16) & 0xff);
    pseudo.push_back((s >> 8) & 0xff);  pseudo.push_back(s & 0xff);
    pseudo.push_back((d >> 24) & 0xff); pseudo.push_back((d >> 16) & 0xff);
    pseudo.push_back((d >> 8) & 0xff);  pseudo.push_back(d & 0xff);
    pseudo.push_back(0); pseudo.push_back(protocol);
    pseudo.push_back((len >> 8) & 0xff); pseudo.push_back(len & 0xff);
    std::vector<uint8_t> buf(pseudo);
    buf.insert(buf.end(), segment, segment + len);
    return checksum16(buf.data(), buf.size()) == 0xFFFF;
}

// ============================================================
// Packet parsing (Ethernet + VLAN unwrap, IPv4, TCP/UDP)
// ============================================================

static uint16_t readU16BE(const uint8_t* p) { return (static_cast<uint16_t>(p[0]) << 8) | p[1]; }
static std::string ipToString(const uint8_t* p) {
    std::ostringstream oss;
    oss << (int)p[0] << "." << (int)p[1] << "." << (int)p[2] << "." << (int)p[3];
    return oss.str();
}

class PacketParser {
public:
    static ParsedPacket parse(const std::vector<uint8_t>& raw, bool verifyChecksums) {
        ParsedPacket parsed;
        if (raw.size() < 14) return parsed;
        const uint8_t* data = raw.data();

        size_t offset = 12;
        uint16_t ethertype = readU16BE(data + offset);
        offset += 2;
        int vlanCount = 0;
        while ((ethertype == 0x8100 || ethertype == 0x88A8) && vlanCount < 2 && raw.size() >= offset + 4) {
            ethertype = readU16BE(data + offset + 2);
            offset += 4;
            vlanCount++;
        }
        parsed.valid = true;
        parsed.vlanTags = vlanCount;
        if (ethertype != 0x0800) return parsed; // IPv4 only; see README known limitations

        size_t ipStart = offset;
        if (raw.size() < ipStart + 20) return parsed;

        uint8_t versionIhl = data[ipStart];
        if ((versionIhl >> 4) != 4) return parsed;
        size_t ihl = (versionIhl & 0x0F) * 4;
        if (ihl < 20 || raw.size() < ipStart + ihl) return parsed;

        parsed.ttl = data[ipStart + 8];
        parsed.protocol = data[ipStart + 9];
        parsed.srcIp = ipToString(data + ipStart + 12);
        parsed.destIp = ipToString(data + ipStart + 16);

        if (verifyChecksums) parsed.ipChecksumValid = verifyIpChecksum(data + ipStart, ihl);

        size_t transportStart = ipStart + ihl;
        uint16_t totalLen = readU16BE(data + ipStart + 2);
        size_t ipPayloadEnd = (totalLen >= ihl) ? std::min(raw.size(), ipStart + totalLen) : raw.size();

        if (parsed.protocol == 6 && raw.size() >= transportStart + 20) {
            parsed.hasTcp = true;
            parsed.srcPort = readU16BE(data + transportStart);
            parsed.destPort = readU16BE(data + transportStart + 2);
            size_t dataOffset = (data[transportStart + 12] >> 4) * 4;
            if (dataOffset < 20) return parsed;
            parsed.payloadOffset = transportStart + dataOffset;
            size_t end = std::min(raw.size(), ipPayloadEnd);
            parsed.payloadLength = end > parsed.payloadOffset ? end - parsed.payloadOffset : 0;
            if (verifyChecksums && ipPayloadEnd > transportStart) {
                parsed.l4ChecksumValid = verifyL4Checksum(parsed.srcIp, parsed.destIp, 6,
                                                            data + transportStart, ipPayloadEnd - transportStart);
            }
        } else if (parsed.protocol == 17 && raw.size() >= transportStart + 8) {
            parsed.hasUdp = true;
            parsed.srcPort = readU16BE(data + transportStart);
            parsed.destPort = readU16BE(data + transportStart + 2);
            parsed.payloadOffset = transportStart + 8;
            size_t end = std::min(raw.size(), ipPayloadEnd);
            parsed.payloadLength = end > parsed.payloadOffset ? end - parsed.payloadOffset : 0;
            if (verifyChecksums && ipPayloadEnd > transportStart) {
                parsed.l4ChecksumValid = verifyL4Checksum(parsed.srcIp, parsed.destIp, 17,
                                                            data + transportStart, ipPayloadEnd - transportStart);
            }
        }
        return parsed;
    }
};

// ============================================================
// SNI extraction (tri-state: ok / incomplete / invalid, for reassembly)
// ============================================================

enum class SniStatus { OK, INCOMPLETE, INVALID };

struct SniResult { SniStatus status; std::optional<std::string> sni; };

SniResult extractSniStatus(const std::vector<uint8_t>& payload) {
    const uint8_t* p = payload.data();
    size_t len = payload.size();
    if (len < 6) return {SniStatus::INCOMPLETE, std::nullopt};
    if (p[0] != 0x16) return {SniStatus::INVALID, std::nullopt};
    if (p[5] != 0x01) return {SniStatus::INVALID, std::nullopt};

    uint16_t recordLen = readU16BE(p + 3);
    if (len < 5u + recordLen) return {SniStatus::INCOMPLETE, std::nullopt};

    try {
        size_t offset = 43;
        if (offset >= len) return {SniStatus::INVALID, std::nullopt};

        uint8_t sessionLen = p[offset]; offset += 1 + sessionLen;
        if (offset + 2 > len) return {SniStatus::INVALID, std::nullopt};

        uint16_t cipherLen = readU16BE(p + offset); offset += 2 + cipherLen;
        if (offset + 1 > len) return {SniStatus::INVALID, std::nullopt};

        uint8_t compLen = p[offset]; offset += 1 + compLen;
        if (offset + 2 > len) return {SniStatus::INVALID, std::nullopt};

        uint16_t extLen = readU16BE(p + offset); offset += 2;
        size_t extEnd = offset + extLen;

        while (offset + 4 <= extEnd && offset + 4 <= len) {
            uint16_t extType = readU16BE(p + offset);
            uint16_t extDataLen = readU16BE(p + offset + 2);
            offset += 4;
            if (extType == 0x0000) {
                if (offset + 5 > len) return {SniStatus::INVALID, std::nullopt};
                uint16_t sniLen = readU16BE(p + offset + 3);
                size_t nameStart = offset + 5;
                if (nameStart + sniLen > len) return {SniStatus::INVALID, std::nullopt};
                return {SniStatus::OK, std::string(reinterpret_cast<const char*>(p + nameStart), sniLen)};
            }
            offset += extDataLen;
        }
        return {SniStatus::OK, std::nullopt}; // well-formed, no SNI extension present
    } catch (...) {
        return {SniStatus::INVALID, std::nullopt};
    }
}

class HTTPHostExtractor {
public:
    static std::optional<std::string> extract(const uint8_t* payload, size_t length) {
        static const std::vector<std::string> methods = {"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS "};
        std::string text(reinterpret_cast<const char*>(payload), length);
        bool isHttp = false;
        for (const auto& m : methods) if (text.compare(0, m.size(), m) == 0) { isHttp = true; break; }
        if (!isHttp) return std::nullopt;
        size_t idx = text.find("Host: ");
        if (idx == std::string::npos) return std::nullopt;
        size_t start = idx + 6;
        size_t end = text.find("\r\n", start);
        if (end == std::string::npos) end = text.size();
        return text.substr(start, end - start);
    }
};

class DNSQueryExtractor {
public:
    static std::optional<std::string> extract(const uint8_t* payload, size_t length) {
        if (length < 13) return std::nullopt;
        size_t offset = 12;
        std::vector<std::string> labels;
        while (offset < length) {
            uint8_t l = payload[offset];
            if (l == 0) break;
            offset += 1;
            if (offset + l > length) return std::nullopt;
            labels.emplace_back(reinterpret_cast<const char*>(payload + offset), l);
            offset += l;
        }
        if (labels.empty()) return std::nullopt;
        std::string out;
        for (size_t i = 0; i < labels.size(); i++) { if (i) out += "."; out += labels[i]; }
        return out;
    }
};

// ============================================================
// Rule manager
// ============================================================

class RuleManager {
public:
    void blockIp(const std::string& ip) { blocked_ips_.insert(ip); }
    void blockApp(const std::string& app) { blocked_apps_.insert(toLower(app)); }
    void blockDomain(const std::string& domain) { blocked_domains_.push_back(toLower(domain)); }

    bool isAppBlocked(AppType app) const { return blocked_apps_.count(toLower(appTypeToString(app))) > 0; }

    bool isBlocked(const std::string& ipA, const std::string& ipB, AppType appType,
                   const std::optional<std::string>& sni) const {
        if (blocked_ips_.count(ipA) || blocked_ips_.count(ipB)) return true;
        if (isAppBlocked(appType)) return true;
        if (sni) {
            std::string s = toLower(*sni);
            for (const auto& dom : blocked_domains_) if (s.find(dom) != std::string::npos) return true;
        }
        return false;
    }
    const std::unordered_set<std::string>& blockedApps() const { return blocked_apps_; }
    void loadFromFile(const std::string& path) {
        std::ifstream f(path);
        if (!f) throw std::runtime_error("Cannot open rules file: " + path);
        std::string line;
        int lineno = 0;
        while (std::getline(f, line)) {
            lineno++;
            size_t start = line.find_first_not_of(" \t\r\n");
            if (start == std::string::npos || line[start] == '#') continue;
            line = line.substr(start);
            size_t colon = line.find(':');
            if (colon == std::string::npos) {
                std::cerr << "[Rules] Warning: skipping malformed line " << lineno << " in " << path << "\n";
                continue;
            }
            std::string kind = toLower(line.substr(0, colon));
            std::string value = line.substr(colon + 1);
            while (!value.empty() && (value.back() == '\r' || value.back() == '\n' || value.back() == ' ')) value.pop_back();
            if (kind == "app") { blockApp(value); std::cout << "[Rules] Blocked app: " << value << "\n"; }
            else if (kind == "ip") { blockIp(value); std::cout << "[Rules] Blocked IP: " << value << "\n"; }
            else if (kind == "domain") { blockDomain(value); std::cout << "[Rules] Blocked domain: " << value << "\n"; }
            else std::cerr << "[Rules] Warning: unknown rule type '" << kind << "' on line " << lineno << "\n";
        }
    }
private:
    std::unordered_set<std::string> blocked_ips_, blocked_apps_;
    std::vector<std::string> blocked_domains_;
};

// ============================================================
// Worker context (one per thread; fully independent, no shared mutable
// state with other workers — see canonicalFiveTuple sharding below).
// ============================================================

static constexpr size_t MAX_TLS_REASSEMBLY_BYTES = 16384;

struct WorkerStats {
    uint64_t tcpPackets = 0, udpPackets = 0, forwarded = 0, dropped = 0;
    uint64_t parseErrors = 0, checksumMismatches = 0, vlanTaggedPackets = 0;
};

class Worker {
public:
    explicit Worker(const RuleManager& rules, bool verifyChecksums, bool failClosed)
        : rules_(rules), verifyChecksums_(verifyChecksums), failClosed_(failClosed) {}

    // Processes packets at the given indices (in order), writing true/false
    // into decisions[idx] (true = forward). Only ever touches its own
    // indices, so this is safe to run concurrently with other workers.
    void run(const std::vector<RawPacket>& allPackets, const std::vector<size_t>& myIndices,
             std::vector<uint8_t>& decisions) {
        for (size_t idx : myIndices) {
            try {
                bool forward = processOne(allPackets[idx]);
                decisions[idx] = forward ? 1 : 0;
            } catch (const std::exception&) {
                stats_.parseErrors++;
                decisions[idx] = failClosed_ ? 0 : 1;
            }
        }
    }

    WorkerStats& stats() { return stats_; }
    std::unordered_map<FiveTuple, Flow, FiveTupleHash>& flows() { return flows_; }

private:
    bool processOne(const RawPacket& raw) {
        ParsedPacket parsed = PacketParser::parse(raw.data, verifyChecksums_);
        if (!parsed.valid || (!parsed.hasTcp && !parsed.hasUdp)) return true; // forward non-IP/unparseable

        if (parsed.vlanTags) stats_.vlanTaggedPackets++;
        if ((parsed.ipChecksumValid.has_value() && !*parsed.ipChecksumValid) ||
            (parsed.l4ChecksumValid.has_value() && !*parsed.l4ChecksumValid)) {
            stats_.checksumMismatches++;
        }
        parsed.hasTcp ? stats_.tcpPackets++ : stats_.udpPackets++;

        FiveTuple tuple = canonicalFiveTuple(parsed.srcIp, parsed.destIp, parsed.srcPort, parsed.destPort, parsed.protocol);
        Flow& flow = flows_[tuple];
        flow.packet_count++;

        if (!flow.sni && !flow.reassembly_abandoned && parsed.payloadLength > 0 &&
            parsed.payloadOffset + parsed.payloadLength <= raw.data.size()) {
            const uint8_t* payload = raw.data.data() + parsed.payloadOffset;

            if (parsed.destPort == 443) {
                extractTlsSni(parsed, payload, parsed.payloadLength, flow);
            } else if (parsed.destPort == 80) {
                auto host = HTTPHostExtractor::extract(payload, parsed.payloadLength);
                if (host) { flow.sni = host; flow.app_type = sniToAppType(*host); }
                else flow.app_type = AppType::HTTP;
            } else if (parsed.destPort == 53 || parsed.srcPort == 53) {
                auto q = DNSQueryExtractor::extract(payload, parsed.payloadLength);
                if (q) {
                    AppType mapped = sniToAppType(*q);
                    flow.sni = q;
                    flow.app_type = (mapped != AppType::UNKNOWN) ? mapped : AppType::DNS;
                } else flow.app_type = AppType::DNS;
            }
        }

        if (!flow.blocked && rules_.isBlocked(parsed.srcIp, parsed.destIp, flow.app_type, flow.sni)) {
            flow.blocked = true;
        }

        if (flow.blocked) { stats_.dropped++; return false; }
        stats_.forwarded++;
        return true;
    }

    void extractTlsSni(const ParsedPacket& parsed, const uint8_t* payload, size_t len, Flow& flow) {
        DirectionalKey key{ipStrToU32(parsed.srcIp), ipStrToU32(parsed.destIp), parsed.srcPort, parsed.destPort};
        auto& buf = tlsBuffers_[key];
        buf.insert(buf.end(), payload, payload + len);

        if (buf.size() > MAX_TLS_REASSEMBLY_BYTES) {
            tlsBuffers_.erase(key);
            flow.app_type = AppType::HTTPS;
            flow.reassembly_abandoned = true;
            return;
        }

        SniResult result = extractSniStatus(buf);
        if (result.status == SniStatus::OK) {
            tlsBuffers_.erase(key);
            if (result.sni) { flow.sni = result.sni; flow.app_type = sniToAppType(*result.sni); }
            else flow.app_type = AppType::HTTPS;
        } else if (result.status == SniStatus::INVALID) {
            tlsBuffers_.erase(key);
            flow.app_type = AppType::HTTPS;
            flow.reassembly_abandoned = true;
        }
        // INCOMPLETE: leave buf in tlsBuffers_ and wait for the next segment.
    }

    const RuleManager& rules_;
    bool verifyChecksums_;
    bool failClosed_;
    WorkerStats stats_;
    std::unordered_map<FiveTuple, Flow, FiveTupleHash> flows_;
    std::unordered_map<DirectionalKey, std::vector<uint8_t>, DirectionalKeyHash> tlsBuffers_;
};

// ============================================================
// Engine orchestrator
// ============================================================

class DPIEngine {
public:
    DPIEngine(const RuleManager& rules, int numThreads, bool verifyChecksums, bool failClosed)
        : rules_(rules), numThreads_(std::max(1, numThreads)), verifyChecksums_(verifyChecksums), failClosed_(failClosed) {}

    void process(const std::string& inputFile, const std::string& outputFile) {
        PcapReader reader;
        reader.open(inputFile);
        std::vector<RawPacket> packets;
        RawPacket raw;
        size_t idx = 0;
        while (reader.readNextPacket(raw)) {
            raw.index = idx++;
            packets.push_back(raw);
        }
        reader.close();
        totalPackets_ = packets.size();
        for (const auto& p : packets) totalBytes_ += p.header.incl_len;

        // Shard packet indices across workers by canonical five-tuple hash,
        // so every packet of a given flow always lands on the same worker.
        std::vector<std::vector<size_t>> shards(numThreads_);
        FiveTupleHash hasher;
        for (size_t i = 0; i < packets.size(); i++) {
            ParsedPacket quickParse = PacketParser::parse(packets[i].data, false);
            size_t bucket = 0;
            if (quickParse.valid && (quickParse.hasTcp || quickParse.hasUdp)) {
                FiveTuple t = canonicalFiveTuple(quickParse.srcIp, quickParse.destIp,
                                                   quickParse.srcPort, quickParse.destPort, quickParse.protocol);
                bucket = hasher(t) % numThreads_;
            }
            shards[bucket].push_back(i);
        }

        std::vector<uint8_t> decisions(packets.size(), 1);
        std::vector<std::unique_ptr<Worker>> workers;
        for (int i = 0; i < numThreads_; i++) workers.push_back(std::make_unique<Worker>(rules_, verifyChecksums_, failClosed_));

        if (numThreads_ == 1) {
            workers[0]->run(packets, shards[0], decisions);
        } else {
            std::vector<std::thread> threads;
            for (int i = 0; i < numThreads_; i++) {
                threads.emplace_back([&workers, &packets, &shards, &decisions, i]() {
                    workers[i]->run(packets, shards[i], decisions);
                });
            }
            for (auto& t : threads) t.join();
        }

        // Merge stats and flows from all workers.
        for (auto& w : workers) {
            auto& s = w->stats();
            tcpPackets_ += s.tcpPackets; udpPackets_ += s.udpPackets;
            forwarded_ += s.forwarded; dropped_ += s.dropped;
            parseErrors_ += s.parseErrors; checksumMismatches_ += s.checksumMismatches;
            vlanTaggedPackets_ += s.vlanTaggedPackets;
            for (auto& [tuple, flow] : w->flows()) mergedFlows_.push_back(flow);
        }

        // Write output in ORIGINAL packet order (important: a pcap's packets
        // should stay chronologically ordered for downstream tools).
        PcapWriter writer;
        writer.open(outputFile);
        for (size_t i = 0; i < packets.size(); i++) {
            if (decisions[i]) writer.writePacket(packets[i].header, packets[i].data.data(), packets[i].data.size());
        }
        writer.close();
    }

    void printReport() const {
        std::cout << "\n" << std::string(70, '=') << "\n";
        std::cout << "                      PROCESSING REPORT\n";
        std::cout << std::string(70, '=') << "\n";
        std::cout << "Total Packets:        " << totalPackets_ << "\n";
        std::cout << "Total Bytes:          " << totalBytes_ << "\n";
        std::cout << "TCP Packets:          " << tcpPackets_ << "\n";
        std::cout << "UDP Packets:          " << udpPackets_ << "\n";
        std::cout << "VLAN-tagged Packets:  " << vlanTaggedPackets_ << "\n";
        std::cout << "Checksum Mismatches:  " << checksumMismatches_ << "  (diagnostic only — see README)\n";
        std::cout << "Parse Errors:         " << parseErrors_
                   << (failClosed_ ? "  (fail-closed: dropped)\n" : "  (fail-open: forwarded)\n");
        std::cout << "Threads:              " << numThreads_ << "\n";
        std::cout << std::string(70, '-') << "\n";
        std::cout << "Forwarded:            " << forwarded_ << "\n";
        std::cout << "Dropped:              " << dropped_ << "\n";
        std::cout << std::string(70, '-') << "\n";
        std::cout << "                   APPLICATION BREAKDOWN\n";
        std::cout << std::string(70, '-') << "\n";

        std::unordered_map<std::string, uint64_t> appCounts;
        uint64_t total = 0;
        for (const auto& flow : mergedFlows_) {
            appCounts[appTypeToString(flow.app_type)] += flow.packet_count;
            total += flow.packet_count;
        }
        if (total == 0) total = 1;
        std::vector<std::pair<std::string, uint64_t>> sorted(appCounts.begin(), appCounts.end());
        std::sort(sorted.begin(), sorted.end(), [](auto& a, auto& b) { return a.second > b.second; });
        for (const auto& [name, count] : sorted) {
            double pct = 100.0 * count / total;
            int bars = static_cast<int>(pct / 10.0);
            bool blocked = rules_.blockedApps().count(toLower(name)) > 0;
            std::cout << std::left << std::setw(15) << name << std::right << std::setw(6) << count << "  "
                       << std::fixed << std::setprecision(1) << std::setw(5) << pct << "% "
                       << std::string(bars, '#') << (blocked ? " (BLOCKED)" : "") << "\n";
        }
        std::cout << std::string(70, '=') << "\n\n[Detected Domains/SNIs]\n";
        std::unordered_set<std::string> seen;
        for (const auto& flow : mergedFlows_) {
            if (flow.sni && !seen.count(*flow.sni)) {
                seen.insert(*flow.sni);
                std::cout << "  - " << *flow.sni << " -> " << appTypeToString(flow.app_type) << "\n";
            }
        }
    }

    uint64_t forwarded() const { return forwarded_; }
    uint64_t dropped() const { return dropped_; }
    size_t flowCount() const { return mergedFlows_.size(); }

private:
    const RuleManager& rules_;
    int numThreads_;
    bool verifyChecksums_, failClosed_;
    uint64_t totalPackets_ = 0, totalBytes_ = 0, tcpPackets_ = 0, udpPackets_ = 0;
    uint64_t forwarded_ = 0, dropped_ = 0, parseErrors_ = 0, checksumMismatches_ = 0, vlanTaggedPackets_ = 0;
    std::vector<Flow> mergedFlows_;
};

// ============================================================
// main
// ============================================================

int main(int argc, char* argv[]) {
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--version") {
            std::cout << "dpi-engine " << VERSION << " (C++)\n";
            return 0;
        }
    }

    if (argc < 3) {
        std::cerr << "Usage: " << argv[0] << " <input.pcap> <output.pcap> [--block-app APP] "
                     "[--block-ip IP] [--block-domain DOMAIN] [--rules-file PATH] "
                     "[--threads N] [--no-checksum-check] [--fail-closed] [--version]\n";
        return 1;
    }

    std::string inputFile = argv[1];
    std::string outputFile = argv[2];

    RuleManager rules;
    int numThreads = 1;
    bool verifyChecksums = true;
    bool failClosed = false;

    for (int i = 3; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--block-app" && i + 1 < argc) { rules.blockApp(argv[++i]); std::cout << "[Rules] Blocked app: " << argv[i] << "\n"; }
        else if (arg == "--block-ip" && i + 1 < argc) { rules.blockIp(argv[++i]); std::cout << "[Rules] Blocked IP: " << argv[i] << "\n"; }
        else if (arg == "--block-domain" && i + 1 < argc) { rules.blockDomain(argv[++i]); std::cout << "[Rules] Blocked domain: " << argv[i] << "\n"; }
        else if (arg == "--rules-file" && i + 1 < argc) { rules.loadFromFile(argv[++i]); }
        else if (arg == "--threads" && i + 1 < argc) { numThreads = std::max(1, atoi(argv[++i])); }
        else if (arg == "--no-checksum-check") { verifyChecksums = false; }
        else if (arg == "--fail-closed") { failClosed = true; }
    }

    std::cout << std::string(70, '=') << "\n";
    std::cout << "              DPI ENGINE (C++ " << VERSION << " - hardened build)\n";
    std::cout << std::string(70, '=') << "\n";

    DPIEngine engine(rules, numThreads, verifyChecksums, failClosed);
    try {
        engine.process(inputFile, outputFile);
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }

    engine.printReport();
    return 0;
}
