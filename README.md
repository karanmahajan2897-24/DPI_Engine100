# DPI Engine - Deep Packet Inspection System

> **v1.1.0 — Hardening update.** This build fixes two real correctness bugs
> found during review (flows weren't bidirectional; TLS reassembly assumed
> one packet = one handshake), adds checksum/VLAN/error-handling robustness,
> real multi-threading in the C++ build, and automated tests for all three
> language builds. See [CHANGELOG.md](CHANGELOG.md) for the full list, and
> [section 12](#12-correctness-hardening--known-limitations) below for an
> honest account of what's still not addressed. This is a stronger project
> than the 1.0.0 line — it is still not a production-grade DPI appliance;
> see section 12 before deploying it as one.

## Quick start

```bash
# Python (no dependencies)
python3 generate_test_pcap.py
python3 dpi_engine.py test_dpi.pcap output.pcap --block-app YouTube --block-domain facebook

# C++ (multi-threaded)
g++ -std=c++17 -O2 -pthread -o dpi_engine dpi_engine.cpp
./dpi_engine test_dpi.pcap output.pcap --threads 4 --block-app YouTube

# Tests
pip install pytest && pytest tests/test_python.py -v
g++ -std=c++17 -O2 -pthread -o tests/test_cpp tests/test_cpp.cpp && ./tests/test_cpp
node tests/test_js.js

# Website (static, runs entirely in the browser)
# open website/index.html, or see DEPLOYMENT.md to host it on Vercel
```

This document explains **everything** about this project - from basic networking concepts to the complete code architecture. After reading this, you should understand exactly how packets flow through the system without needing to read the code.

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [The Journey of a Packet (Simple Version)](#5-the-journey-of-a-packet-simple-version)
6. [The Journey of a Packet (Multi-threaded Version)](#6-the-journey-of-a-packet-multi-threaded-version)
7. [Deep Dive: Each Component](#7-deep-dive-each-component)
8. [How SNI Extraction Works](#8-how-sni-extraction-works)
9. [How Blocking Works](#9-how-blocking-works)
10. [Building and Running](#10-building-and-running)
11. [Understanding the Output](#11-understanding-the-output)
12. [Correctness, Hardening & Known Limitations](#12-correctness-hardening--known-limitations)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** is a technology used to examine the contents of network packets as they pass through a checkpoint. Unlike simple firewalls that only look at packet headers (source/destination IP), DPI looks *inside* the packet payload.

### Real-World Uses:
- **ISPs**: Throttle or block certain applications (e.g., BitTorrent)
- **Enterprises**: Block social media on office networks
- **Parental Controls**: Block inappropriate websites
- **Security**: Detect malware or intrusion attempts

### What Our DPI Engine Does:
```
User Traffic (PCAP) → [DPI Engine] → Filtered Traffic (PCAP)
                           ↓
                    - Identifies apps (YouTube, Facebook, etc.)
                    - Blocks based on rules
                    - Generates reports
```

---

## 2. Networking Background

### The Network Stack (Layers)

When you visit a website, data travels through multiple "layers":

```
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS               │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IP addresses (routing)       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local network)│
└─────────────────────────────────────────────────────────┘
```

### A Packet's Structure

Every network packet is like a **Russian nesting doll** - headers wrapped inside headers:

```
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IP Header (20 bytes)                                         │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP Header (20 bytes)                                    │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI                      │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A **connection** (or "flow") is uniquely identified by 5 values:

| Field | Example | Purpose |
|-------|---------|---------|
| Source IP | 192.168.1.100 | Who is sending |
| Destination IP | 172.217.14.206 | Where it's going |
| Source Port | 54321 | Sender's application identifier |
| Destination Port | 443 | Service being accessed (443 = HTTPS) |
| Protocol | TCP (6) | TCP or UDP |

**Why is this important?** 
- All packets with the same 5-tuple belong to the same connection
- If we block one packet of a connection, we should block all of them
- This is how we "track" conversations between computers

### What is SNI?

**Server Name Indication (SNI)** is part of the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:

1. Your browser sends a "Client Hello" message
2. This message includes the domain name in **plaintext** (not encrypted yet!)
3. The server uses this to know which certificate to send

```
TLS Client Hello:
├── Version: TLS 1.2
├── Random: [32 bytes]
├── Cipher Suites: [list]
└── Extensions:
    └── SNI Extension:
        └── Server Name: "www.youtube.com"  ← We extract THIS!
```

**This is the key to DPI**: Even though HTTPS is encrypted, the domain name is visible in the first packet!

---

## 3. Project Overview

### What This Project Does

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│ Wireshark   │     │ DPI Engine  │     │ Output      │
│ Capture     │ ──► │             │ ──► │ PCAP        │
│ (input.pcap)│     │ - Parse     │     │ (filtered)  │
└─────────────┘     │ - Classify  │     └─────────────┘
                    │ - Block     │
                    │ - Report    │
                    └─────────────┘
```

### Two Versions

| Version | File | Use Case |
|---------|------|----------|
| Python (Single-threaded) | `dpi_engine.py` | Learning, small captures, no build step |
| C++ (Single-threaded) | `dpi_engine.cpp` | Faster processing, needs compiling |

> Both files implement the same "simple version" logic described in this
> document. A separate multi-threaded C++ version (load balancers + fast-path
> threads, as described in Section 6) is a possible future extension, not
> included in this build.

---

## 4. File Structure

> **Note:** This build uses a **single-file** version of the engine in each
> language, rather than the split `include/` + `src/` layout described
> conceptually above. Everything (PCAP reader, packet parser, SNI extractor,
> rule manager, and the main orchestrator) lives in one file per language.
> This keeps things simple to compile and run with no missing pieces.

```
dpi-engine/
├── dpi_engine.py               # Full engine, Python (single file, stdlib only)
├── dpi_engine.cpp              # Full engine, C++17 (single file, --threads N)
├── generate_test_pcap.py       # Creates test_dpi.pcap with sample traffic
├── pyproject.toml              # pip packaging (`dpi-engine` console command)
├── tests/
│   ├── test_python.py          # pytest suite
│   ├── test_cpp.cpp            # C++ assertion tests
│   ├── test_js.js              # Node tests for website/core.js
│   └── gen_stress_pcap.py      # Optional stress-capture generator
├── website/                    # Static site (deploy this folder to Vercel)
│   ├── index.html
│   ├── core.js                 # DPI engine in JS (shared with tests/test_js.js)
│   ├── generator.js            # In-browser synthetic PCAP generator
│   └── vercel.json
├── .github/workflows/ci.yml    # Runs all three test suites on push/PR
├── vercel.json                 # Fallback config if you deploy the repo root
├── DEPLOYMENT.md               # GitHub + Vercel steps
├── CHANGELOG.md
├── LICENSE
└── README.md                   # This file
```

Each file is organized internally into the same logical sections named
throughout this document (PCAP reader, packet parser, SNI extractor, rule
manager, engine orchestrator) — just combined into one file instead of split
across `include/` and `src/`.

---

## 5. The Journey of a Packet (Simple Version)

Let's trace a single packet through `main_working.cpp`:

### Step 1: Read PCAP File

```cpp
PcapReader reader;
reader.open("capture.pcap");
```

**What happens:**
1. Open the file in binary mode
2. Read the 24-byte global header (magic number, version, etc.)
3. Verify it's a valid PCAP file

**PCAP File Format:**
```
┌────────────────────────────┐
│ Global Header (24 bytes)   │  ← Read once at start
├────────────────────────────┤
│ Packet Header (16 bytes)   │  ← Timestamp, length
│ Packet Data (variable)     │  ← Actual network bytes
├────────────────────────────┤
│ Packet Header (16 bytes)   │
│ Packet Data (variable)     │
├────────────────────────────┤
│ ... more packets ...       │
└────────────────────────────┘
```

### Step 2: Read Each Packet

```cpp
while (reader.readNextPacket(raw)) {
    // raw.data contains the packet bytes
    // raw.header contains timestamp and length
}
```

**What happens:**
1. Read 16-byte packet header
2. Read N bytes of packet data (N = header.incl_len)
3. Return false when no more packets

### Step 3: Parse Protocol Headers

```cpp
PacketParser::parse(raw, parsed);
```

**What happens (in packet_parser.cpp):**

```
raw.data bytes:
[0-13]   Ethernet Header
[14-33]  IP Header  
[34-53]  TCP Header
[54+]    Payload

After parsing:
parsed.src_mac  = "00:11:22:33:44:55"
parsed.dest_mac = "aa:bb:cc:dd:ee:ff"
parsed.src_ip   = "192.168.1.100"
parsed.dest_ip  = "172.217.14.206"
parsed.src_port = 54321
parsed.dest_port = 443
parsed.protocol = 6 (TCP)
parsed.has_tcp  = true
```

**Parsing the Ethernet Header (14 bytes):**
```
Bytes 0-5:   Destination MAC
Bytes 6-11:  Source MAC
Bytes 12-13: EtherType (0x0800 = IPv4)
```

**Parsing the IP Header (20+ bytes):**
```
Byte 0:      Version (4 bits) + Header Length (4 bits)
Byte 8:      TTL (Time To Live)
Byte 9:      Protocol (6=TCP, 17=UDP)
Bytes 12-15: Source IP
Bytes 16-19: Destination IP
```

**Parsing the TCP Header (20+ bytes):**
```
Bytes 0-1:   Source Port
Bytes 2-3:   Destination Port
Bytes 4-7:   Sequence Number
Bytes 8-11:  Acknowledgment Number
Byte 12:     Data Offset (header length)
Byte 13:     Flags (SYN, ACK, FIN, etc.)
```

### Step 4: Create Five-Tuple and Look Up Flow

```cpp
FiveTuple tuple;
tuple.src_ip = parseIP(parsed.src_ip);
tuple.dst_ip = parseIP(parsed.dest_ip);
tuple.src_port = parsed.src_port;
tuple.dst_port = parsed.dest_port;
tuple.protocol = parsed.protocol;

Flow& flow = flows[tuple];  // Get or create
```

**What happens:**
- The flow table is a hash map: `FiveTuple → Flow`
- If this 5-tuple exists, we get the existing flow
- If not, a new flow is created
- All packets with the same 5-tuple share the same flow

### Step 5: Extract SNI (Deep Packet Inspection)

```cpp
// For HTTPS traffic (port 443)
if (pkt.tuple.dst_port == 443 && pkt.payload_length > 5) {
    auto sni = SNIExtractor::extract(payload, payload_length);
    if (sni) {
        flow.sni = *sni;                    // "www.youtube.com"
        flow.app_type = sniToAppType(*sni); // AppType::YOUTUBE
    }
}
```

**What happens (in sni_extractor.cpp):**

1. **Check if it's a TLS Client Hello:**
   ```
   Byte 0: Content Type = 0x16 (Handshake) ✓
   Byte 5: Handshake Type = 0x01 (Client Hello) ✓
   ```

2. **Navigate to Extensions:**
   ```
   Skip: Version, Random, Session ID, Cipher Suites, Compression
   ```

3. **Find SNI Extension (type 0x0000):**
   ```
   Extension Type: 0x0000 (SNI)
   Extension Length: N
   SNI List Length: M
   SNI Type: 0x00 (hostname)
   SNI Length: L
   SNI Value: "www.youtube.com"  ← FOUND!
   ```

4. **Map SNI to App Type:**
   ```cpp
   // In types.cpp
   if (sni.find("youtube") != std::string::npos) {
       return AppType::YOUTUBE;
   }
   ```

### Step 6: Check Blocking Rules

```cpp
if (rules.isBlocked(tuple.src_ip, flow.app_type, flow.sni)) {
    flow.blocked = true;
}
```

**What happens:**
```cpp
// Check IP blacklist
if (blocked_ips.count(src_ip)) return true;

// Check app blacklist
if (blocked_apps.count(app)) return true;

// Check domain blacklist (substring match)
for (const auto& dom : blocked_domains) {
    if (sni.find(dom) != std::string::npos) return true;
}

return false;
```

### Step 7: Forward or Drop

```cpp
if (flow.blocked) {
    dropped++;
    // Don't write to output
} else {
    forwarded++;
    // Write packet to output file
    output.write(packet_header);
    output.write(packet_data);
}
```

### Step 8: Generate Report

After processing all packets:
```cpp
// Count apps
for (const auto& [tuple, flow] : flows) {
    app_stats[flow.app_type]++;
}

// Print report
"YouTube: 150 packets (15%)"
"Facebook: 80 packets (8%)"
...
```

---

## 6. The Journey of a Packet (Multi-threaded Version)

The multi-threaded version (`dpi_mt.cpp`) adds **parallelism** for high performance:

### Architecture Overview

```
                    ┌─────────────────┐
                    │  Reader Thread  │
                    │  (reads PCAP)   │
                    └────────┬────────┘
                             │
              ┌──────────────┴──────────────┐
              │      hash(5-tuple) % 2      │
              ▼                             ▼
    ┌─────────────────┐           ┌─────────────────┐
    │  LB0 Thread     │           │  LB1 Thread     │
    │  (Load Balancer)│           │  (Load Balancer)│
    └────────┬────────┘           └────────┬────────┘
             │                             │
      ┌──────┴──────┐               ┌──────┴──────┐
      │hash % 2     │               │hash % 2     │
      ▼             ▼               ▼             ▼
┌──────────┐ ┌──────────┐   ┌──────────┐ ┌──────────┐
│FP0 Thread│ │FP1 Thread│   │FP2 Thread│ │FP3 Thread│
│(Fast Path)│ │(Fast Path)│   │(Fast Path)│ │(Fast Path)│
└─────┬────┘ └─────┬────┘   └─────┬────┘ └─────┬────┘
      │            │              │            │
      └────────────┴──────────────┴────────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │   Output Queue        │
              └───────────┬───────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │  Output Writer Thread │
              │  (writes to PCAP)     │
              └───────────────────────┘
```

### Why This Design?

1. **Load Balancers (LBs):** Distribute work across FPs
2. **Fast Paths (FPs):** Do the actual DPI processing
3. **Consistent Hashing:** Same 5-tuple always goes to same FP

**Why consistent hashing matters:**
```
Connection: 192.168.1.100:54321 → 142.250.185.206:443

Packet 1 (SYN):         hash → FP2
Packet 2 (SYN-ACK):     hash → FP2  (same FP!)
Packet 3 (Client Hello): hash → FP2  (same FP!)
Packet 4 (Data):        hash → FP2  (same FP!)

All packets of this connection go to FP2.
FP2 can track the flow state correctly.
```

### Detailed Flow

#### Step 1: Reader Thread

```cpp
// Main thread reads PCAP
while (reader.readNextPacket(raw)) {
    Packet pkt = createPacket(raw);
    
    // Hash to select Load Balancer
    size_t lb_idx = hash(pkt.tuple) % num_lbs;
    
    // Push to LB's queue
    lbs_[lb_idx]->queue().push(pkt);
}
```

#### Step 2: Load Balancer Thread

```cpp
void LoadBalancer::run() {
    while (running_) {
        // Pop from my input queue
        auto pkt = input_queue_.pop();
        
        // Hash to select Fast Path
        size_t fp_idx = hash(pkt.tuple) % num_fps_;
        
        // Push to FP's queue
        fps_[fp_idx]->queue().push(pkt);
    }
}
```

#### Step 3: Fast Path Thread

```cpp
void FastPath::run() {
    while (running_) {
        // Pop from my input queue
        auto pkt = input_queue_.pop();
        
        // Look up flow (each FP has its own flow table)
        Flow& flow = flows_[pkt.tuple];
        
        // Classify (SNI extraction)
        classifyFlow(pkt, flow);
        
        // Check rules
        if (rules_->isBlocked(pkt.tuple.src_ip, flow.app_type, flow.sni)) {
            stats_->dropped++;
        } else {
            // Forward: push to output queue
            output_queue_->push(pkt);
        }
    }
}
```

#### Step 4: Output Writer Thread

```cpp
void outputThread() {
    while (running_ || output_queue_.size() > 0) {
        auto pkt = output_queue_.pop();
        
        // Write to output file
        output_file.write(packet_header);
        output_file.write(pkt.data);
    }
}
```

### Thread-Safe Queue

The magic that makes multi-threading work:

```cpp
template<typename T>
class TSQueue {
    std::queue<T> queue_;
    std::mutex mutex_;
    std::condition_variable not_empty_;
    std::condition_variable not_full_;
    
    void push(T item) {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push(item);
        not_empty_.notify_one();  // Wake up waiting consumer
    }
    
    T pop() {
        std::unique_lock<std::mutex> lock(mutex_);
        not_empty_.wait(lock, [&]{ return !queue_.empty(); });
        T item = queue_.front();
        queue_.pop();
        return item;
    }
};
```

**How it works:**
- `push()`: Producer adds item, signals waiting consumers
- `pop()`: Consumer waits until item available, then takes it
- `mutex`: Only one thread can access at a time
- `condition_variable`: Efficient waiting (no busy-loop)

---

## 7. Deep Dive: Each Component

### pcap_reader.h / pcap_reader.cpp

**Purpose:** Read network captures saved by Wireshark

**Key structures:**
```cpp
struct PcapGlobalHeader {
    uint32_t magic_number;   // 0xa1b2c3d4 identifies PCAP
    uint16_t version_major;  // Usually 2
    uint16_t version_minor;  // Usually 4
    uint32_t snaplen;        // Max packet size captured
    uint32_t network;        // 1 = Ethernet
};

struct PcapPacketHeader {
    uint32_t ts_sec;         // Timestamp (seconds)
    uint32_t ts_usec;        // Timestamp (microseconds)
    uint32_t incl_len;       // Bytes saved in file
    uint32_t orig_len;       // Original packet size
};
```

**Key functions:**
- `open(filename)`: Open PCAP, validate header
- `readNextPacket(raw)`: Read next packet into buffer
- `close()`: Clean up

### packet_parser.h / packet_parser.cpp

**Purpose:** Extract protocol fields from raw bytes

**Key function:**
```cpp
bool PacketParser::parse(const RawPacket& raw, ParsedPacket& parsed) {
    parseEthernet(...);  // Extract MACs, EtherType
    parseIPv4(...);      // Extract IPs, protocol, TTL
    parseTCP(...);       // Extract ports, flags, seq numbers
    // OR
    parseUDP(...);       // Extract ports
}
```

**Important concepts:**

*Network Byte Order:* Network protocols use big-endian (most significant byte first). Your computer might use little-endian. We use `ntohs()` and `ntohl()` to convert:
```cpp
// ntohs = Network TO Host Short (16-bit)
uint16_t port = ntohs(*(uint16_t*)(data + offset));

// ntohl = Network TO Host Long (32-bit)
uint32_t seq = ntohl(*(uint32_t*)(data + offset));
```

### sni_extractor.h / sni_extractor.cpp

**Purpose:** Extract domain names from TLS and HTTP

**For TLS (HTTPS):**
```cpp
std::optional<std::string> SNIExtractor::extract(
    const uint8_t* payload, 
    size_t length
) {
    // 1. Verify TLS record header
    // 2. Verify Client Hello handshake
    // 3. Skip to extensions
    // 4. Find SNI extension (type 0x0000)
    // 5. Extract hostname string
}
```

**For HTTP:**
```cpp
std::optional<std::string> HTTPHostExtractor::extract(
    const uint8_t* payload,
    size_t length
) {
    // 1. Verify HTTP request (GET, POST, etc.)
    // 2. Search for "Host: " header
    // 3. Extract value until newline
}
```

### types.h / types.cpp

**Purpose:** Define data structures used throughout

**FiveTuple:**
```cpp
struct FiveTuple {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
    
    bool operator==(const FiveTuple& other) const;
};
```

**AppType:**
```cpp
enum class AppType {
    UNKNOWN,
    HTTP,
    HTTPS,
    DNS,
    GOOGLE,
    YOUTUBE,
    FACEBOOK,
    // ... more apps
};
```

**sniToAppType function:**
```cpp
AppType sniToAppType(const std::string& sni) {
    if (sni.find("youtube") != std::string::npos) 
        return AppType::YOUTUBE;
    if (sni.find("facebook") != std::string::npos) 
        return AppType::FACEBOOK;
    // ... more patterns
}
```

---

## 8. How SNI Extraction Works

### The TLS Handshake

When you visit `https://www.youtube.com`:

```
┌──────────┐                              ┌──────────┐
│  Browser │                              │  Server  │
└────┬─────┘                              └────┬─────┘
     │                                         │
     │ ──── Client Hello ─────────────────────►│
     │      (includes SNI: www.youtube.com)    │
     │                                         │
     │ ◄─── Server Hello ───────────────────── │
     │      (includes certificate)             │
     │                                         │
     │ ──── Key Exchange ─────────────────────►│
     │                                         │
     │ ◄═══ Encrypted Data ══════════════════► │
     │      (from here on, everything is       │
     │       encrypted - we can't see it)      │
```

**We can only extract SNI from the Client Hello!**

### TLS Client Hello Structure

```
Byte 0:     Content Type = 0x16 (Handshake)
Bytes 1-2:  Version = 0x0301 (TLS 1.0)
Bytes 3-4:  Record Length

-- Handshake Layer --
Byte 5:     Handshake Type = 0x01 (Client Hello)
Bytes 6-8:  Handshake Length

-- Client Hello Body --
Bytes 9-10:  Client Version
Bytes 11-42: Random (32 bytes)
Byte 43:     Session ID Length (N)
Bytes 44 to 44+N: Session ID
... Cipher Suites ...
... Compression Methods ...

-- Extensions --
Bytes X-X+1: Extensions Length
For each extension:
    Bytes: Extension Type (2)
    Bytes: Extension Length (2)
    Bytes: Extension Data

-- SNI Extension (Type 0x0000) --
Extension Type: 0x0000
Extension Length: L
  SNI List Length: M
  SNI Type: 0x00 (hostname)
  SNI Length: K
  SNI Value: "www.youtube.com" ← THE GOAL!
```

### Our Extraction Code (Simplified)

```cpp
std::optional<std::string> SNIExtractor::extract(
    const uint8_t* payload, size_t length
) {
    // Check TLS record header
    if (payload[0] != 0x16) return std::nullopt;  // Not handshake
    if (payload[5] != 0x01) return std::nullopt;  // Not Client Hello
    
    size_t offset = 43;  // Skip to session ID
    
    // Skip Session ID
    uint8_t session_len = payload[offset];
    offset += 1 + session_len;
    
    // Skip Cipher Suites
    uint16_t cipher_len = readUint16BE(payload + offset);
    offset += 2 + cipher_len;
    
    // Skip Compression Methods
    uint8_t comp_len = payload[offset];
    offset += 1 + comp_len;
    
    // Read Extensions Length
    uint16_t ext_len = readUint16BE(payload + offset);
    offset += 2;
    
    // Search for SNI extension
    size_t ext_end = offset + ext_len;
    while (offset + 4 <= ext_end) {
        uint16_t ext_type = readUint16BE(payload + offset);
        uint16_t ext_data_len = readUint16BE(payload + offset + 2);
        offset += 4;
        
        if (ext_type == 0x0000) {  // SNI!
            // Parse SNI structure
            uint16_t sni_len = readUint16BE(payload + offset + 3);
            return std::string(
                (char*)(payload + offset + 5), 
                sni_len
            );
        }
        
        offset += ext_data_len;
    }
    
    return std::nullopt;  // SNI not found
}
```

---

## 9. How Blocking Works

### Rule Types

| Rule Type | Example | What it Blocks |
|-----------|---------|----------------|
| IP | `192.168.1.50` | All traffic from this source |
| App | `YouTube` | All YouTube connections |
| Domain | `tiktok` | Any SNI containing "tiktok" |

### The Blocking Flow

```
Packet arrives
      │
      ▼
┌─────────────────────────────────┐
│ Is source IP in blocked list?  │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Is app type in blocked list?   │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Does SNI match blocked domain? │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
            FORWARD
```

### Flow-Based Blocking

**Important:** We block at the *flow* level, not packet level.

```
Connection to YouTube:
  Packet 1 (SYN)           → No SNI yet, FORWARD
  Packet 2 (SYN-ACK)       → No SNI yet, FORWARD  
  Packet 3 (ACK)           → No SNI yet, FORWARD
  Packet 4 (Client Hello)  → SNI: www.youtube.com
                           → App: YOUTUBE (blocked!)
                           → Mark flow as BLOCKED
                           → DROP this packet
  Packet 5 (Data)          → Flow is BLOCKED → DROP
  Packet 6 (Data)          → Flow is BLOCKED → DROP
  ...all subsequent packets → DROP
```

**Why this approach?**
- We can't identify the app until we see the Client Hello
- Once identified, we block all future packets of that flow
- The connection will fail/timeout on the client

---

## 10. Building and Running

### Prerequisites

- **macOS/Linux/Windows** with a C++17 compiler (for the C++ version)
- **Python 3** (for the Python version)
- **g++** or **clang++**
- No external libraries needed!

All commands below assume your terminal's current folder contains
`dpi_engine.py`, `dpi_engine.cpp`, and `generate_test_pcap.py` (i.e. you're
`cd`'d into the repository root, `dpi-engine/`, from Section 4). If a command says
"No such file or directory," run `ls` (Mac/Linux) or `dir` (Windows) first
to confirm you're in the right folder and the file is actually there.

### Step 1: Create Test Data

Both versions need a `.pcap` file to read. Generate one with:

```bash
python3 generate_test_pcap.py
# Creates test_dpi.pcap with sample traffic (YouTube, Facebook, GitHub, etc.)
```

### Step 2a: Running the Python Version

No build step needed — just run it directly:

```bash
python3 dpi_engine.py test_dpi.pcap output.pcap
```

**With blocking:**
```bash
python3 dpi_engine.py test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook
```

### Step 2b: Building and Running the C++ Version

**Build:**
```bash
g++ -std=c++17 -O2 -pthread -o dpi_engine dpi_engine.cpp
```
(`-pthread` is required now — the C++ build has real multi-threading, see below.)

**Run:**
```bash
./dpi_engine test_dpi.pcap output.pcap
```

**With blocking:**
```bash
./dpi_engine test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook
```

> Windows note: after building, run `dpi_engine.exe` instead of `./dpi_engine`.

### Step 3: Hardening flags (both builds, unless noted)

| Flag | Effect |
|---|---|
| `--rules-file PATH` | Load rules from a text file (`app:X`, `ip:X`, `domain:X` per line) |
| `--report-file PATH` | Save the human-readable report to a file |
| `--json-report PATH` | Save a machine-readable JSON report |
| `--quiet` | Suppress log lines, print only the final report |
| `--no-checksum-check` | Skip checksum computation (small perf gain, loses the diagnostic counter) |
| `--fail-closed` | Drop packets that hit a parse error, instead of the default fail-open (forward) |
| `--threads N` | **C++ only** — real parallelism via flow-hash sharding (see section 12). On the Python CLI this flag is accepted for parity but is a no-op (prints a note) — Python's GIL means extra threads wouldn't parallelize this CPU-bound work anyway. |
| `--version` | Print the version and exit |

Example using several at once:
```bash
./dpi_engine test_dpi.pcap output.pcap --threads 4 --block-app YouTube \
    --json-report report.json --fail-closed
```

### Multi-threaded Version

Real multi-threading now exists in the C++ build via `--threads N` — packets
are sharded across worker threads by a hash of their canonical five-tuple,
so every packet belonging to a given flow always lands on the same thread
(no locks needed, no cross-thread races). Verified to produce byte-identical
output regardless of thread count from 1 to 16 (see `tests/test_cpp.cpp`).
This is a simpler design than the load-balancer/fast-path pipeline sketched
in section 6 below — section 6 is now historical/conceptual, describing an
architecture that was never built; what's actually implemented is the
flow-hash-sharding design described here and in section 12.

---

## 11. Understanding the Output

### Sample Output

```
╔══════════════════════════════════════════════════════════════╗
║              DPI ENGINE v2.0 (Multi-threaded)                 ║
╠══════════════════════════════════════════════════════════════╣
║ Load Balancers:  2    FPs per LB:  2    Total FPs:  4        ║
╚══════════════════════════════════════════════════════════════╝

[Rules] Blocked app: YouTube
[Rules] Blocked IP: 192.168.1.50

[Reader] Processing packets...
[Reader] Done reading 77 packets

╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                        ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:                77                              ║
║ Total Bytes:                5738                              ║
║ TCP Packets:                  73                              ║
║ UDP Packets:                   4                              ║
╠══════════════════════════════════════════════════════════════╣
║ Forwarded:                    69                              ║
║ Dropped:                       8                              ║
╠══════════════════════════════════════════════════════════════╣
║ THREAD STATISTICS                                             ║
║   LB0 dispatched:             53                              ║
║   LB1 dispatched:             24                              ║
║   FP0 processed:              53                              ║
║   FP1 processed:               0                              ║
║   FP2 processed:               0                              ║
║   FP3 processed:              24                              ║
╠══════════════════════════════════════════════════════════════╣
║                   APPLICATION BREAKDOWN                       ║
╠══════════════════════════════════════════════════════════════╣
║ HTTPS                39  50.6% ##########                     ║
║ Unknown              16  20.8% ####                           ║
║ YouTube               4   5.2% # (BLOCKED)                    ║
║ DNS                   4   5.2% #                              ║
║ Facebook              3   3.9%                                ║
║ ...                                                           ║
╚══════════════════════════════════════════════════════════════╝

[Detected Domains/SNIs]
  - www.youtube.com -> YouTube
  - www.facebook.com -> Facebook
  - www.google.com -> Google
  - github.com -> GitHub
  ...
```

### What Each Section Means

| Section | Meaning |
|---------|---------|
| Configuration | Number of threads created |
| Rules | Which blocking rules are active |
| Total Packets | Packets read from input file |
| Forwarded | Packets written to output file |
| Dropped | Packets blocked (not written) |
| Thread Statistics | Work distribution across threads |
| Application Breakdown | Traffic classification results |
| Detected SNIs | Actual domain names found |

---

## 12. Extending the Project

### Ideas for Improvement

1. **Add More App Signatures**
   ```cpp
   // In types.cpp
   if (sni.find("twitch") != std::string::npos)
       return AppType::TWITCH;
   ```

2. **Add Bandwidth Throttling**
   ```cpp
   // Instead of DROP, delay packets
   if (shouldThrottle(flow)) {
       std::this_thread::sleep_for(10ms);
   }
   ```

3. **Add Live Statistics Dashboard**
   ```cpp
   // Separate thread printing stats every second
   void statsThread() {
       while (running) {
           printStats();
           sleep(1);
       }
   }
   ```

4. **Add QUIC/HTTP3 Support**
   - QUIC uses UDP on port 443
   - SNI is in the Initial packet (encrypted differently)

5. **Add Persistent Rules**
   - Save rules to file
   - Load on startup

---

## 12. Correctness, Hardening & Known Limitations

This section exists because an earlier, informal review of this project
(v1.0.0) turned up real problems, and the honest thing to do is document
what got fixed, how it was verified, and — just as importantly — what
still hasn't been addressed. "Industry ready" is a high bar; this section
is here so nobody mistakes this hardening pass for having fully cleared it.

### What was fixed, and how it was verified

| Issue | Fix | Verification |
|---|---|---|
| Flows were per-direction, not per-conversation. Blocking an IP/app/domain could silently only affect one leg of a connection. | Canonical (direction-independent) five-tuple flow key, in all three builds (Python/C++/JS). Blocking rules now check both flow endpoints. | `tests/test_python.py::test_bidirectional_blocking`, `tests/test_cpp.cpp::test_bidirectional_blocking`, `tests/test_js.js` — each hand-builds a request+reply packet pair and confirms blocking one endpoint's IP drops both. |
| `netflix.com` misclassified as Twitter (`x.com` substring collision). | Exact-match/subdomain check for the `x.com` pattern specifically. | Regression tests in all three suites (`test_netflix_is_not_misclassified_as_twitter` / equivalent). |
| SNI extraction assumed one packet = one full TLS Client Hello. Real handshakes routinely span multiple TCP segments and would silently fail to classify. | Python/C++ now reassemble the handshake across segments (bounded to 16KB) with a tri-state parse result (complete / need-more-data / not-a-handshake-at-all). **Not implemented in the browser demo** — documented as a deliberate scope cut, not a silent gap. | `test_tcp_reassembly_across_two_segments` and a 3-segment variant, in both Python and C++ suites. |
| No IP/TCP/UDP checksum validation at all. | Added — but as a **diagnostic counter**, not a drop reason. Locally-captured traffic very often has "invalid" checksums that are actually fine on the wire, because of NIC/kernel checksum offload (the real checksum is computed by hardware *after* libpcap already grabbed the frame). Dropping on that basis would blackhole huge amounts of legitimate traffic. | `test_checksum_mismatch_is_counted_not_dropped`. |
| No VLAN handling. | 802.1Q/QinQ tag unwrapping, up to 2 levels. | `test_vlan_tag_is_unwrapped`. |
| One malformed packet could crash the whole run. | Per-packet try/catch with configurable `--fail-open` (default) / `--fail-closed`. | `test_fail_open_is_the_default`, `test_fail_closed_drops_on_parse_error`, plus a 300-packet random-bytes fuzz smoke test in all three suites. |
| Multi-threading was *documented* (section 6) but never built. | Real `--threads N` in the C++ build: packets sharded by canonical-five-tuple hash across worker threads, so every packet of a flow always lands on the same thread — no locks, no cross-thread flow-state races. | `test_threading_determinism`: runs the same capture at 1 and 8 threads and asserts byte-identical output + identical stats. Manually re-verified up to 16 threads during development. |
| No automated tests existed at all. | `tests/test_python.py` (pytest, 11 tests), `tests/test_cpp.cpp` (13 assertion-based tests), `tests/test_js.js` (11 tests) — 35 tests total, all passing. `.github/workflows/ci.yml` runs all three on push/PR. | Run them yourself: `pytest tests/test_python.py -v`, `g++ ... tests/test_cpp.cpp && ./test_cpp`, `node tests/test_js.js`. |

### An inherent property worth understanding, not a bug

Even with all of the above, **the first packet or two of a blocked flow will
still be forwarded**, before the engine has seen enough of the TLS handshake
to know what app it is. Once the SNI resolves and the flow is marked
blocked, that classification is applied immediately (the very packet that
completes the handshake is itself dropped if it turns out to be blocked) —
but nothing before that point can retroactively be un-sent. This isn't a
flaw specific to this implementation; it's a fundamental property of any
SNI-based inline filter, including commercial ones. If you test this
engine and see a packet or two "leak" from a blocked site before the drop
kicks in, that's expected, not broken.

### Still not addressed

Be direct with yourself about these before considering this "done":

- **No IPv6.** IPv4 only, everywhere.
- **No true TCP reordering.** Reassembly assumes segments arrive in the
  order they were sent. Out-of-order delivery or retransmissions aren't
  handled — a real inline system would need sequence-number-based
  reassembly (and would need to handle overlapping/duplicate segments,
  which is a genuinely gnarly problem — see any TCP reassembly CVE history
  for why).
- **Whole capture loaded into memory.** Needed so work could be sharded
  across threads by canonical flow. Trades away streaming/low-memory
  operation — a multi-gigabyte capture will use a multi-gigabyte-scale
  amount of RAM.
- **Fuzzing is a smoke test, not real fuzzing.** 300 random-length,
  random-byte packets that must not crash the engine is a floor, not a
  ceiling. Coverage-guided fuzzing (AFL++, libFuzzer) against the parsers
  would find more than this will.
- **Three implementations, one source of truth only for JS.** The browser
  demo's `core.js` is now genuinely shared between the website and its own
  test suite (`tests/test_js.js` imports the literal same file the page
  loads). Python and C++ remain independent implementations of the same
  logic — a future change to the classification rules or flow logic still
  has to be applied by hand in up to three places, and nothing in the build
  enforces that they stay in sync beyond the test suites catching behavioral
  drift *if* someone remembers to run all three.
- **CI is written, not battle-tested.** `.github/workflows/ci.yml` was
  designed carefully and every command in it was run and verified locally,
  but this environment has no way to actually push to GitHub and watch it
  execute on real Actions infrastructure. Treat the first real run as a
  verification step, not an assumption.
- **No performance benchmarking.** No throughput numbers, no comparison
  against line-rate requirements, no comparison against established DPI
  tools (nDPI, Suricata, Zeek) on real-world PCAP corpora.
- **No security review of the parsers themselves** beyond the basic fuzz
  smoke test — a hostile PCAP crafted specifically to exploit the parsing
  logic (as opposed to random bytes) hasn't been tried against this code.

### Bottom line

This is now a **meaningfully more correct and more honestly-documented**
project than the 1.0.0 line: two real bugs are fixed with regression tests
proving it, hardening exists where it plausibly matters, and the
architecture claims in the README match what's actually in the code. It is
still an educational/demonstration project, not a hardened, benchmarked,
production DPI appliance — and the list above is what stands between here
and there.

---

## Summary

This DPI engine demonstrates:

1. **Network Protocol Parsing** - Understanding packet structure
2. **Deep Packet Inspection** - Looking inside encrypted connections
3. **Flow Tracking** - Managing stateful connections
4. **Multi-threaded Architecture** - Scaling with thread pools
5. **Producer-Consumer Pattern** - Thread-safe queues

The key insight is that even HTTPS traffic leaks the destination domain in the TLS handshake, allowing network operators to identify and control application usage.

---

## Questions?

If you have questions about any part of this project, the code is well-commented and follows the same flow described in this document. Start with the simple version (`main_working.cpp`) to understand the concepts, then move to the multi-threaded version (`dpi_mt.cpp`) to see how parallelism is added.

Happy learning! 🚀
