// Network Traffic Analyzer - detection engine (shared by the CLI and the WebAssembly demo)
// Author: Md Rizwan Karim Lam
#pragma once
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace nta {

// Link-layer types (from the pcap LINKTYPE_* registry)
constexpr int LINK_ETHERNET = 1;
constexpr int LINK_RAW = 101;
constexpr int LINK_LINUX_SLL = 113;
constexpr int LINK_IPV4 = 228;

struct Thresholds {
    int synPerSec = 100;    // SYNs/sec from one source              -> SYN flood
    int icmpPerSec = 50;    // echo requests/sec to one target        -> ICMP flood
    int scanPorts = 20;     // distinct ports probed by one source    -> port scan
    int ttlVariation = 10;  // TTL spread seen for one source IP      -> IP spoofing
    int ddosSources = 50;   // distinct sources sending SYNs to 1 host -> distributed flood
};

struct Alert {
    std::string type;       // e.g. "SYN Flood"
    std::string severity;   // CRITICAL / HIGH / MEDIUM / LOW
    std::string subject;    // IP the alert is about
    std::string detail;     // human-readable evidence
    std::string mitre;      // indicative MITRE ATT&CK technique
    std::string advice;     // recommended response
};

struct PacketRow {          // one line of the Wireshark-style packet list
    long no;
    double time;            // seconds since the first packet
    std::string src, dst, proto, info;
    uint32_t length;
};

class Analyzer {
public:
    explicit Analyzer(Thresholds t = {}) : th_(t) {}

    // Feed one captured frame. linktype is the capture's LINKTYPE_* value.
    void process(double ts, const uint8_t* data, size_t caplen, uint32_t origlen, int linktype);
    // Run all detectors over everything seen so far (can be called repeatedly).
    void detect();

    const std::vector<Alert>& alerts() const { return alerts_; }
    long packets() const { return packets_; }
    std::string textReport() const;
    std::string jsonReport(size_t maxRows = 1000) const;
    std::string csvAlerts() const;

private:
    using SecCounter = std::map<long, int>;
    Thresholds th_;

    long packets_ = 0, bytes_ = 0;
    double start_ = -1, end_ = -1;
    std::map<std::string, long> protocols_;
    std::unordered_map<std::string, long> talkers_;
    SecCounter perSecond_, synPerSecond_, icmpPerSecond_;
    std::vector<PacketRow> rows_;

    std::unordered_map<std::string, SecCounter> syn_;              // src -> sec -> SYNs
    std::unordered_map<std::string, int> acks_;                    // src -> plain ACKs
    std::unordered_map<std::string, std::set<std::string>> synTargets_; // dst -> sources
    std::unordered_map<std::string, SecCounter> icmp_;             // dst -> sec -> pings
    std::unordered_map<std::string, std::set<uint16_t>> ports_;    // src -> ports probed
    std::unordered_map<std::string, std::set<int>> ttls_;          // src -> TTLs seen
    std::unordered_map<std::string, std::set<std::string>> arp_;   // ip -> MACs claiming it

    std::vector<Alert> alerts_;

    void handleArp(const uint8_t* p, size_t len, PacketRow& row);
    void handleIPv4(const uint8_t* p, size_t len, long sec, PacketRow& row);
    void addRow(PacketRow&& row);
};

// Reads classic pcap (both byte orders, micro- and nanosecond) and pcapng.
// Calls onPacket(ts, data, caplen, origlen, linktype) for every frame.
// Returns an empty string on success or an error message.
template <class F>
std::string readCapture(const uint8_t* buf, size_t len, F onPacket);

}  // namespace nta

#include "capture_reader.inl"
