// Network Traffic Analyzer - detection engine
// Packets are decoded byte by byte (Ethernet -> IPv4 -> TCP/UDP/ICMP, and ARP)
// so the engine has no OS dependencies and compiles unchanged to WebAssembly.
#include "analyzer.hpp"

#include <algorithm>
#include <cstdio>
#include <sstream>

namespace nta {
namespace {

uint16_t be16(const uint8_t* p) { return uint16_t(p[0] << 8 | p[1]); }

std::string ip4(const uint8_t* p) {
    char b[16];
    std::snprintf(b, sizeof b, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
    return b;
}
std::string mac(const uint8_t* p) {
    char b[18];
    std::snprintf(b, sizeof b, "%02x:%02x:%02x:%02x:%02x:%02x", p[0], p[1], p[2], p[3], p[4], p[5]);
    return b;
}
std::string tcpFlags(uint8_t f) {
    static const char* names[] = {"FIN", "SYN", "RST", "PSH", "ACK", "URG"};
    std::string s;
    for (int i : {1, 4, 0, 2, 3, 5})
        if (f & (1 << i)) s += (s.empty() ? "" : ", ") + std::string(names[i]);
    return s;
}
std::string jsonEsc(const std::string& s) {
    std::string o;
    for (char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += c; }
        else if (static_cast<unsigned char>(c) < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += c;
    }
    return o;
}
int peak(const std::map<long, int>& c) {
    int p = 0;
    for (auto& kv : c) p = std::max(p, kv.second);
    return p;
}
template <class M>
std::vector<std::pair<std::string, long>> sortedDesc(const M& m) {
    std::vector<std::pair<std::string, long>> v(m.begin(), m.end());
    std::sort(v.begin(), v.end(), [](auto& a, auto& b) {
        return a.second != b.second ? a.second > b.second : a.first < b.first;
    });
    return v;
}

}  // namespace

// ---------------------------------------------------------------- decoding
void Analyzer::process(double ts, const uint8_t* d, size_t len, uint32_t origlen, int link) {
    ++packets_;
    bytes_ += origlen;
    if (start_ < 0 || ts < start_) start_ = ts;
    if (ts > end_) end_ = ts;
    long sec = long(ts);
    perSecond_[sec]++;

    PacketRow row{packets_, ts, "", "", "Other", "", origlen};

    // Link layer -> network-layer protocol + payload
    uint16_t etype = 0;
    const uint8_t* p = d;
    size_t rem = len;
    if (link == LINK_ETHERNET) {
        if (rem < 14) { protocols_["Other"]++; return addRow(std::move(row)); }
        row.src = mac(d + 6); row.dst = mac(d);
        etype = be16(d + 12); p += 14; rem -= 14;
        while ((etype == 0x8100 || etype == 0x88A8) && rem >= 4) {  // VLAN tags
            etype = be16(p + 2); p += 4; rem -= 4;
        }
    } else if (link == LINK_LINUX_SLL) {
        if (rem < 16) { protocols_["Other"]++; return addRow(std::move(row)); }
        etype = be16(d + 14); p += 16; rem -= 16;
    } else if (link == LINK_RAW || link == LINK_IPV4) {
        etype = (rem && (d[0] >> 4) == 4) ? 0x0800 : 0;
    }

    if (etype == 0x0806) handleArp(p, rem, row);
    else if (etype == 0x0800) handleIPv4(p, rem, sec, row);
    else if (etype == 0x86DD) { protocols_["IPv6"]++; row.proto = "IPv6"; }
    else protocols_["Other"]++;
    addRow(std::move(row));
}

void Analyzer::addRow(PacketRow&& row) {
    if (rows_.size() < 5000) rows_.push_back(std::move(row));
}

void Analyzer::handleArp(const uint8_t* p, size_t len, PacketRow& row) {
    protocols_["ARP"]++;
    row.proto = "ARP";
    if (len < 28) return;
    uint16_t op = be16(p + 6);
    std::string sha = mac(p + 8), spa = ip4(p + 14), tpa = ip4(p + 24);
    row.src = sha;
    if (op == 1) {
        row.dst = "Broadcast";
        row.info = "Who has " + tpa + "? Tell " + spa;
    } else if (op == 2) {
        row.info = spa + " is at " + sha;
        arp_[spa].insert(sha);
    }
}

void Analyzer::handleIPv4(const uint8_t* p, size_t len, long sec, PacketRow& row) {
    if (len < 20) { protocols_["Other"]++; return; }
    size_t ihl = (p[0] & 0x0F) * 4u;
    if (ihl < 20 || len < ihl) { protocols_["Other"]++; return; }
    std::string src = ip4(p + 12), dst = ip4(p + 16);
    int ttl = p[8], proto = p[9];
    row.src = src; row.dst = dst; row.proto = "IPv4";
    talkers_[src]++;
    ttls_[src].insert(ttl);
    const uint8_t* l4 = p + ihl;
    size_t rem = len - ihl;
    bool firstFragment = (be16(p + 6) & 0x1FFF) == 0;
    if (!firstFragment) { protocols_["IPv4"]++; row.info = "Fragment"; return; }

    if (proto == 6 && rem >= 20) {                                   // TCP
        protocols_["TCP"]++;
        uint16_t sport = be16(l4), dport = be16(l4 + 2);
        uint8_t f = l4[13];
        bool syn = f & 0x02, ack = f & 0x10;
        row.proto = "TCP";
        row.info = std::to_string(sport) + " → " + std::to_string(dport) + " [" + tcpFlags(f) + "]";
        if (syn && !ack) {
            syn_[src][sec]++;
            synPerSecond_[sec]++;
            synTargets_[dst].insert(src);
            ports_[src].insert(dport);
        } else if (ack && !syn) {
            acks_[src]++;
        }
        if (sport == 80 || dport == 80 || sport == 8080 || dport == 8080) {
            protocols_["HTTP"]++;
            size_t doff = (l4[12] >> 4) * 4u;
            if (doff >= 20 && rem > doff + 4) {
                std::string payload(reinterpret_cast<const char*>(l4 + doff),
                                    std::min<size_t>(rem - doff, 60));
                auto nl = payload.find('\r');
                if (payload.rfind("GET ", 0) == 0 || payload.rfind("POST ", 0) == 0 ||
                    payload.rfind("HTTP/", 0) == 0) {
                    row.proto = "HTTP";
                    row.info = payload.substr(0, nl);
                }
            }
        } else if (sport == 443 || dport == 443) {
            protocols_["HTTPS"]++;
        }
    } else if (proto == 17 && rem >= 8) {                            // UDP
        protocols_["UDP"]++;
        uint16_t sport = be16(l4), dport = be16(l4 + 2);
        row.proto = "UDP";
        row.info = std::to_string(sport) + " → " + std::to_string(dport);
        if ((sport == 53 || dport == 53) && rem >= 20) {
            protocols_["DNS"]++;
            row.proto = "DNS";
            bool response = l4[8 + 2] & 0x80;
            std::string name;                                        // decode QNAME
            size_t o = 8 + 12;
            while (o < rem && l4[o] && l4[o] < 64 && name.size() < 100) {
                uint8_t n = l4[o++];
                if (o + n > rem) break;
                if (!name.empty()) name += '.';
                name.append(reinterpret_cast<const char*>(l4 + o), n);
                o += n;
            }
            row.info = std::string(response ? "Standard query response " : "Standard query ") + name;
        }
    } else if (proto == 1 && rem >= 8) {                             // ICMP
        protocols_["ICMP"]++;
        row.proto = "ICMP";
        int type = l4[0];
        if (type == 8) {
            icmp_[dst][sec]++;
            icmpPerSecond_[sec]++;
            row.info = "Echo (ping) request";
        } else if (type == 0) row.info = "Echo (ping) reply";
        else row.info = "Type " + std::to_string(type);
    } else {
        protocols_["Other"]++;
    }
}

// ---------------------------------------------------------------- detection
void Analyzer::detect() {
    alerts_.clear();
    auto add = [&](const char* type, const char* sev, const std::string& subj,
                   const std::string& detail, const char* mitre, const char* advice) {
        alerts_.push_back({type, sev, subj, detail, mitre, advice});
    };

    for (auto& [src, ports] : ports_) {
        if (int(ports.size()) < th_.scanPorts) continue;
        std::string sample;
        int n = 0;
        for (auto pt : ports) { if (n++ == 8) { sample += ", ..."; break; } sample += (n > 1 ? ", " : "") + std::to_string(pt); }
        add("Port Scan", "MEDIUM", src,
            src + " probed " + std::to_string(ports.size()) + " different ports (" + sample + ")",
            "T1046 Network Service Discovery",
            "Block the source at the firewall and close or filter services that do not need to be exposed.");
    }

    for (auto& [src, secs] : syn_) {
        int p = peak(secs), total = 0;
        for (auto& kv : secs) total += kv.second;
        if (p < th_.synPerSec) continue;
        // A source that spreads its SYNs over many ports is scanning, not flooding.
        if (int(ports_[src].size()) >= th_.scanPorts && ports_[src].size() * 2 >= size_t(total)) continue;
        add("SYN Flood", "HIGH", src,
            src + " sent up to " + std::to_string(p) + " SYN/sec (" + std::to_string(total) +
            " in total) " + (acks_[src] ? "but completed only " + std::to_string(acks_[src]) + " handshakes"
                                         : std::string("and completed none of the handshakes")),
            "T1498.001 Network Denial of Service: Direct Network Flood",
            "Enable SYN cookies, rate-limit new connections per source, and block the source IP.");
    }

    for (auto& [dst, srcs] : synTargets_) {
        if (int(srcs.size()) < th_.ddosSources) continue;
        add("Distributed SYN Flood (DDoS)", "CRITICAL", dst,
            dst + " received connection attempts from " + std::to_string(srcs.size()) +
            " different source addresses (possibly spoofed)",
            "T1498.001 Network Denial of Service: Direct Network Flood",
            "Contact the upstream provider or a DDoS-protection service; enable SYN cookies and per-source rate limits.");
    }

    for (auto& [dst, secs] : icmp_) {
        int p = peak(secs);
        if (p < th_.icmpPerSec) continue;
        add("ICMP Flood", "HIGH", dst, dst + " received up to " + std::to_string(p) + " ping requests per second",
            "T1498.001 Network Denial of Service: Direct Network Flood",
            "Rate-limit ICMP echo requests at the edge router or firewall.");
    }

    for (auto& [ip, macs] : arp_) {
        if (macs.size() < 2) continue;
        std::string m;
        for (auto& x : macs) m += (m.empty() ? "" : ", ") + x;
        add("ARP Spoofing", "HIGH", ip, ip + " is claimed by " + std::to_string(macs.size()) + " MAC addresses: " + m,
            "T1557.002 Adversary-in-the-Middle: ARP Cache Poisoning",
            "Enable Dynamic ARP Inspection on the switch, or use static ARP entries for the gateway.");
    }

    for (auto& [src, t] : ttls_) {
        if (t.size() < 2 || *t.rbegin() - *t.begin() < th_.ttlVariation) continue;
        std::string list;
        for (int x : t) list += (list.empty() ? "" : ", ") + std::to_string(x);
        add("IP Spoofing (TTL anomaly)", "MEDIUM", src,
            src + " arrived with very different TTL values (" + list +
            "), so the packets probably come from different machines",
            "T1498 Network Denial of Service (spoofed sources, closest match)",
            "Apply ingress filtering (BCP 38) and verify the real host behind this address.");
    }

    auto rank = [](const std::string& s) { return s == "CRITICAL" ? 0 : s == "HIGH" ? 1 : s == "MEDIUM" ? 2 : 3; };
    std::stable_sort(alerts_.begin(), alerts_.end(),
                     [&](const Alert& a, const Alert& b) { return rank(a.severity) < rank(b.severity); });
}

// ---------------------------------------------------------------- output
std::string Analyzer::textReport() const {
    std::ostringstream o;
    std::string line(64, '=');
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.1f", start_ < 0 ? 0.0 : end_ - start_);
    o << line << "\n NETWORK TRAFFIC ANALYSIS REPORT\n" << line << "\n"
      << "Packets analyzed : " << packets_ << "\n"
      << "Bytes            : " << bytes_ << "\n"
      << "Duration         : " << buf << " s\n\nProtocol breakdown:\n";
    for (auto& [p, c] : sortedDesc(protocols_)) {
        std::snprintf(buf, sizeof buf, "  %-8s %ld\n", p.c_str(), c);
        o << buf;
    }
    o << "\nTop talkers:\n";
    auto tk = sortedDesc(talkers_);
    for (size_t i = 0; i < tk.size() && i < 5; ++i) {
        std::snprintf(buf, sizeof buf, "  %-16s %ld packets\n", tk[i].first.c_str(), tk[i].second);
        o << buf;
    }
    if (!perSecond_.empty()) {
        o << "\nTraffic timeline (packets/sec):\n";
        int maxv = 1;
        for (auto& kv : perSecond_) maxv = std::max(maxv, kv.second);
        long base = perSecond_.begin()->first, last = perSecond_.rbegin()->first;
        if (last - base <= 120) {
            for (long s = base; s <= last; ++s) {
                auto it = perSecond_.find(s);
                int n = it == perSecond_.end() ? 0 : it->second;
                std::snprintf(buf, sizeof buf, "  t+%4lds |", s - base);
                o << buf << std::string(n ? std::max(1, n * 40 / maxv) : 0, '#') << " " << n << "\n";
            }
        } else {
            o << "  (capture longer than 2 minutes - timeline omitted)\n";
        }
    }
    o << "\nALERTS (" << alerts_.size() << "):\n";
    if (alerts_.empty()) o << "  No suspicious activity detected.\n";
    for (auto& a : alerts_)
        o << "  [" << a.severity << "] " << a.type << ": " << a.detail << "\n"
          << "      MITRE ATT&CK: " << a.mitre << "\n";
    o << line << "\n";
    return o.str();
}

std::string Analyzer::csvAlerts() const {
    std::ostringstream o;
    o << "severity,type,subject,detail,mitre_attack,recommendation\n";
    auto q = [](const std::string& s) {
        std::string r = "\"";
        for (char c : s) { if (c == '"') r += '"'; r += c; }
        return r + "\"";
    };
    for (auto& a : alerts_)
        o << a.severity << "," << q(a.type) << "," << a.subject << "," << q(a.detail) << ","
          << q(a.mitre) << "," << q(a.advice) << "\n";
    return o.str();
}

std::string Analyzer::jsonReport(size_t maxRows) const {
    std::ostringstream o;
    o.precision(6);
    o << std::fixed;
    o << "{\"packets\":" << packets_ << ",\"bytes\":" << bytes_
      << ",\"duration\":" << (start_ < 0 ? 0.0 : end_ - start_) << ",\"protocols\":{";
    bool first = true;
    for (auto& [p, c] : sortedDesc(protocols_)) { o << (first ? "" : ",") << "\"" << jsonEsc(p) << "\":" << c; first = false; }
    o << "},\"talkers\":[";
    auto tk = sortedDesc(talkers_);
    for (size_t i = 0; i < tk.size() && i < 10; ++i)
        o << (i ? "," : "") << "[\"" << tk[i].first << "\"," << tk[i].second << "]";
    o << "],\"timeline\":[";
    if (!perSecond_.empty()) {
        long base = perSecond_.begin()->first, last = perSecond_.rbegin()->first;
        long step = std::max(1L, (last - base + 1 + 299) / 300);   // at most ~300 buckets
        first = true;
        for (long s = base; s <= last; s += step) {
            long tot = 0, syn = 0, icmp = 0;
            for (auto it = perSecond_.lower_bound(s); it != perSecond_.end() && it->first < s + step; ++it) tot += it->second;
            for (auto it = synPerSecond_.lower_bound(s); it != synPerSecond_.end() && it->first < s + step; ++it) syn += it->second;
            for (auto it = icmpPerSecond_.lower_bound(s); it != icmpPerSecond_.end() && it->first < s + step; ++it) icmp += it->second;
            o << (first ? "" : ",") << "[" << (s - base) << "," << tot / step << "," << syn / step << "," << icmp / step << "]";
            first = false;
        }
    }
    o << "],\"alerts\":[";
    for (size_t i = 0; i < alerts_.size(); ++i) {
        auto& a = alerts_[i];
        o << (i ? "," : "") << "{\"type\":\"" << jsonEsc(a.type) << "\",\"severity\":\"" << a.severity
          << "\",\"subject\":\"" << jsonEsc(a.subject) << "\",\"detail\":\"" << jsonEsc(a.detail)
          << "\",\"mitre\":\"" << jsonEsc(a.mitre) << "\",\"advice\":\"" << jsonEsc(a.advice) << "\"}";
    }
    o << "],\"rows\":[";
    double t0 = start_ < 0 ? 0 : start_;
    for (size_t i = 0; i < rows_.size() && i < maxRows; ++i) {
        auto& r = rows_[i];
        o << (i ? "," : "") << "[" << r.no << "," << (r.time - t0) << ",\"" << jsonEsc(r.src) << "\",\""
          << jsonEsc(r.dst) << "\",\"" << jsonEsc(r.proto) << "\"," << r.length << ",\"" << jsonEsc(r.info) << "\"]";
    }
    o << "]}";
    return o.str();
}

}  // namespace nta
