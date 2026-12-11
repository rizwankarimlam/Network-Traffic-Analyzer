// Capture file reader: classic pcap + pcapng, written from the file-format specs
// (no libpcap needed, so the same code also runs in the browser via WebAssembly).
#pragma once
#include <cstring>
#include <string>
#include <vector>

namespace nta {
namespace detail {

inline uint16_t rd16(const uint8_t* p, bool swap) {
    uint16_t v; std::memcpy(&v, p, 2);
    return swap ? uint16_t((v >> 8) | (v << 8)) : v;
}
inline uint32_t rd32(const uint8_t* p, bool swap) {
    uint32_t v; std::memcpy(&v, p, 4);
    return swap ? __builtin_bswap32(v) : v;
}

}  // namespace detail

template <class F>
std::string readCapture(const uint8_t* buf, size_t len, F onPacket) {
    using namespace detail;
    if (len < 24) return "File is too small to be a capture file.";
    uint32_t magic; std::memcpy(&magic, buf, 4);

    // ---------------- classic pcap ----------------
    const uint32_t US = 0xa1b2c3d4, NS = 0xa1b23c4d;
    bool swap = false, nano = false, isPcap = true;
    if (magic == US) {}
    else if (magic == NS) nano = true;
    else if (magic == __builtin_bswap32(US)) swap = true;
    else if (magic == __builtin_bswap32(NS)) swap = nano = true;
    else isPcap = false;

    if (isPcap) {
        int link = int(rd32(buf + 20, swap) & 0x0FFFFFFF);
        size_t off = 24;
        while (off + 16 <= len) {
            uint32_t sec = rd32(buf + off, swap), frac = rd32(buf + off + 4, swap);
            uint32_t caplen = rd32(buf + off + 8, swap), orig = rd32(buf + off + 12, swap);
            off += 16;
            if (caplen > len - off) return "";   // truncated last packet: stop quietly
            onPacket(sec + frac / (nano ? 1e9 : 1e6), buf + off, caplen, orig, link);
            off += caplen;
        }
        return "";
    }

    // ---------------- pcapng ----------------
    if (magic != 0x0A0D0D0A) return "Unsupported file: expected a .pcap or .pcapng capture.";
    struct Iface { int link; double unit; };
    std::vector<Iface> ifaces;
    size_t off = 0;
    while (off + 12 <= len) {
        uint32_t type; std::memcpy(&type, buf + off, 4);
        if (type == 0x0A0D0D0A) {                         // Section Header Block
            uint32_t bom; std::memcpy(&bom, buf + off + 8, 4);
            if (bom == 0x1A2B3C4D) swap = false;
            else if (bom == 0x4D3C2B1A) swap = true;
            else return "Corrupt pcapng section header.";
            ifaces.clear();
        } else {
            type = rd32(buf + off, swap);
        }
        uint32_t blen = rd32(buf + off + 4, swap);
        if (blen < 12 || blen % 4 || blen > len - off) return "";
        const uint8_t* b = buf + off + 8;                 // block body
        size_t bodyLen = blen - 12;

        if (type == 1 && bodyLen >= 8) {                  // Interface Description Block
            Iface ifc{rd16(b, swap), 1e-6};
            size_t o = 8;                                 // options start
            while (o + 4 <= bodyLen) {
                uint16_t code = rd16(b + o, swap), olen = rd16(b + o + 2, swap);
                if (code == 0) break;
                if (code == 9 && olen >= 1) {             // if_tsresol
                    uint8_t r = b[o + 4];
                    double base = (r & 0x80) ? 2.0 : 10.0;
                    int e = r & 0x7F;
                    double u = 1.0; for (int i = 0; i < e; ++i) u /= base;
                    ifc.unit = u;
                }
                o += 4 + ((olen + 3) & ~3u);
            }
            ifaces.push_back(ifc);
        } else if (type == 6 && bodyLen >= 20) {          // Enhanced Packet Block
            uint32_t id = rd32(b, swap);
            uint64_t ts = (uint64_t(rd32(b + 4, swap)) << 32) | rd32(b + 8, swap);
            uint32_t caplen = rd32(b + 12, swap), orig = rd32(b + 16, swap);
            if (id < ifaces.size() && caplen <= bodyLen - 20)
                onPacket(double(ts) * ifaces[id].unit, b + 20, caplen, orig, ifaces[id].link);
        } else if (type == 3 && bodyLen >= 4 && !ifaces.empty()) {  // Simple Packet Block
            uint32_t orig = rd32(b, swap);
            uint32_t caplen = std::min<uint32_t>(orig, uint32_t(bodyLen - 4));
            onPacket(0.0, b + 4, caplen, orig, ifaces[0].link);
        }
        off += blen;
    }
    return "";
}

}  // namespace nta
