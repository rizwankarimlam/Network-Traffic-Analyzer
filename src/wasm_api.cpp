// WebAssembly entry point: the browser demo calls this to run the C++ engine.
#include "analyzer.hpp"

#include <cstdlib>
#include <string>

static std::string g_result;

extern "C" {

// Allocate a buffer from JavaScript to copy the capture file into.
uint8_t* nta_alloc(size_t n) { return static_cast<uint8_t*>(std::malloc(n)); }
void nta_free(uint8_t* p) { std::free(p); }

// Analyze a .pcap/.pcapng file held in memory. Returns a JSON string.
const char* nta_analyze(const uint8_t* buf, size_t len, int syn, int icmp, int scan, int ttl, int ddos) {
    nta::Thresholds th{syn, icmp, scan, ttl, ddos};
    nta::Analyzer an(th);
    std::string err = nta::readCapture(buf, len,
        [&](double ts, const uint8_t* d, size_t cl, uint32_t ol, int link) { an.process(ts, d, cl, ol, link); });
    if (!err.empty()) {
        g_result = "{\"error\":\"" + err + "\"}";
    } else {
        an.detect();
        std::string json = an.jsonReport(2000);
        // Append the CSV export so the page can offer a download made by the C++ engine.
        std::string csv;
        for (char c : an.csvAlerts()) {
            if (c == '"' || c == '\\') { csv += '\\'; csv += c; }
            else if (c == '\n') csv += "\\n";
            else csv += c;
        }
        json.pop_back();
        g_result = json + ",\"csv\":\"" + csv + "\"}";
    }
    return g_result.c_str();
}

}
