// Network Traffic Analyzer - command-line tool
//
//   Analyze a capture file : ./traffic_analyzer -r capture.pcap
//   Live capture (root)    : sudo ./traffic_analyzer -i eth0 -t 60
//   Save results           : add  -o results/   (report.txt, report.json, alerts.csv)
//
// Only monitor networks you own or have permission to monitor.
#include "analyzer.hpp"

#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <iterator>
#include <set>
#include <string>
#include <sys/stat.h>
#include <vector>

#ifdef WITH_LIBPCAP
#include <csignal>
#include <pcap.h>
#endif

namespace {

void usage(const char* prog) {
    std::cerr <<
        "Network Traffic Analyzer\n\n"
        "Usage:\n"
        "  " << prog << " -r <file.pcap|file.pcapng> [options]\n"
#ifdef WITH_LIBPCAP
        "  " << prog << " -i <interface> [-t seconds] [options]   (needs root)\n"
#endif
        "\nOptions:\n"
        "  -o <dir>        save report.txt, report.json and alerts.csv in <dir>\n"
        "  --syn N         SYN packets/sec from one source for a SYN flood   (default 100)\n"
        "  --icmp N        pings/sec to one target for an ICMP flood          (default 50)\n"
        "  --scan N        distinct ports from one source for a port scan     (default 20)\n"
        "  --ttl N         TTL spread for one source IP for IP spoofing       (default 10)\n"
        "  --ddos N        distinct sources hitting one target for DDoS       (default 50)\n"
        "  -q              print only the alerts\n";
}

bool writeFile(const std::string& path, const std::string& data) {
    std::ofstream f(path, std::ios::binary);
    f << data;
    return bool(f);
}

#ifdef WITH_LIBPCAP
volatile std::sig_atomic_t g_stop = 0;
void onSignal(int) { g_stop = 1; }

void printNewAlerts(nta::Analyzer& an, std::set<std::string>& seen) {
    an.detect();
    for (auto& a : an.alerts()) {
        std::string key = a.type + "|" + a.subject;
        if (!seen.insert(key).second) continue;
        std::time_t now = std::time(nullptr);
        char ts[16];
        std::strftime(ts, sizeof ts, "%H:%M:%S", std::localtime(&now));
        std::cout << "[" << ts << "] ALERT [" << a.severity << "] " << a.type << ": " << a.detail << std::endl;
    }
}
#endif

}  // namespace

int main(int argc, char** argv) {
    std::string file, iface, outDir;
    int seconds = 30;
    bool quiet = false;
    nta::Thresholds th;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> const char* {
            if (i + 1 >= argc) { usage(argv[0]); std::exit(1); }
            return argv[++i];
        };
        if (a == "-r") file = next();
        else if (a == "-i") iface = next();
        else if (a == "-t") seconds = std::atoi(next());
        else if (a == "-o") outDir = next();
        else if (a == "-q") quiet = true;
        else if (a == "--syn") th.synPerSec = std::atoi(next());
        else if (a == "--icmp") th.icmpPerSec = std::atoi(next());
        else if (a == "--scan") th.scanPorts = std::atoi(next());
        else if (a == "--ttl") th.ttlVariation = std::atoi(next());
        else if (a == "--ddos") th.ddosSources = std::atoi(next());
        else { usage(argv[0]); return a == "-h" || a == "--help" ? 0 : 1; }
    }
    if (file.empty() == iface.empty()) { usage(argv[0]); return 1; }

    nta::Analyzer an(th);

    if (!file.empty()) {
        std::ifstream f(file, std::ios::binary);
        if (!f) { std::cerr << "Cannot open " << file << "\n"; return 1; }
        std::vector<uint8_t> buf((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        std::string err = nta::readCapture(buf.data(), buf.size(),
            [&](double ts, const uint8_t* d, size_t cl, uint32_t ol, int link) { an.process(ts, d, cl, ol, link); });
        if (!err.empty()) { std::cerr << "Error: " << err << "\n"; return 1; }
    } else {
#ifdef WITH_LIBPCAP
        char err[PCAP_ERRBUF_SIZE];
        pcap_t* h = pcap_open_live(iface.c_str(), 65535, 1, 500, err);
        if (!h) { std::cerr << "pcap error: " << err << "\n"; return 1; }
        int link = pcap_datalink(h);
        std::signal(SIGINT, onSignal);
        std::cout << "[*] Capturing on " << iface << " for " << seconds
                  << " s (Ctrl+C to stop). Alerts appear as they are detected.\n";
        std::set<std::string> seen;
        std::pair<nta::Analyzer*, int> ctx(&an, link);
        std::time_t begin = std::time(nullptr), lastCheck = begin;
        while (!g_stop && std::time(nullptr) - begin < seconds) {
            pcap_dispatch(h, -1, [](u_char* user, const pcap_pkthdr* ph, const u_char* bytes) {
                auto* p = reinterpret_cast<std::pair<nta::Analyzer*, int>*>(user);
                p->first->process(ph->ts.tv_sec + ph->ts.tv_usec / 1e6, bytes, ph->caplen, ph->len, p->second);
            }, reinterpret_cast<u_char*>(&ctx));
            if (std::time(nullptr) - lastCheck >= 2) { printNewAlerts(an, seen); lastCheck = std::time(nullptr); }
        }
        pcap_close(h);
        std::cout << "\n";
#else
        (void)seconds;
        std::cerr << "This build has no live-capture support. Rebuild with libpcap: make\n";
        return 1;
#endif
    }

    an.detect();
    if (quiet) {
        for (auto& a : an.alerts()) std::cout << "[" << a.severity << "] " << a.type << ": " << a.detail << "\n";
    } else {
        std::cout << an.textReport();
    }

    if (!outDir.empty()) {
        mkdir(outDir.c_str(), 0755);
        bool ok = writeFile(outDir + "/report.txt", an.textReport()) &&
                  writeFile(outDir + "/report.json", an.jsonReport()) &&
                  writeFile(outDir + "/alerts.csv", an.csvAlerts());
        std::cerr << (ok ? "[+] Saved report.txt, report.json and alerts.csv in " : "[-] Could not write to ") << outDir << "\n";
    }
    return 0;
}
