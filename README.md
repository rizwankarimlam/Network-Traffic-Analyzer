# Network Traffic Analyzer

![Build and test](https://github.com/rizwankarimlam/Network-Traffic-Analyzer/actions/workflows/ci.yml/badge.svg)

A network traffic analyzer written in **C++17** that captures and inspects packets to detect suspicious activity: **DDoS / SYN floods, ICMP floods, port scans, ARP spoofing and IP spoofing**. The same detection engine runs as a command-line tool (live capture with libpcap, or `.pcap` / `.pcapng` files from Wireshark) and, compiled to **WebAssembly**, as an interactive demo in the browser.

**Live demo (runs in your browser, nothing is uploaded):** https://rizwankarimlam.github.io/Network-Traffic-Analyzer/

![Demo dashboard](docs/img/demo.png)

> **Honest scope.** The sample captures are *simulated* traffic generated with a Scapy script (`tools/make_samples.py`), not recordings of real attacks. Detection is rule-based with tunable thresholds, not machine learning. A web browser cannot capture live network traffic, so live monitoring uses the command-line tool.

## Features

* **Real-time network traffic monitoring:** live capture through libpcap with alerts printed as soon as they are detected.
* **Capture file analysis:** own parser for classic pcap (both byte orders, micro- and nanosecond timestamps) and pcapng, written from the file-format specifications, so Wireshark captures open directly.
* **Packet decoding:** Ethernet (with VLAN tags), Linux cooked capture and raw IP → IPv4 → TCP / UDP / ICMP, plus ARP, DNS query names and HTTP request lines.
* **Attack detection** with tunable thresholds:

| Attack | How it is detected | MITRE ATT&CK (indicative) |
|---|---|---|
| SYN flood | One source sends many SYNs per second and completes few handshakes | T1498.001 Direct Network Flood |
| Distributed SYN flood (DDoS) | One target receives SYNs from many different source addresses | T1498.001 Direct Network Flood |
| ICMP flood | One target receives many echo requests per second | T1498.001 Direct Network Flood |
| Port scan | One source probes many distinct destination ports | T1046 Network Service Discovery |
| ARP spoofing | One IP address is claimed by more than one MAC address in ARP replies | T1557.002 ARP Cache Poisoning |
| IP spoofing | Packets from one source IP arrive with very different TTL values | T1498 (spoofed sources, closest match) |

* **Visual traffic data analysis:** traffic timeline, protocol breakdown, top talkers and a Wireshark-style packet list with filtering (web demo); text report with an ASCII timeline (CLI).
* **Reports:** `report.txt`, `report.json` and `alerts.csv`, each alert with evidence, a MITRE ATT&CK mapping and a recommended response.

## Quick start

```bash
sudo apt install g++ make libpcap-dev     # Debian / Ubuntu / Kali
make                                      # builds ./traffic_analyzer
make test                                 # checks every sample capture

./traffic_analyzer -r samples/mixed_attacks.pcap            # analyze a file
./traffic_analyzer -r samples/mixed_attacks.pcap -o results # also save reports
sudo ./traffic_analyzer -i eth0 -t 60                       # live capture for 60 s
```

No libpcap? `make nolibpcap` builds the file-analysis version with only a C++17 compiler.

Thresholds can be changed on the command line: `--syn`, `--icmp`, `--scan`, `--ttl`, `--ddos` (run `./traffic_analyzer -h`).

Example output (shortened):

```
ALERTS (6):
  [CRITICAL] Distributed SYN Flood (DDoS): 192.168.1.5 received connection attempts from 2003 different source addresses (possibly spoofed)
  [HIGH] SYN Flood: 10.0.0.66 sent up to 500 SYN/sec (1500 in total) and completed none of the handshakes
  [HIGH] ICMP Flood: 192.168.1.5 received up to 300 ping requests per second
  [HIGH] ARP Spoofing: 192.168.1.1 is claimed by 2 MAC addresses: 00:1a:2b:3c:4d:01, de:ad:be:ef:00:66
  [MEDIUM] Port Scan: 10.0.0.99 probed 1024 different ports (1, 2, 3, 4, 5, 6, 7, 8, ...)
  [MEDIUM] IP Spoofing (TTL anomaly): 192.168.1.11 arrived with very different TTL values (64, 113, 115, 117), ...
```

## Testing in a lab

Run attacks **only against machines you own**, for example two virtual machines (Kali as attacker, Ubuntu as target) on a host-only network. On the target:

```bash
sudo ./traffic_analyzer -i eth0 -t 120
```

From the attacker:

| Attack | Command |
|---|---|
| SYN flood | `sudo hping3 -S --flood -p 80 <target-ip>` |
| Spoofed-source SYN flood | `sudo hping3 -S --flood --rand-source -p 80 <target-ip>` |
| ICMP flood | `sudo hping3 --icmp --flood <target-ip>` |
| Port scan | `sudo nmap -sS <target-ip>` |
| ARP spoofing | `sudo arpspoof -i eth0 -t <target-ip> <gateway-ip>` |

Save the same traffic in Wireshark and open the file with `-r` or in the web demo to compare both views.

## Sample captures

`samples/` contains eight simulated captures; each starts with normal traffic (ARP, DNS, TCP handshakes, HTTP, HTTPS) so the attack stands out:

`normal_traffic`, `syn_flood`, `ddos_attack`, `port_scan`, `icmp_flood`, `arp_spoofing`, `ip_spoofing`, `mixed_attacks`

`make test` checks that each one raises exactly the expected alerts and that normal traffic raises none. Regenerate them with `pip install scapy && python3 tools/make_samples.py`.

## Project structure

```
src/analyzer.hpp / .cpp   detection engine: packet decoding, counters, detectors, reports
src/capture_reader.inl    pcap + pcapng reader (no libpcap needed)
src/main.cpp              command-line tool (file analysis, live capture with libpcap)
src/wasm_api.cpp          WebAssembly entry point for the browser demo
web/template.html         demo page; web/build.sh compiles the engine with Emscripten into docs/index.html
docs/                     GitHub Pages site (live demo + sample captures)
samples/                  simulated capture files
tools/make_samples.py     Scapy script that generates the samples
tests/run_tests.sh        detection tests (also run by GitHub Actions)
```

Rebuild the web demo after changing the engine: `sudo apt install emscripten && make wasm`.

## Limitations

* IPv4 only for detection (IPv6 packets are counted but not analyzed).
* Thresholds are fixed per run; a busy real network may need higher values or a learned baseline.
* TTL-based spoofing detection is a heuristic: routing changes can also change TTLs.
* Encrypted traffic (HTTPS) is only counted, its content is not inspected.

## Skills covered

Network protocols (TCP/IP, DNS, HTTP, ARP), traffic analysis, anomaly detection, packet parsing at byte level, libpcap, C++17, WebAssembly, Wireshark, MITRE ATT&CK.

## License

MIT, © 2026 Md Rizwan Karim Lam. For education and for networks you are authorized to monitor.
