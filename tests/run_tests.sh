#!/usr/bin/env bash
# Runs the analyzer on every sample capture and checks that exactly the expected attacks are found.
set -u
BIN="${1:-./traffic_analyzer}"
cd "$(dirname "$0")/.."
pass=0; fail=0

expect() {   # expect <sample> <expected alert types, sorted, comma-separated>
    local got
    got=$("$BIN" -q -r "samples/$1.pcap" | sed -E 's/^\[[A-Z]+\] ([^:]+):.*/\1/' | sort | paste -sd, -)
    if [[ "$got" == "$2" ]]; then
        echo "PASS  $1"; pass=$((pass + 1))
    else
        echo "FAIL  $1"; echo "      expected: [$2]"; echo "      got:      [$got]"; fail=$((fail + 1))
    fi
}

expect normal_traffic ""
expect syn_flood      "SYN Flood"
expect ddos_attack    "Distributed SYN Flood (DDoS)"
expect port_scan      "Port Scan"
expect icmp_flood     "ICMP Flood"
expect arp_spoofing   "ARP Spoofing"
expect ip_spoofing    "IP Spoofing (TTL anomaly)"
expect mixed_attacks  "ARP Spoofing,Distributed SYN Flood (DDoS),ICMP Flood,IP Spoofing (TTL anomaly),Port Scan,SYN Flood"

echo; echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
