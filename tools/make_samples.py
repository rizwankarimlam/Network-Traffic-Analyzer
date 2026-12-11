#!/usr/bin/env python3
"""
Generates the sample capture files in samples/ (simulated traffic, no real network involved).
Every scenario starts with normal background traffic so the attack stands out against it.

    pip install scapy
    python3 tools/make_samples.py
"""
import os
import random
import sys

from scapy.all import ARP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

random.seed(7)
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "samples")

GW_IP, GW_MAC = "192.168.1.1", "00:1a:2b:3c:4d:01"
SERVER_IP, SERVER_MAC = "192.168.1.5", "00:1a:2b:3c:4d:05"
CLIENTS = [("192.168.1.10", "00:1a:2b:3c:4d:10"), ("192.168.1.11", "00:1a:2b:3c:4d:11"),
           ("192.168.1.12", "00:1a:2b:3c:4d:12")]
SITES = [("example.com", "93.184.216.34"), ("wikipedia.org", "185.15.59.224"),
         ("github.com", "140.82.112.3"), ("daffodilvarsity.edu.bd", "103.221.254.4")]
ATTACKER_MAC = "de:ad:be:ef:00:66"


class Capture:
    def __init__(self, t0=1765500000.0):
        self.t = t0
        self.pkts = []

    def add(self, pkt, dt=0.0):
        self.t += dt
        pkt.time = self.t
        self.pkts.append(pkt)


def eth(src_mac, dst_mac=GW_MAC):
    return Ether(src=src_mac, dst=dst_mac)


def normal_traffic(c, seconds=8):
    """Browsing: ARP, DNS lookups, TCP handshakes, HTTP GETs, HTTPS, pings."""
    end = c.t + seconds
    c.add(eth(CLIENTS[0][1], "ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=CLIENTS[0][0], hwsrc=CLIENTS[0][1], pdst=GW_IP), 0.01)
    c.add(eth(GW_MAC, CLIENTS[0][1]) / ARP(op=2, psrc=GW_IP, hwsrc=GW_MAC, pdst=CLIENTS[0][0], hwdst=CLIENTS[0][1]), 0.001)
    while c.t < end:
        ip, mac = random.choice(CLIENTS)
        name, site = random.choice(SITES)
        qid = random.randint(1, 65000)
        c.add(eth(mac) / IP(src=ip, dst="8.8.8.8", ttl=64) / UDP(sport=random.randint(40000, 60000), dport=53)
              / DNS(id=qid, rd=1, qd=DNSQR(qname=name)), random.uniform(0.05, 0.25))
        c.add(eth(GW_MAC, mac) / IP(src="8.8.8.8", dst=ip, ttl=117) / UDP(sport=53, dport=40000)
              / DNS(id=qid, qr=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, rdata=site)), 0.02)
        sport, port = random.randint(40000, 60000), random.choice([80, 443, 443])
        c.add(eth(mac) / IP(src=ip, dst=site, ttl=64) / TCP(sport=sport, dport=port, flags="S", seq=1000), 0.01)
        c.add(eth(GW_MAC, mac) / IP(src=site, dst=ip, ttl=52) / TCP(sport=port, dport=sport, flags="SA", seq=5000, ack=1001), 0.03)
        c.add(eth(mac) / IP(src=ip, dst=site, ttl=64) / TCP(sport=sport, dport=port, flags="A", seq=1001, ack=5001), 0.001)
        if port == 80:
            c.add(eth(mac) / IP(src=ip, dst=site, ttl=64) / TCP(sport=sport, dport=80, flags="PA", seq=1001, ack=5001)
                  / Raw(f"GET / HTTP/1.1\r\nHost: {name}\r\n\r\n".encode()), 0.001)
            c.add(eth(GW_MAC, mac) / IP(src=site, dst=ip, ttl=52) / TCP(sport=80, dport=sport, flags="PA", seq=5001, ack=1040)
                  / Raw(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>ok</html>"), 0.04)
        else:
            for _ in range(random.randint(2, 5)):
                c.add(eth(GW_MAC, mac) / IP(src=site, dst=ip, ttl=52) / TCP(sport=443, dport=sport, flags="PA")
                      / Raw(os.urandom(random.randint(200, 1200))), 0.01)
                c.add(eth(mac) / IP(src=ip, dst=site, ttl=64) / TCP(sport=sport, dport=443, flags="A"), 0.002)
        if random.random() < 0.15:
            c.add(eth(mac) / IP(src=ip, dst=GW_IP, ttl=64) / ICMP(type=8), 0.01)
            c.add(eth(GW_MAC, mac) / IP(src=GW_IP, dst=ip, ttl=64) / ICMP(type=0), 0.001)


def syn_flood(c, n=1500, rate=500):
    for _ in range(n):
        c.add(eth(ATTACKER_MAC, SERVER_MAC) / IP(src="10.0.0.66", dst=SERVER_IP, ttl=64)
              / TCP(sport=random.randint(1024, 65535), dport=80, flags="S"), 1 / rate)


def ddos(c, n=2000, rate=600):
    for _ in range(n):
        src = f"{random.randint(11, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
        c.add(eth(GW_MAC, SERVER_MAC) / IP(src=src, dst=SERVER_IP, ttl=random.choice([45, 52, 110, 118, 240]))
              / TCP(sport=random.randint(1024, 65535), dport=443, flags="S"), 1 / rate)


def port_scan(c, ports=range(1, 1025), rate=300):
    open_ports = {22, 80, 443}
    for p in ports:
        c.add(eth(ATTACKER_MAC, SERVER_MAC) / IP(src="10.0.0.99", dst=SERVER_IP, ttl=64)
              / TCP(sport=54321, dport=p, flags="S", window=1024), 1 / rate)
        reply = "SA" if p in open_ports else "RA"
        c.add(eth(SERVER_MAC, ATTACKER_MAC) / IP(src=SERVER_IP, dst="10.0.0.99", ttl=64)
              / TCP(sport=p, dport=54321, flags=reply), 0.0005)


def icmp_flood(c, n=800, rate=300):
    for _ in range(n):
        c.add(eth(ATTACKER_MAC, SERVER_MAC) / IP(src="10.0.0.77", dst=SERVER_IP, ttl=64)
              / ICMP(type=8) / Raw(b"x" * 56), 1 / rate)


def arp_spoof(c, n=20):
    """Attacker keeps telling the victims that the gateway's IP belongs to the attacker's MAC."""
    for _ in range(n):
        for ip, mac in CLIENTS:
            c.add(Ether(src=ATTACKER_MAC, dst=mac) / ARP(op=2, psrc=GW_IP, hwsrc=ATTACKER_MAC, pdst=ip, hwdst=mac), 0.05)
        c.add(eth(GW_MAC, CLIENTS[0][1]) / ARP(op=2, psrc=GW_IP, hwsrc=GW_MAC, pdst=CLIENTS[0][0], hwdst=CLIENTS[0][1]), 0.2)


def ip_spoof(c, n=60):
    """Packets claiming to be from a trusted internal host, but with the TTL of a far-away machine."""
    victim = CLIENTS[1][0]
    for i in range(n):
        real = i % 3 == 0
        c.add(eth(CLIENTS[1][1] if real else GW_MAC, SERVER_MAC)
              / IP(src=victim, dst=SERVER_IP, ttl=64 if real else random.choice([113, 115, 117]))
              / TCP(sport=random.randint(1024, 65535), dport=22, flags="A" if real else "S"), 0.08)


SCENARIOS = {
    "normal_traffic": [],
    "syn_flood": [syn_flood],
    "ddos_attack": [ddos],
    "port_scan": [port_scan],
    "icmp_flood": [icmp_flood],
    "arp_spoofing": [arp_spoof],
    "ip_spoofing": [ip_spoof],
    "mixed_attacks": [port_scan, syn_flood, icmp_flood, arp_spoof, ip_spoof, ddos],
}


def build(name):
    c = Capture()
    normal_traffic(c, 6)
    for attack in SCENARIOS[name]:
        attack(c)
        normal_traffic(c, 2)
    if not SCENARIOS[name]:
        normal_traffic(c, 10)
    return c.pkts


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    for name in sys.argv[1:] or SCENARIOS:
        pkts = build(name)
        wrpcap(os.path.join(OUT, name + ".pcap"), pkts)
        print(f"{name}.pcap: {len(pkts)} packets")
