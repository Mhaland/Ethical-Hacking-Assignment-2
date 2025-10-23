#!/usr/bin/env python3

import scapy.all as sc
from scapy.layers.http import HTTPRequest
from scapy.layers.dns import DNS, DNSQR
import argparse
from collections import Counter

def analyze_pcap(pcap_file):
    try:
        packets = sc.rdpcap(pcap_file)
    except FileNotFoundError:
        print(f"Error: File not found: {pcap_file}")
        return
    except Exception as e:
        print(f"Error reading PCAP: {e}")
        return

    http_urls = []
    dns_queries = []
    top_talkers_ip = []
    protocol_counts = Counter()

    print(f"Analyzing {len(packets)} packets from {pcap_file}...\n")

    for pkt in packets:
        if pkt.haslayer(sc.IP):
            top_talkers_ip.append(pkt[sc.IP].src)
            protocol_counts[pkt[sc.IP].sprintf("%proto%")] += 1
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt.getlayer(DNS).qr == 0:
            try:
                query = pkt.getlayer(DNSQR).qname.decode('utf-8')
                if query not in dns_queries:
                    dns_queries.append(query)
            except Exception as e:
                pass 

        if pkt.haslayer(HTTPRequest):
            try:
                host = pkt[HTTPRequest].Host.decode('utf-8')
                path = pkt[HTTPRequest].Path.decode('utf-8')
                url = f"http://{host}{path}"
                if url not in http_urls:
                    http_urls.append(url)
            except Exception as e:
                pass

    print("Top 5 Talkers:")
    talker_counts = Counter(top_talkers_ip)
    for ip, count in talker_counts.most_common(5):
        print(f"    {ip:<18}: {count} packets")

    print("\nProtocol Counts:")
    for proto, count in protocol_counts.items():
        print(f"    {proto:<10}: {count} packets")

    print("\nUnique DNS Queries Found:")
    if dns_queries:
        for query in sorted(dns_queries):
            print(f"    {query}")
    else:
        print("No DNS queries found.")

    print("\nUnique HTTP URLs Visited:")
    if http_urls:
        for url in sorted(http_urls):
            print(f"    {url}")
    else:
        print("No HTTP URLs found.")

def main():
    parser = argparse.ArgumentParser(description="PCAP Analyzer")
    parser.add_argument("-f", "--file", required=True, help="PCAP file to analyze")
    args = parser.parse_args()

    analyze_pcap(args.file)

if __name__ == "__main__":
    main()
