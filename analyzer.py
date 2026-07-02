from scapy.all import sniff, IP, TCP, UDP
import datetime
from collections import defaultdict
import csv

packet_count = defaultdict(int)
THRESHOLD = 15
log_data = []

def analyze_packet(packet):
    if IP in packet:
        src = packet[IP].src
        dst = packet[IP].dst
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")

        if TCP in packet:
            proto = "TCP"
            port = packet[TCP].dport
        elif UDP in packet:
            proto = "UDP"
            port = packet[UDP].dport
        else:
            proto = "OTHER"
            port = "N/A"

        packet_count[src] += 1
        alert = "YES" if packet_count[src] > THRESHOLD else "NO"

        if alert == "YES":
            print(f"⚠️  ALERT: {src} has sent {packet_count[src]} packets!")
        else:
            print(f"[{timestamp}] {src} → {dst} | {proto} | Port: {port}")

        log_data.append([timestamp, src, dst, proto, port, alert])

def save_report():
    filename = f"report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    with open(filename, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(["Time", "Source IP", "Destination IP", "Protocol", "Port", "Alert"])
        writer.writerows(log_data)
    print(f"\n✅ Report saved as {filename}")

sniff(prn=analyze_packet, count=100)
save_report()