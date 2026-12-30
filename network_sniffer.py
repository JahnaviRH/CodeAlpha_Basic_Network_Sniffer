
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

def analyze_packet(packet):

    if IP in packet:

        source = packet[IP].src
        destination = packet[IP].dst

        print("\n------------------------------")
        print("      NETWORK PACKET")
        print("------------------------------")

        print("Source IP:", source)
        print("Destination IP:", destination)

        if TCP in packet:
            print("Protocol: TCP")
            print("Source Port:", packet[TCP].sport)
            print("Destination Port:", packet[TCP].dport)

        elif UDP in packet:
            print("Protocol: UDP")
            print("Source Port:", packet[UDP].sport)
            print("Destination Port:", packet[UDP].dport)

        elif ICMP in packet:
            print("Protocol: ICMP")

        else:
            print("Protocol: Other")

        if Raw in packet:
            payload = bytes(packet[Raw].load)
            print("Payload Preview:", payload[:30].hex())

        print("------------------------------")


print("Basic Network Sniffer Started...")
print("Capturing up to 30 IP packets...")
print("Press Ctrl+C to stop.")

sniff(
    filter="ip",
    prn=analyze_packet,
    count=30,
    store=False
)

print("\nPacket capturing completed.")
