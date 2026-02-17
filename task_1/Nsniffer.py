# sniffer.py
from scapy.all import sniff, IP, TCP, UDP, Raw

def capture_packet(packet):
    """Function to process and display captured packets"""
    if packet.haslayer(IP):
        ip_layer = packet[IP]

        # Display basic packet info
        print("\n========== PACKET ==========")
        print("Source IP:", ip_layer.src)
        print("Destination IP:", ip_layer.dst)

        # Detect protocol
        if packet.haslayer(TCP):
            proto = "TCP"
        elif packet.haslayer(UDP):
            proto = "UDP"
        else:
            proto = "Other"
        print("Protocol:", proto)

        # Extract payload
        if packet.haslayer(Raw):
            raw_payload = packet[Raw].load
            try:
                decoded = raw_payload.decode('utf-8')
                print("Payload:", decoded)
            except:
                print("Payload: [binary/encrypted data]")

        # Save summary to log file
        with open("packet_log.txt", "a") as f:
            f.write(f"{ip_layer.src} -> {ip_layer.dst} | {proto}\n")

print("Starting Network Sniffer... (Press Ctrl+C to stop)")
sniff(prn=capture_packet)

