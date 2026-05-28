from scapy.layers.inet import IP, TCP, UDP, ICMP

def parse_raw_packet(packet):
    """Strips header offsets from binary network frames into organized metadata dictionaries."""
    if IP in packet:
        ip_layer = packet[IP]
        meta = {
            "src_ip": ip_layer.src,
            "dst_ip": ip_layer.dst,
            "length": len(packet),
            "protocol": "OTHER",
            "dst_port": None
        }
        
        if TCP in packet:
            meta["protocol"] = "TCP"
            meta["dst_port"] = packet[TCP].dport
        elif UDP in packet:
            meta["protocol"] = "UDP"
            meta["dst_port"] = packet[UDP].dport
        elif ICMP in packet:
            meta["protocol"] = "ICMP"
            
        return meta
    return None