"""
Network Packet Sniffer - Sniffer Engine
File: sniffer.py

This module contains the core packet interception and analysis engine. 
Using the scapy library, it handles:
1. Discovering active network interfaces.
2. Building BPF (Berkeley Packet Filter) syntax.
3. Parsing raw scapy packets into structured python dictionaries (decoding L2, L3, L4, and L7 layers).
4. Running the live packet sniffing loop safely.
5. Tracking traffic statistics.

Written with detailed comments for educational purposes.
"""

import sys
import datetime
import traceback
import scapy.all as scapy
from colorama import Fore, Style

# Import helpers from our utils module
import utils

# ==============================================================================
# 1. NETWORK INTERFACE UTILITIES
# ==============================================================================
def get_interfaces():
    """
    Discovers and gathers available network interfaces on the host operating system.
    
    Why are interfaces important?
    A network interface (NIC - Network Interface Card) is the hardware (or virtual software)
    component that connects your computer to a network (e.g., Ethernet cable, Wi-Fi antenna).
    To sniff packets, we must tell Scapy which specific interface's traffic to capture.
    
    On Windows, interfaces are often identified by complex GUID strings, but they also have
    friendly names (like "Wi-Fi" or "Ethernet"). On Linux, they have simple names like "eth0"
    or "wlan0". This function returns a structured list containing names and descriptions.
    """
    interfaces = []
    try:
        # Scapy's IFACES object is a rich data structure mapping interface IDs to details
        ifaces = scapy.IFACES.data
        for idx, (key, iface) in enumerate(ifaces.items()):
            # Read metadata from Scapy's interface object safely
            name = getattr(iface, "name", str(key))
            desc = getattr(iface, "description", "")
            ip = getattr(iface, "ip", "No IP")
            mac = getattr(iface, "mac", "No MAC")
            
            # Format friendly names: on Windows desc is useful, on Linux name is standard
            display_name = desc if desc else name
            interfaces.append({
                "index": idx + 1,
                "key": key,
                "name": name,
                "display_name": display_name,
                "ip": ip,
                "mac": mac
            })
    except Exception as e:
        # Fallback to a simpler interface list if Scapy's detailed IFACES fails
        try:
            raw_list = scapy.get_if_list()
            for idx, item in enumerate(raw_list):
                interfaces.append({
                    "index": idx + 1,
                    "key": item,
                    "name": item,
                    "display_name": item,
                    "ip": "N/A",
                    "mac": "N/A"
                })
        except Exception:
            pass # Return empty list if both methods fail
            
    return interfaces

# ==============================================================================
# 2. BPF (BERKELEY PACKET FILTER) SYNTAX GENERATOR
# ==============================================================================
def build_bpf_filter(protocol=None, ip=None, port=None):
    """
    Generates a valid Berkeley Packet Filter (BPF) filter string based on user inputs.
    
    What is a BPF Filter?
    BPF is a highly efficient kernel-level packet filtering mechanism.
    If we capture ALL packets and filter them in Python code, our CPU will be overloaded,
    and we will drop packets. BPF allows us to tell the operating system kernel:
    "Only pass packets matching these criteria to Python."
    
    BPF syntax example: "tcp and host 192.168.1.1 and port 80"
    """
    filters = []
    
    # 1. Protocol filtering
    if protocol:
        proto_lower = protocol.lower().strip()
        if proto_lower in ["tcp", "udp", "icmp", "arp"]:
            filters.append(proto_lower)
        elif proto_lower == "dns":
            # DNS is typically UDP port 53 (could be TCP, but UDP is standard)
            filters.append("udp port 53")
        elif proto_lower == "http":
            # HTTP is TCP port 80
            filters.append("tcp port 80")
        elif proto_lower == "https":
            # HTTPS is TCP port 443
            filters.append("tcp port 443")
            
    # 2. IP Address filtering (covers both source and destination)
    if ip:
        ip_clean = ip.strip()
        if ip_clean:
            filters.append(f"host {ip_clean}")
            
    # 3. Port filtering (covers both source and destination)
    if port:
        port_clean = str(port).strip()
        if port_clean.isdigit():
            filters.append(f"port {port_clean}")
            
    # Combine individual statements with 'and'
    return " and ".join(filters) if filters else None

# ==============================================================================
# 3. CORE PACKET ANALYZER ENGINE
# ==============================================================================
class PacketAnalyzer:
    """
    Handles live sniffing execution, packet decoding, and statistics tracking.
    """
    def __init__(self, log_file=None):
        # Stats tracking
        self.stats = {
            "Total": 0,
            "TCP": 0,
            "UDP": 0,
            "ICMP": 0,
            "ARP": 0,
            "DNS": 0,
            "HTTP": 0,
            "HTTPS": 0,
            "Other": 0
        }
        
        # Real-time plain text logging path
        self.log_file = log_file
        
        # Session packet history (for CSV export on exit)
        self.session_packets = []
        
        # Controls the active sniffing loop
        self.is_sniffing = False

    def reset_session(self):
        """
        Resets captured packets and traffic stats for a new sniff session.
        """
        self.session_packets.clear()
        for key in self.stats:
            self.stats[key] = 0

    def decode_packet(self, packet):
        """
        Decodes a raw Scapy packet into a structured dictionary.
        
        This demonstrates the packet decapsulation workflow:
        1. Read Ethernet layer (L2) to inspect physical addressing (MACs) if needed.
        2. Read IP or IPv6 layer (L3) to inspect logical routing (Source & Destination IPs).
        3. Read Transport layer (L4) (TCP, UDP, ICMP) to extract logical ports or codes.
        4. Detect Application layer (L7) protocols (DNS, HTTP, HTTPS) via ports and layers.
        5. Extract and sanitize payload payload (safe ASCII text preview).
        """
        packet_dict = {
            "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "length": len(packet),
            "protocol": "OTHER",
            "src_ip": "N/A",
            "dst_ip": "N/A",
            "src_port": "N/A",
            "dst_port": "N/A",
            "summary": "",
            "payload_preview": "No Payload"
        }
        
        # 1. LAYER 2 - DATA LINK LAYER
        # Check if the packet contains an Ethernet frame. This gives physical MAC addresses.
        src_mac = "N/A"
        dst_mac = "N/A"
        if packet.haslayer(scapy.Ether):
            src_mac = packet[scapy.Ether].src
            dst_mac = packet[scapy.Ether].dst
            packet_dict["src_ip"] = src_mac  # Fallback to MAC addresses if L3 IP is missing
            packet_dict["dst_ip"] = dst_mac
            
        # 2. LAYER 3 - NETWORK LAYER (IPv4, IPv6, ARP)
        # Check for IPv4 Address Header
        if packet.haslayer(scapy.IP):
            packet_dict["src_ip"] = packet[scapy.IP].src
            packet_dict["dst_ip"] = packet[scapy.IP].dst
            packet_dict["protocol"] = "IP"
            
        # Check for IPv6 Address Header
        elif packet.haslayer(scapy.IPv6):
            packet_dict["src_ip"] = packet[scapy.IPv6].src
            packet_dict["dst_ip"] = packet[scapy.IPv6].dst
            packet_dict["protocol"] = "IPv6"
            
        # Check for ARP (Address Resolution Protocol)
        # ARP operates between L2 and L3. It is used to resolve a known IP address to a physical MAC address.
        elif packet.haslayer(scapy.ARP):
            packet_dict["protocol"] = "ARP"
            packet_dict["src_ip"] = packet[scapy.ARP].psrc # Protocol Source IP (sender IP)
            packet_dict["dst_ip"] = packet[scapy.ARP].pdst # Protocol Destination IP (target IP)
            
            # ARP packages contain operation codes: 1 for request ("Who has IP X?"), 2 for reply ("IP X is at MAC Y")
            op = packet[scapy.ARP].op
            op_name = "Request" if op == 1 else "Reply" if op == 2 else f"Op={op}"
            packet_dict["summary"] = f"ARP {op_name} | {src_mac} -> {dst_mac}"
            self.stats["ARP"] += 1
            
        # 3. LAYER 4 - TRANSPORT LAYER (TCP, UDP, ICMP) & LAYER 7 APPLICATION LAYER
        # Check for TCP Layer
        if packet.haslayer(scapy.TCP):
            packet_dict["protocol"] = "TCP"
            packet_dict["src_port"] = packet[scapy.TCP].sport
            packet_dict["dst_port"] = packet[scapy.TCP].dport
            self.stats["TCP"] += 1
            
            # Application Layer Port Detection
            # Port 80 = Unencrypted HTTP traffic
            if packet_dict["src_port"] == 80 or packet_dict["dst_port"] == 80:
                packet_dict["protocol"] = "HTTP"
                self.stats["HTTP"] += 1
            # Port 443 = Encrypted HTTPS traffic (TLS handshake/encrypted records)
            elif packet_dict["src_port"] == 443 or packet_dict["dst_port"] == 443:
                packet_dict["protocol"] = "HTTPS"
                self.stats["HTTPS"] += 1
                
            flags = packet[scapy.TCP].flags
            packet_dict["summary"] = f"TCP Flags: {flags} | Seq: {packet[scapy.TCP].seq}"
            
        # Check for UDP Layer
        elif packet.haslayer(scapy.UDP):
            packet_dict["protocol"] = "UDP"
            packet_dict["src_port"] = packet[scapy.UDP].sport
            packet_dict["dst_port"] = packet[scapy.UDP].dport
            self.stats["UDP"] += 1
            
            # Application Layer Port Detection
            # Port 53 = DNS (Domain Name System) queries/responses
            if packet_dict["src_port"] == 53 or packet_dict["dst_port"] == 53 or packet.haslayer(scapy.DNS):
                packet_dict["protocol"] = "DNS"
                self.stats["DNS"] += 1
                
                if packet.haslayer(scapy.DNS) and packet[scapy.DNS].qr == 0:
                    # DNS Query (Requesting IP for a domain name)
                    qname = packet[scapy.DNSQR].qname.decode('utf-8', errors='ignore') if packet.haslayer(scapy.DNSQR) else "Unknown"
                    packet_dict["summary"] = f"DNS Query: {qname}"
                elif packet.haslayer(scapy.DNS) and packet[scapy.DNS].qr == 1:
                    # DNS Response
                    packet_dict["summary"] = "DNS Response"
                    
            if not packet_dict["summary"]:
                packet_dict["summary"] = f"UDP Length: {packet[scapy.UDP].len}"
                
        # Check for ICMP (Internet Control Message Protocol)
        # ICMP operates directly on top of IP (Layer 3). It carries operational queries and error control messages.
        # Classic example: ping commands send ICMP Echo Requests and receive ICMP Echo Replies.
        elif packet.haslayer(scapy.ICMP):
            packet_dict["protocol"] = "ICMP"
            self.stats["ICMP"] += 1
            
            icmp_type = packet[scapy.ICMP].type
            icmp_code = packet[scapy.ICMP].code
            
            # ICMP Type mapping: 8 is Echo Request (ping), 0 is Echo Reply (pong)
            type_name = "Echo Request (Ping)" if icmp_type == 8 else "Echo Reply (Pong)" if icmp_type == 0 else f"Type={icmp_type}"
            packet_dict["summary"] = f"ICMP {type_name} | Code: {icmp_code}"
            
        # Check for Other protocol types
        if packet_dict["protocol"] == "OTHER" or packet_dict["protocol"] in ["IP", "IPv6"]:
            # Fallback to standard scapy parsing summary
            packet_dict["summary"] = packet.summary()
            self.stats["Other"] += 1
            
        self.stats["Total"] += 1
        
        # 4. PAYLOAD EXTRACTION
        # Raw unstructured bytes in packets are represented by the Scapy Raw layer
        if packet.haslayer(scapy.Raw):
            raw_payload = bytes(packet[scapy.Raw].load)
            packet_dict["payload_preview"] = utils.get_payload_preview(raw_payload)
            
        return packet_dict

    def packet_callback(self, packet):
        """
        Callback executed by Scapy for every single packet captured.
        
        It processes, visualizes, and records the packet details.
        """
        # Ensure we can shut down the loop safely
        if not self.is_sniffing:
            return
            
        try:
            # 1. Parse and extract metadata from the raw packet
            p_data = self.decode_packet(packet)
            
            # 2. Append parsed packet to session list (so we can export to CSV later)
            self.session_packets.append(p_data)
            
            # 3. Log to plain text file in real time if a path is configured
            if self.log_file:
                utils.write_to_text_log(self.log_file, p_data)
                
            # 4. Render colored representation to terminal
            proto = p_data["protocol"]
            ts = p_data["timestamp"]
            src = f"{p_data['src_ip']}:{p_data['src_port']}" if p_data['src_port'] != "N/A" else p_data['src_ip']
            dst = f"{p_data['dst_ip']}:{p_data['dst_port']}" if p_data['dst_port'] != "N/A" else p_data['dst_ip']
            length = p_data["length"]
            summary = p_data["summary"]
            payload = p_data["payload_preview"]
            
            # Format columns beautifully for visual spacing
            col_ts = f"[{ts}]"
            col_proto = f"{proto:<5}"
            col_flow = f"{src} -> {dst}"
            col_len = f"Len={length:<4}"
            col_sum = f"({summary})"
            col_pay = f"Payload: {payload}"
            
            # Apply protocol-specific color codes
            colored_proto = utils.color_text(col_proto, proto)
            colored_ts = utils.color_text(col_ts, "OTHER")
            colored_flow = utils.color_text(col_flow, "TEXT")
            colored_len = utils.color_text(col_len, "OTHER")
            colored_sum = utils.color_text(col_sum, "OTHER")
            colored_pay = utils.color_text(col_pay, "TEXT")
            
            # Construct standard terminal line
            terminal_line = f"{colored_ts} {colored_proto} | {colored_flow} | {colored_len} {colored_sum}\n  └─ {colored_pay}"
            print(terminal_line)
            
        except Exception as e:
            # Avoid crashing the entire sniffer thread if one packet decoding fails
            err_msg = utils.color_text(f"[-] Packet callback error: {e}", "SYSTEM")
            print(err_msg, file=sys.stderr)
            # Log exact traceback for debugging purposes
            # traceback.print_exc()

    def start_sniffing(self, interface_name, bpf_filter=None):
        """
        Executes Scapy's synchronous network sniffer loop on the specified interface.
        
        Can be terminated gracefully by setting `self.is_sniffing = False` or via standard KeyboardInterrupt.
        """
        self.is_sniffing = True
        
        # Format BPF explanation string for logging
        bpf_desc = f"BPF: '{bpf_filter}'" if bpf_filter else "None (capturing all traffic)"
        
        print("\n" + "="*80)
        print(utils.color_text(f"[+] Starting packet capture on interface: {interface_name}", "UDP"))
        print(utils.color_text(f"[+] Filtering applied: {bpf_desc}", "UDP"))
        print(utils.color_text("[+] Real-time packet capture streaming below. Press CTRL+C to STOP sniffing...", "ICMP"))
        print("="*80 + "\n")
        
        try:
            # Scapy sniff loop parameters:
            # - iface: Network interface card to sniff on.
            # - filter: BPF syntax for kernel-level filtering.
            # - prn: Callback function to run for every packet captured.
            # - store: 0 (tells Scapy not to accumulate packet objects in RAM, avoiding memory exhaustion).
            # - stop_filter: Lambda checked for each packet; returns True to break out of sniffing.
            scapy.sniff(
                iface=interface_name,
                filter=bpf_filter,
                prn=self.packet_callback,
                store=0,
                stop_filter=lambda x: not self.is_sniffing
            )
        except KeyboardInterrupt:
            # This is naturally caught when user presses Ctrl+C in standard execution
            pass
        except Exception as e:
            print(utils.color_text(f"\n[-] Sniffing crashed: {e}", "SYSTEM"))
            print(utils.color_text("[-] Hint: Check if interface is correct, or if you have administrator/root permissions.", "HIGHLIGHT"))
        finally:
            self.is_sniffing = False
            print(utils.color_text("\n[!] Live capture streaming stopped.", "ICMP"))
