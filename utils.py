"""
Network Packet Sniffer - Utilities & Educational Content
File: utils.py

This module contains:
1. Interactive Educational Guides on Networking Concepts (Packets, OSI Model, TCP vs UDP, IP Headers).
2. Terminal coloring utilities using Colorama.
3. Payload decoding helpers for extracting clean, printable ASCII characters safely.
4. Logging helpers to save captures to plain text (.log) and spreadsheet formats (.csv).

Written with detailed comments for educational purposes.
"""

import os
import csv
import datetime
from colorama import init, Fore, Style

# Initialize colorama to automatically reset styles after each print,
# and to support ANSI color codes on Windows Command Prompt/PowerShell.
init(autoreset=True)

# ==============================================================================
# 1. COLOR THEMES FOR GRAPHICAL TERMINAL OUTPUT
# ==============================================================================
# Consistent color schemes make the live capture feed easy to scan at a glance.
COLORS = {
    "TCP": Fore.CYAN + Style.BRIGHT,        # Cyan for TCP (reliable, streams)
    "UDP": Fore.GREEN + Style.BRIGHT,       # Green for UDP (fast, lightweight)
    "ICMP": Fore.YELLOW + Style.BRIGHT,     # Yellow for ICMP (ping, control messages)
    "ARP": Fore.MAGENTA + Style.BRIGHT,     # Magenta for ARP (hardware-to-IP mapping)
    "DNS": Fore.LIGHTBLUE_EX + Style.BRIGHT,# Light Blue for DNS queries
    "HTTP": Fore.LIGHTGREEN_EX + Style.BRIGHT, # Light Green for web traffic
    "HTTPS": Fore.LIGHTYELLOW_EX + Style.BRIGHT, # Light Yellow for secure web traffic
    "OTHER": Fore.WHITE,                    # White for other unrecognized protocols
    "SYSTEM": Fore.LIGHTRED_EX + Style.BRIGHT, # Red for errors, critical alerts
    "MENU": Fore.LIGHTMAGENTA_EX + Style.BRIGHT, # Magenta for menus and headers
    "TEXT": Fore.WHITE + Style.NORMAL,       # Standard white text
    "HIGHLIGHT": Fore.YELLOW + Style.BRIGHT  # Bright yellow for highlighting items
}

def color_text(text, color_name):
    """
    Wraps text with a specific color from the COLORS dictionary.
    Falls back to normal text if color is not found.
    """
    color = COLORS.get(color_name.upper(), COLORS["OTHER"])
    return f"{color}{text}{Style.RESET_ALL}"

# ==============================================================================
# 2. PRINTABLE PAYLOAD EXTRACTOR
# ==============================================================================
def get_payload_preview(payload_bytes, max_len=60):
    """
    Sanitizes raw byte payloads into safe, printable ASCII characters.
    
    Why is this necessary?
    Raw network packet payloads can contain arbitrary binary data (e.g., compressed data,
    compiled code, images, encryption keys). Sending raw binary data to a terminal can 
    trigger terminal control characters, causing screen corruption, weird characters,
    or terminal crash/lockups. 
    
    This function converts printable characters (ASCII 32 to 126) to standard text,
    and replaces all non-printable bytes with a dot ('.').
    """
    if not payload_bytes:
        return "No Payload"
    
    # Process up to max_len bytes to keep the console view clean and readable
    preview_bytes = payload_bytes[:max_len]
    chars = []
    
    for byte in preview_bytes:
        # ASCII printable character range is 32 (Space) to 126 (Tilde ~)
        if 32 <= byte <= 126:
            chars.append(chr(byte))
        else:
            chars.append(".")  # Dot acts as a placeholder for binary bytes
            
    preview = "".join(chars)
    
    # If the payload is longer than our preview threshold, add an ellipsis
    if len(payload_bytes) > max_len:
        preview += "..."
        
    return preview

# ==============================================================================
# 3. CSV AND PLAIN TEXT FILE LOGGING HELPERS
# ==============================================================================
def write_to_text_log(file_path, packet_dict):
    """
    Appends a single packet summary line to a standard plain text log file.
    """
    try:
        timestamp = packet_dict.get("timestamp", "")
        proto = packet_dict.get("protocol", "OTHER")
        src_ip = packet_dict.get("src_ip", "N/A")
        dst_ip = packet_dict.get("dst_ip", "N/A")
        src_port = packet_dict.get("src_port", "N/A")
        dst_port = packet_dict.get("dst_port", "N/A")
        length = packet_dict.get("length", 0)
        summary = packet_dict.get("summary", "")
        
        log_line = (
            f"[{timestamp}] Proto: {proto:<5} | "
            f"Src: {src_ip}:{src_port} -> Dst: {dst_ip}:{dst_port} | "
            f"Len: {length:<5} | {summary}\n"
        )
        
        with open(file_path, "a", encoding="utf-8") as f:
            f.write(log_line)
            
    except Exception as e:
        print(color_text(f"[-] Error writing to text log: {e}", "SYSTEM"))

def export_to_csv(file_path, packets_list):
    """
    Exports a list of captured packet dictionaries to a CSV spreadsheet.
    """
    if not packets_list:
        print(color_text("[-] No packets captured in this session to export.", "SYSTEM"))
        return False
        
    try:
        # Ensure the filename ends with .csv
        if not file_path.lower().endswith('.csv'):
            file_path += '.csv'
            
        fields = ["Timestamp", "Protocol", "Source IP", "Source Port", "Destination IP", "Destination Port", "Length", "Summary", "Payload Preview"]
        
        with open(file_path, mode="w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(fields) # Header row
            
            for p in packets_list:
                writer.writerow([
                    p.get("timestamp", ""),
                    p.get("protocol", "OTHER"),
                    p.get("src_ip", "N/A"),
                    p.get("src_port", "N/A"),
                    p.get("dst_ip", "N/A"),
                    p.get("dst_port", "N/A"),
                    p.get("length", 0),
                    p.get("summary", ""),
                    p.get("payload_preview", "")
                ])
                
        print(color_text(f"[+] Successfully exported {len(packets_list)} packet summaries to {file_path}", "UDP"))
        return True
    except Exception as e:
        print(color_text(f"[-] Failed to export CSV: {e}", "SYSTEM"))
        return False

# ==============================================================================
# 4. COMPREHENSIVE NETWORKING EDUCATIONAL HANDBOOK
# ==============================================================================
EDUCATIONAL_GUIDES = {
    "1": """
================================================================================
                         WHAT ARE NETWORK PACKETS?
================================================================================
Imagine you want to send a 500-page book to a friend by mail. Rather than putting
the entire book into one massive, heavy box that might get lost, damaged, or slow
down the entire postal system, you tear the book into individual pages. You put
each page in its own envelope, write the source and destination addresses on it,
number the page (e.g., "Page 34 of 500"), and mail them.

The postal service processes and delivers these envelopes individually. Some might
take different routes. Some might arrive out of order. Once your friend receives
all of them, they use the page numbers to assemble the book back into its original
form.

In computer networking, this is exactly how data travels. A "Packet" is the basic
unit of data transmitted over a network. Large data (like an image, a web page,
or a video) is broken down into small packets before transmission.

A packet consists of three core components:
1. HEADER: Contains meta-information needed to deliver the packet (like source
   and destination IP addresses, protocol types, sequence numbers). Think of
   this as the envelope.
2. PAYLOAD: The actual data or content being carried (e.g., a piece of an image,
   text of a chat message). Think of this as the letter inside the envelope.
3. TRAILER/FOOTER: Sometimes contains error-checking bits (like a cyclic
   redundancy check, CRC) to ensure the packet wasn't corrupted in transit.
================================================================================
""",
    "2": """
================================================================================
                         THE OSI MODEL BASICS
================================================================================
The OSI (Open Systems Interconnection) model is a conceptual framework that
standardizes how different computer systems communicate over a network. It splits
network communication into 7 distinct, logical layers. 

When a computer sends data, it flows from Layer 7 down to Layer 1 (Encapsulation).
When a computer receives data, it flows from Layer 1 up to Layer 7 (Decapsulation).

Here is the OSI stack from top to bottom:

+-------------------------------------------------------------------------------+
| LAYER 7: APPLICATION LAYER (Human-Computer Interaction)                      |
| Protocols: HTTP, HTTPS, DNS, FTP, SMTP                                       |
| What it does: The layer users directly interact with. Represents web browsers,|
| email clients, etc. e.g., requesting a webpage via HTTP.                      |
+-------------------------------------------------------------------------------+
| LAYER 6: PRESENTATION LAYER (Data Formatting and Encryption)                  |
| Protocols: SSL/TLS, JPEG, ASCII, JSON                                         |
| What it does: Translates, encrypts/decrypts, and compresses raw data so the   |
| Application layer can understand it.                                          |
+-------------------------------------------------------------------------------+
| LAYER 5: SESSION LAYER (Connection Establishment and Maintenance)             |
| Protocols: NetBIOS, RPC, Sockets                                             |
| What it does: Manages, maintains, and terminates communication sessions       |
| between two devices.                                                          |
+-------------------------------------------------------------------------------+
| LAYER 4: TRANSPORT LAYER (End-to-End Delivery & Reliability)                  |
| Protocols: TCP, UDP                                                           |
| What it does: Determines how data is moved. TCP guarantees delivery via      |
| flow control and error checking; UDP sends data as fast as possible.          |
+-------------------------------------------------------------------------------+
| LAYER 3: NETWORK LAYER (Path Determination & Logical Routing)                 |
| Protocols: IP (IPv4/IPv6), ICMP, IPsec, Routers                               |
| What it does: Routes packets across different networks using logical addresses|
| (IP addresses). Packets are routed from router to router at this layer.       |
+-------------------------------------------------------------------------------+
| LAYER 2: DATA LINK LAYER (Physical Addressing & Hop-to-Hop Delivery)          |
| Protocols: Ethernet, Wi-Fi (802.11), ARP, Switches                            |
| What it does: Packages IP packets into "Frames" and transmits them between     |
| directly connected devices using physical addresses (MAC addresses).          |
+-------------------------------------------------------------------------------+
| LAYER 1: PHYSICAL LAYER (Bit Transmission)                                    |
| Technology: Copper cables, Fiber optics, Radio waves, Hubs                    |
| What it does: Converts data into physical electrical signals, light pulses,   |
| or electromagnetic waves and transmits raw 1s and 0s over a physical medium.  |
+-------------------------------------------------------------------------------+

*HOW THIS SNIFFER WORKS*:
Our packet sniffer intercepts frames at Layer 2 (Data Link) and decodes Layer 3
(IP, ARP) and Layer 4 (TCP, UDP, ICMP) headers, up to Layer 7 payloads (DNS, HTTP).
================================================================================
""",
    "3": """
================================================================================
                       DIFFERENCE BETWEEN TCP AND UDP
================================================================================
At Layer 4 (Transport Layer), the two dominant protocols are TCP and UDP. They
have fundamentally different designs suited for different tasks.

--------------------------------------------------------------------------------
TCP (Transmission Control Protocol)       | UDP (User Datagram Protocol)
--------------------------------------------------------------------------------
1. Connection-Oriented:                   | 1. Connectionless:
   Before sending data, a "Three-Way      |    No setup is required. The sender
   Handshake" (SYN -> SYN-ACK -> ACK) is  |    just starts firing packets to the
   performed to establish a connection.   |    destination.
                                          |
2. Highly Reliable:                       | 2. Unreliable (Best-Effort):
   Packets are guaranteed to arrive. If a |    Packets are sent without knowing if
   packet is lost or corrupted, the       |    the receiver is online or if the
   receiver asks for a retransmission.    |    packet was lost. No retransmissions.
                                          |
3. Ordered Delivery:                      | 3. Unordered Delivery:
   Packets contain sequence numbers so    |    Packets arrive in whatever order they
   they are reassembled in the correct    |    happen to travel. No sequence
   order, regardless of how they arrived.  |    numbers are enforced.
                                          |
4. Flow and Congestion Control:           | 4. No Congestion Control:
   TCP dynamically throttles transmission |    Sends packets as fast as the network or
   speed to avoid overwhelming the network|    local device can handle, regardless of
   or receiver buffer.                    |    network traffic level.
                                          |
5. Heavyweight Header (20-60 bytes):      | 5. Lightweight Header (8 bytes):
   Contains sequence numbers, ACK flags,  |    Contains only Source Port, Dest Port,
   window size, checksums, options.       |    Length, and Checksum.
                                          |
6. Best for:                              | 6. Best for:
   Web browsing (HTTP/S), Email (SMTP),   |    Online gaming, Live video streaming,
   File transfers (FTP), SSH remote login. |    VoIP calls, DNS queries.
--------------------------------------------------------------------------------
================================================================================
""",
    "4": """
================================================================================
                          WHAT IP HEADERS CONTAIN
================================================================================
When data leaves the Transport Layer (TCP/UDP), it arrives at Layer 3 (Network
Layer), where it is wrapped inside an IP (Internet Protocol) envelope. The IP Header
contains essential routing information.

An IPv4 Header is typically 20 bytes long and contains the following crucial fields:

1. VERSION (4 bits):
   Identifies the IP version. For IPv4, this value is 4. For IPv6, it is 6.
2. INTERNET HEADER LENGTH / IHL (4 bits):
   Specifies the size of the header, which can vary if "Options" are included.
   Typically has a value of 5 (5 * 4 bytes = 20 bytes).
3. TYPE OF SERVICE / TOS (8 bits):
   Used to request quality-of-service parameters, e.g., low-delay or high-throughput.
4. TOTAL LENGTH (16 bits):
   The total size of the entire packet (IP Header + TCP/UDP Header + Payload).
   Maximum packet length is 65,535 bytes.
5. IDENTIFICATION, FLAGS, FRAGMENT OFFSET (32 bits total):
   Used when a packet is too large for a network link and must be broken into
   smaller fragments ("Fragmentation"). These fields help the destination
   reassemble the fragments.
6. TIME TO LIVE / TTL (8 bits):
   A safety counter to prevent packets from looping infinitely. Every router that
   forwards the packet decrements this number by 1. If TTL hits 0, the packet is
   dropped and an ICMP "Time Exceeded" message is sent back to the sender.
7. PROTOCOL (8 bits):
   Tells the receiving device which Transport protocol is inside the IP packet:
   - Protocol 6: TCP
   - Protocol 17: UDP
   - Protocol 1: ICMP
8. HEADER CHECKSUM (16 bits):
   Used for checking the IP header for corruption in transit.
9. SOURCE IP ADDRESS (32 bits):
   The unique IP address of the device that sent the packet (e.g., 192.168.1.50).
10. DESTINATION IP ADDRESS (32 bits):
    The unique IP address of the target device (e.g., 8.8.8.8).
================================================================================
"""
}
