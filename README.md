# Educational Network Packet Sniffer & Analyzer

A beginner-friendly, interactive Python command-line application built using `scapy` and `colorama`. This tool is designed exclusively for **educational learning, debugging, and authorized local testing purposes**. It helps students and networking enthusiasts understand how packets travel across the physical, data link, network, transport, and application layers of the OSI model.

---

## ⚠️ Important Legal & Ethical Disclaimer

> [!WARNING]  
> **Strictly Authorized Environments Only:**  
> This packet sniffer is designed solely for ethical study, academic demonstration, and testing on networks you own or have explicit, written authorization to monitor. Intercepting or sniffing network packets on public networks or networks without explicit permission is a violation of privacy rights and local laws (such as the Computer Fraud and Abuse Act in the US). 
> 
> **Zero Malicious Actions:**  
> This software contains **no** credential interception, password stealing, traffic injection, session hijacking, ARP spoofing, Man-in-the-Middle (MITM) capabilities, or malware characteristics. It is pure read-only monitoring tool.

---

## Key Features

- **Live Capture Stream**: Displays packet captures in real-time with vibrant protocol-based color codes.
- **Cascading Protocol Decoding**: Decodes L2 (Ethernet MAC addresses), L3 (IPv4/IPv6, ARP routing), L4 (TCP flags, UDP data, ICMP echo requests), and L7 (DNS queries, HTTP, HTTPS) traffic details.
- **Printable Payload Sanitizer**: Translates raw binary byte payloads into clean, readable ASCII text, replacing weird control codes with dots `.` to protect terminal stability.
- **Kernel-Level BPF Filtering**: Prompts for custom filter rules (filter by protocol, specific IP, or specific port) and converts them into Berkeley Packet Filter (BPF) syntax for high-performance sniffing.
- **Session Analysis Dashboard**: Renders a beautiful terminal summary report at the end of each session with visual progress bars and percentage distributions.
- **Text & CSV Persistence**: Automatically saves captured summaries to standard plain text log files and exports session records directly to CSV spreadsheets.
- **Interactive Console Handbook**: Built-in interactive study guides explaining network packets, the OSI Model, TCP vs UDP, and IP Header structures.

---

## 🛠️ Installation & Setup Guide

Since packet sniffing intercepts raw networking packets, it requires low-level drivers (on Windows) and elevated operating system permissions (on all platforms). Follow these steps carefully:

### Step 1: Install Capture Drivers (Windows Only)

On Windows, standard Python applications cannot directly tap into your Network Interface Card (NIC). You must install an external raw packet capture driver.

1. Download **Npcap** from the official page: [https://npcap.com/](https://npcap.com/)
2. Run the Npcap installer.
3. **CRITICAL:** During setup, ensure you check the box that says:
   `"Install Npcap in WinPcap API-compatible mode"`
4. Finish the installation. No system reboot is typically required.

*(On Linux, Scapy uses built-in kernel raw sockets directly, so no driver download is required.)*

### Step 2: Install Python Dependencies

Make sure you have Python 3 installed. Navigate to the project folder in your command line and install the required libraries:

```bash
pip install -r requirements.txt
```

---

## 🚀 Running the Sniffer

Because raw sockets are protected security assets, **you must execute this application with administrator/root privileges**.

### Windows (Administrator Command Prompt)

1. Press the **Windows Key**, type `cmd` or `powershell`.
2. Right-click on **Command Prompt** (or PowerShell) and choose **Run as Administrator**.
3. Navigate to the project directory:
   ```cmd
   cd c:\Users\hp\Desktop\Projects\task_1
   ```
4. Run the program:
   ```cmd
   python main.py
   ```

### Linux / macOS (Sudo Execution)

1. Open your terminal shell.
2. Navigate to the project directory.
3. Run the program with `sudo` prefix:
   ```bash
   sudo python3 main.py
   ```

---

## 📂 Project Structure

```
├── requirements.txt      # Python dependencies (scapy, colorama)
├── utils.py              # Educational guides, ANSI/Colorama themes, and file log writers
├── sniffer.py            # Core PacketAnalyzer engine, BPF syntax engine, and layer decoders
├── main.py               # Main CLI, user forms, privilege checks, and stats visualizer
└── README.md             # Setup guide, instructions, and ethical disclosures
```

---

## 📚 What You Will Learn

This project features detailed inline comments to help you master fundamental networking concepts:
- **Encapsulation**: How headers wrap payloads sequentially across layers.
- **Physical vs. Logical Addressing**: The role of Ethernet MAC addresses (L2) vs. IP Addresses (L3).
- **Transport Protocols**: The connection-oriented reliability of TCP (Three-Way Handshake, Sequence Numbers) vs. the lightweight speed of UDP.
- **Operational Codes**: How ARP and ICMP operate without traditional transport-layer port numbers.
- **BPF Filters**: How syntax strings configure hardware adapters to filter packets natively in the kernel.
