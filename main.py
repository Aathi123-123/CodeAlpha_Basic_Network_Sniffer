"""
Network Packet Sniffer - Interactive CLI
File: main.py

This is the main entry point for the Network Packet Sniffer. It includes:
1. Administrator/root privilege checks for socket access.
2. An interactive terminal UI with colored ASCII banner, navigation menus, and helpful prompts.
3. Menu navigation for capturing packets, reading the educational handbook, or getting setup help.
4. Clean validation of user inputs (interfaces, filters, and file pathways).
5. A gorgeous post-capture stats visualizer with custom text-based bar charts.

Written with detailed comments for educational purposes.
"""

import os
import sys
import ctypes
import time

# Handle potentially missing third-party dependencies gracefully for beginners.
try:
    from colorama import Fore, Style
    import utils
    import sniffer
except ImportError as e:
    # Print a clear instructions box without relying on colorama (since it might be what failed to import)
    print("\n" + "!" * 80)
    print(" [ERROR] MISSING SYSTEM DEPENDENCIES DETECTED!")
    print("!" * 80)
    print(f" Could not load module: {e}")
    print("\n Network packet sniffing requires the 'scapy' and 'colorama' libraries.")
    print(" To install them, please run this command in your terminal:")
    print("   pip install -r requirements.txt")
    print("\n Or run:")
    print("   pip install scapy colorama")
    print("*" * 80)
    input("\nPress Enter to exit...")
    sys.exit(1)

# ==============================================================================
# 1. PRIVILEGE VERIFICATION
# ==============================================================================
def check_admin_privileges():
    """
    Checks if the script is running with root/administrator privileges.
    
    Why are admin privileges required?
    Packet sniffers access the Network Interface Card (NIC) at Layer 2 (Data Link Layer)
    or use "raw sockets". Standard users are not allowed to intercept raw network traffic
    for security reasons. Thus, the OS blocks raw socket creation unless the script
    is run with "Administrator" (Windows) or "root" (Linux/macOS) rights.
    """
    try:
        if os.name == 'nt':
            # Windows: Check if user is in the local Administrators group
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            # Linux/Unix: Check if the Effective User ID (EUID) is 0 (root)
            return os.getuid() == 0
    except Exception:
        # Fall back to False for safety if check errors out
        return False

# ==============================================================================
# 2. BEAUTIFUL CLI VISUAL COMPONENTS
# ==============================================================================
def clear_screen():
    """
    Clears the terminal screen based on the operating system.
    """
    os.system('cls' if os.name == 'nt' else 'clear')

def show_banner():
    """
    Displays a premium, colored ASCII art banner for the CLI.
    """
    banner = f"""
{Fore.LIGHTMAGENTA_EX}  _    _                 _          ____                 
{Fore.LIGHTMAGENTA_EX} | |  | |               | |        |  _ \\                
{Fore.LIGHTCYAN_EX} | |__| | __ _  ___| | __  __ _  | |_) | ___  ___  ___ 
{Fore.LIGHTCYAN_EX} |  __  |/ _` |/ __| |/ / / _` | |  _ < / _ \\/ _ \\/ __|
{Fore.LIGHTBLUE_EX} | |  | | (_| | (__|   < | (_| | | |_) |  __/  __/\\__ \\
{Fore.LIGHTBLUE_EX} |_|  |_|\\__,_|\\___|_|\\_\\ \\__,_| |____/ \\___|\\___||___/
{Style.BRIGHT}{Fore.YELLOW}        >> HACKABEES NETWORK PACKET SNIFFER <<
  {Fore.RED}[FOR ETHICAL LEARNING, DEBUGGING, & AUTHORIZED LOCAL TESTING ONLY]
    """
    print(banner)

def render_statistics(stats):
    """
    Renders a stunning, premium terminal dashboard displaying captured packet statistics,
    featuring custom text-based bar charts and percentages.
    """
    total = stats.get("Total", 0)
    
    print("\n" + "╔" + "═"*78 + "╗")
    print("║" + utils.color_text("               SESSION TRAFFIC ANALYSIS & STATISTICS                  ", "MENU") + "║")
    print("╠" + "═"*78 + "╣")
    
    # Format line utility
    def print_stat_row(name, count, color_name):
        percentage = (count / total * 100) if total > 0 else 0.0
        
        # Render a simple visual bar chart: 15 cells wide
        bar_width = 15
        filled_cells = int(round((percentage / 100.0) * bar_width))
        bar_str = "█" * filled_cells + "░" * (bar_width - filled_cells)
        
        # Apply protocol coloring to the bar chart and counts
        colored_bar = utils.color_text(bar_str, color_name)
        colored_name = utils.color_text(f"{name:<10}", color_name)
        
        line = f"  {colored_name} : {count:<5} packets  [{colored_bar}]  {percentage:>5.1f}%"
        # Pad string to fit inside double borders
        print(f"║ {line:<91} ║") # Account for ANSI escape sequences length offsets (14 physical margin padding)

    # Let's count printable string length separately for safety:
    # 78 characters inside the border.
    print(f"║   Total Packets Intercepted: {utils.color_text(str(total), 'HIGHLIGHT'):<68} ║")
    print("╟" + "─"*78 + "╢")
    
    print_stat_row("TCP", stats.get("TCP", 0), "TCP")
    print_stat_row("UDP", stats.get("UDP", 0), "UDP")
    print_stat_row("ICMP", stats.get("ICMP", 0), "ICMP")
    print_stat_row("ARP", stats.get("ARP", 0), "ARP")
    print_stat_row("DNS", stats.get("DNS", 0), "DNS")
    print_stat_row("HTTP", stats.get("HTTP", 0), "HTTP")
    print_stat_row("HTTPS", stats.get("HTTPS", 0), "HTTPS")
    print_stat_row("Other", stats.get("Other", 0), "OTHER")
    
    print("╚" + "═"*78 + "╝\n")

# ==============================================================================
# 3. INTERACTIVE SNIFFING WORKFLOW
# ==============================================================================
def handle_sniffing(analyzer):
    """
    Guides the user through setting up filters, choosing an interface, 
    running the live capture, and saving/exporting session data.
    """
    clear_screen()
    show_banner()
    
    print(utils.color_text("--- STEP 1: INTERFACE DISCOVERY & SELECTION ---", "HIGHLIGHT"))
    interfaces = sniffer.get_interfaces()
    
    if not interfaces:
        print(utils.color_text("[-] No network interfaces detected! Ensure Scapy is fully installed.", "SYSTEM"))
        input("\nPress Enter to return to the Main Menu...")
        return
        
    # Print discovered interfaces beautifully
    print(f"{'No.':<4} | {'Name/GUID':<36} | {'IP Address':<15} | {'Description'}")
    print("-" * 80)
    for iface in interfaces:
        display_desc = iface["display_name"]
        # Trim description if too long
        if len(display_desc) > 30:
            display_desc = display_desc[:27] + "..."
        print(f"{iface['index']:<4} | {iface['name'][:36]:<36} | {iface['ip']:<15} | {display_desc}")
        
    # Get user interface choice
    selected_iface = None
    while True:
        try:
            choice = input(utils.color_text("\nSelect network interface number to sniff: ", "HIGHLIGHT")).strip()
            if not choice:
                print(utils.color_text("[-] Selection cannot be empty.", "SYSTEM"))
                continue
                
            idx = int(choice)
            matched = [i for i in interfaces if i["index"] == idx]
            if matched:
                selected_iface = matched[0]
                break
            else:
                print(utils.color_text(f"[-] Invalid number. Please enter a value between 1 and {len(interfaces)}.", "SYSTEM"))
        except ValueError:
            print(utils.color_text("[-] Please enter a valid integer.", "SYSTEM"))
            
    print(utils.color_text(f"\n[+] Selected: {selected_iface['display_name']} ({selected_iface['name']})", "UDP"))
    
    # Setup optional filtering
    print("\n" + utils.color_text("--- STEP 2: PACKET CAPTURING FILTERS ---", "HIGHLIGHT"))
    print("Applying filters ensures you only see relevant packets, keeping details clean.")
    
    # 1. Protocol filter choice
    print("\nSelect Protocol Filter:")
    print("1. All Traffic (No filter)")
    print("2. TCP Only (Websites, files, streams)")
    print("3. UDP Only (DNS, video streams, fast packets)")
    print("4. ICMP Only (Ping requests/replies, control signals)")
    print("5. ARP Only (Local IP-to-MAC resolution broadcasts)")
    print("6. DNS Only (Domain resolution on port 53)")
    print("7. HTTP Only (Unencrypted web traffic on port 80)")
    print("8. HTTPS Only (Encrypted web traffic on port 443)")
    
    proto_filter = None
    while True:
        proto_choice = input(utils.color_text("\nEnter filter choice (1-8) [Default: 1]: ", "HIGHLIGHT")).strip()
        if not proto_choice:
            proto_filter = None
            break
        if proto_choice == "1":
            proto_filter = None
            break
        elif proto_choice == "2":
            proto_filter = "TCP"
            break
        elif proto_choice == "3":
            proto_filter = "UDP"
            break
        elif proto_choice == "4":
            proto_filter = "ICMP"
            break
        elif proto_choice == "5":
            proto_filter = "ARP"
            break
        elif proto_choice == "6":
            proto_filter = "DNS"
            break
        elif proto_choice == "7":
            proto_filter = "HTTP"
            break
        elif proto_choice == "8":
            proto_filter = "HTTPS"
            break
        else:
            print(utils.color_text("[-] Invalid selection. Enter a number between 1 and 8.", "SYSTEM"))
            
    # 2. IP Address filter
    ip_filter = input(utils.color_text("\nFilter by specific IP (e.g. 192.168.1.1) [Press ENTER to skip]: ", "HIGHLIGHT")).strip()
    if not ip_filter:
        ip_filter = None
        
    # 3. Port filter
    port_filter = None
    while True:
        port_input = input(utils.color_text("Filter by specific Port number (e.g. 80) [Press ENTER to skip]: ", "HIGHLIGHT")).strip()
        if not port_input:
            port_filter = None
            break
        if port_input.isdigit():
            port_filter = int(port_input)
            break
        else:
            print(utils.color_text("[-] Port must be a valid integer.", "SYSTEM"))
            
    # Assemble the BPF filter
    bpf_filter = sniffer.build_bpf_filter(proto_filter, ip_filter, port_filter)
    
    # Optional Live Text Logging
    print("\n" + utils.color_text("--- STEP 3: PERSISTENCE & FILE LOGGING ---", "HIGHLIGHT"))
    log_choice = input(utils.color_text("Save real-time packet summaries to a text log file? (y/N): ", "HIGHLIGHT")).strip().lower()
    
    log_file_path = None
    if log_choice == 'y':
        while True:
            log_name = input(utils.color_text("Enter log filename [Default: capture.log]: ", "HIGHLIGHT")).strip()
            if not log_name:
                log_file_path = "capture.log"
            else:
                log_file_path = log_name if log_name.endswith('.log') else f"{log_name}.log"
            
            try:
                # Test file write permissions
                with open(log_file_path, "a", encoding="utf-8") as f:
                    pass
                print(utils.color_text(f"[+] Real-time summaries will be appended to '{log_file_path}'", "UDP"))
                break
            except Exception as e:
                print(utils.color_text(f"[-] Invalid file path or no write permissions: {e}", "SYSTEM"))
                
    # Prepare Analyzer object
    analyzer.reset_session()
    analyzer.log_file = log_file_path
    
    # 4. START LIVE SNIFFING
    start_input = input(utils.color_text("\nReady! Press ENTER to start capturing...", "HIGHLIGHT"))
    
    # Sniff loop blocks until KeyboardInterrupt (Ctrl+C)
    start_time = time.time()
    analyzer.start_sniffing(selected_iface["name"], bpf_filter)
    elapsed_time = time.time() - start_time
    
    # Calculate captured count
    total_captured = analyzer.stats["Total"]
    
    if total_captured > 0:
        # 5. RENDER BEAUTIFUL STATISTICS
        render_statistics(analyzer.stats)
        print(utils.color_text(f"  Session Duration : {elapsed_time:.1f} seconds", "OTHER"))
        pps = total_captured / elapsed_time if elapsed_time > 0 else 0
        print(utils.color_text(f"  Capture Rate     : {pps:.1f} packets/second", "OTHER"))
        
        # 6. EXPORT TO CSV PROMPT
        csv_choice = input(utils.color_text("\nWould you like to export these captured packets to a CSV spreadsheet? (Y/n): ", "HIGHLIGHT")).strip().lower()
        if csv_choice != 'n':
            while True:
                csv_name = input(utils.color_text("Enter CSV filename [Default: capture_session.csv]: ", "HIGHLIGHT")).strip()
                if not csv_name:
                    csv_name = "capture_session.csv"
                
                success = utils.export_to_csv(csv_name, analyzer.session_packets)
                if success:
                    break
                else:
                    retry = input(utils.color_text("Failed to save. Try a different filename? (Y/n): ", "HIGHLIGHT")).strip().lower()
                    if retry == 'n':
                        break
    else:
        print(utils.color_text("\n[!] No packets were captured during this session.", "SYSTEM"))
        
    input("\nSession completed. Press Enter to return to the Main Menu...")

# ==============================================================================
# 4. EDUCATIONAL HANDBOOK VIEWER
# ==============================================================================
def display_education_guide():
    """
    Renders the interactive networking handbook in the console menu.
    """
    while True:
        clear_screen()
        show_banner()
        print(utils.color_text("================================================================================", "HIGHLIGHT"))
        print(utils.color_text("                        INTERACTIVE NETWORKING HANDBOOK                        ", "MENU"))
        print(utils.color_text("================================================================================", "HIGHLIGHT"))
        print("Select a topic to explore or press ENTER to return:")
        print("1. What are Network Packets? (Structures, headers, encapsulations)")
        print("2. The OSI Model Basics (Learn the 7 layers of communication)")
        print("3. TCP vs UDP (Core Transport Layer protocol comparisons)")
        print("4. What IP Headers Contain (Deep dive into logical addressing packets)")
        print("5. Back to Main Menu")
        
        choice = input(utils.color_text("\nChoose topic (1-5): ", "HIGHLIGHT")).strip()
        if not choice or choice == "5":
            break
            
        guide_text = utils.EDUCATIONAL_GUIDES.get(choice)
        if guide_text:
            clear_screen()
            print(utils.color_text(guide_text, "TEXT"))
            input(utils.color_text("\nPress Enter to return to the Handbook Menu...", "HIGHLIGHT"))
        else:
            print(utils.color_text("[-] Invalid selection. Enter 1-5.", "SYSTEM"))
            time.sleep(1)

# ==============================================================================
# 5. USER MANUAL & TROUBLESHOOTING HELP
# ==============================================================================
def display_help_manual():
    """
    Displays technical pre-requisites and setup instructions for Windows/Linux hosts.
    """
    clear_screen()
    show_banner()
    help_text = f"""
================================================================================
                    SNIFFER USER MANUAL & TROUBLESHOOTING
================================================================================
To sniff live network packets successfully, please ensure the following:

1. OS-SPECIFIC CAPTURE DRIVERS (CRITICAL)
   - WINDOWS: Scapy requires an external packet capturing driver to intercept NIC
     frames. You MUST install Npcap (Recommended) or WinPcap.
     * Download Npcap: https://npcap.com/
     * IMPORTANT: During installation, check the box:
       "Install Npcap in WinPcap API-compatible mode".
   - LINUX: Scapy utilizes standard Linux raw sockets directly. No additional 
     capture driver is needed.

2. RUNNING WITH ELEVATED PRIVILEGES
   Raw sockets are restricted to administrators to prevent unauthorized sniffing.
   - WINDOWS: 
     * Search "cmd" or "PowerShell" in the Start Menu.
     * Right-click the icon and choose "Run as Administrator".
     * Run the program: `python main.py`
   - LINUX:
     * Open your terminal and run with `sudo`:
       `sudo python3 main.py`

3. DEPENDENCY INSTALLATION
   Ensure standard library dependencies are installed via pip:
   `pip install -r requirements.txt`

================================================================================
"""
    print(utils.color_text(help_text, "TEXT"))
    input(utils.color_text("Press Enter to return to the Main Menu...", "HIGHLIGHT"))

# ==============================================================================
# 6. MAIN APPLICATION EXECUTION LOOP
# ==============================================================================
def main():
    """
    Main application startup, interactive loop controller, and graceful exiting.
    """
    # 1. Immediate Privilege Check
    has_privileges = check_admin_privileges()
    
    # Initialize our PacketAnalyzer engine
    analyzer = sniffer.PacketAnalyzer()
    
    while True:
        clear_screen()
        show_banner()
        
        # Display privilege status beautifully
        if has_privileges:
            status_tag = utils.color_text(" [PRIVILEGES: DETECTED (ADMIN/ROOT)] ", "UDP")
        else:
            status_tag = utils.color_text(" [PRIVILEGES: WARNING (NON-ADMIN/GUEST)] ", "SYSTEM")
            
        print(status_tag.center(80) + "\n")
        
        # Display main navigation items
        print("Please choose an option:")
        print(f"1. Start Live Packet Sniffer {Fore.LIGHTYELLOW_EX}(Requires Admin/Root privileges)")
        print("2. Explore Networking Handbook (Educational study materials)")
        print("3. View Help & Operating Prerequisites (Drivers & Command references)")
        print("4. Exit Application")
        
        choice = input(utils.color_text("\nChoose option (1-4): ", "HIGHLIGHT")).strip()
        
        if choice == "1":
            if not has_privileges:
                print("\n" + "!"*80)
                print(utils.color_text("  [WARNING] ADMINISTRATOR/ROOT PRIVILEGES MISSING", "SYSTEM"))
                print("!"*80)
                print("  Packet captures require direct Layer 2 hardware socket access.")
                print("  Running without privileges WILL result in permission errors or empty captures.")
                print(f"  * Linux: Run using `sudo python3 main.py`")
                print(f"  * Windows: Open Cmd/PowerShell as Administrator and run `python main.py`")
                print("*"*80)
                
                proceed = input(utils.color_text("\nWould you like to try running anyway? (y/N): ", "HIGHLIGHT")).strip().lower()
                if proceed != 'y':
                    continue
            
            handle_sniffing(analyzer)
            
        elif choice == "2":
            display_education_guide()
            
        elif choice == "3":
            display_help_manual()
            
        elif choice == "4":
            print("\n" + utils.color_text("[+] Thank you for using HackaBees Educational Sniffer! Keep learning ethically.", "UDP"))
            time.sleep(1.5)
            clear_screen()
            sys.exit(0)
        else:
            print(utils.color_text("[-] Invalid selection. Please enter a option 1-4.", "SYSTEM"))
            time.sleep(1)

if __name__ == "__main__":
    main()
