import subprocess
import re
import time
import sys
import shutil

def get_wifi_interface_id():
    """
    Detects the Wi-Fi interface index from tshark -D output.
    """
    print("[*] Detecting Wi-Fi interface...")
    try:
        # Run tshark -D to list interfaces
        result = subprocess.run(['tshark', '-D'], capture_output=True, text=True, check=True)
        # Look for a line containing "Wi-Fi" and extract the index number at the start
        # Format usually: "5. \Device\NPF_... (Wi-Fi)"
        match = re.search(r'(\d+)\.\s+.*Wi-Fi', result.stdout, re.IGNORECASE)
        
        if match:
            interface_id = match.group(1)
            print(f"[+] Found Wi-Fi Interface: Index {interface_id}")
            return interface_id
        else:
            print("[-] Could not automatically find an interface named 'Wi-Fi'.")
            print("[-] Here are what I found:")
            print(result.stdout)
            return None
    except FileNotFoundError:
        print("[-] Error: 'tshark' not found. Is it installed and in your PATH?")
        sys.exit(1)
    except Exception as e:
        print(f"[-] Error detecting interface: {e}")
        return None

def capture_tls_handshake(ip, interface_id):
    """
    Captures packets to a file, then reads them back to get verbose text.
    """
    display_filter = f"(tls.handshake.type==1 || tls.handshake.type==2) && ip.addr=={ip}"
    pcap_filename = "temp_capture.pcap"
    
    # 1. Capture to File
    cmd_capture = [
        'tshark', 
        '-i', interface_id,
        '-w', pcap_filename, # Write to file
        '-f', f"host {ip}", # Capture filter (safer/faster than display filter for raw capture if possible, but let's stick to display filter for precision if -f is tricky)
        # Actually, -Y works with -w in recent tshark, but technically -w saves raw. 
        # Better strategy: Capture ALL traffic for host in file, then Read with Filter.
    ]
    
    # Let's stick to the user's known working display filter logic, but apply it during *read* or strict capture?
    # tshark -w saves everything usually. 
    # Let's use a capture filter for the IP to filter mostly, and display filter later.
    # Capture filter for IP: "host 192.168.1.100"
    
    cmd_capture = [
        'tshark',
        '-i', interface_id,
        '-w', pcap_filename,
        '-f', f"host {ip}" # Capture filter: only traffic to/from this IP
    ]

    print(f"[*] Starting background capture on {ip} to file '{pcap_filename}'...")
    print(f"    Command: {' '.join(cmd_capture)}")
    
    try:
        tshark_proc = subprocess.Popen(
            cmd_capture, 
            stdout=subprocess.PIPE, 
            stderr=sys.stderr
        )
    except Exception as e:
        print(f"[-] Failed to start tshark: {e}")
        return None

    time.sleep(2)

    # Give tshark a moment to initialize
    time.sleep(3)

    print("[*] Automatically triggering TLS handshake...")
    try:
        # Run curl -k https://<ip>
        # We expect this might fail with an error acceptable for our purpose (e.g. abrupt close)
        subprocess.run(
            ['curl', '-k', f'https://{ip}'], 
            capture_output=True, 
            text=True,
            timeout=10 # Short timeout in case it hangs
        )
        print("[+] Trigger sent.")
    except subprocess.TimeoutExpired:
        print("[!] Curl timed out (connection might be stuck), proceeding to stop capture.")
    except FileNotFoundError:
         print("[-] Error: 'curl' not found.")
    except Exception as e:
        # We ignore curl errors generally as we just want the handshake traffic
        pass

    # Give a moment for packets to be written/flushed
    time.sleep(3)

    print("[*] Stopping capture...")
    time.sleep(1)
    tshark_proc.terminate()
    try:
        tshark_proc.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        tshark_proc.kill()
        tshark_proc.communicate()
        
    # 2. Read File and Convert to Verbose Text
    print("[*] Processing captured file...")
    # Now apply the strict Display Filter on the file
    cmd_read = [
        'tshark',
        '-r', pcap_filename,
        '-Y', display_filter, # The specific TLS handshake filter
        '-V' # Verbose output for names
    ]
    
    try:
        result = subprocess.run(
            cmd_read,
            capture_output=True,
            text=True,
            encoding='utf-8', # Force utf-8
            errors='ignore'
        )
        return result.stdout
    except Exception as e:
        print(f"[-] Failed to read capture file: {e}")
        return None

def parse_and_print_results(output):
    """
    Parses the tshark -V verbose output to extract full cipher suite names.
    """
    report_lines = []
    report_lines.append("="*40)
    report_lines.append("       TLS HANDSHAKE REPORT")
    report_lines.append("="*40)

    client_ciphers = []
    server_cipher = None
    
    # State tracking
    current_context = None # 'CLIENT' or 'SERVER'

    lines = output.strip().split('\n')
    for line in lines:
        line = line.strip()
        
        # Detect Context
        # Note: tshark -V indenting varies, but text is usually "Handshake Type: Client Hello (1)"
        if "Handshake Type: Client Hello" in line:
            current_context = 'CLIENT'
        elif "Handshake Type: Server Hello" in line:
            current_context = 'SERVER'
            
        # Detect Cipher Suites
        # Standard line: "Cipher Suite: TLS_AES_128_GCM_SHA256 (0x1301)"
        if line.startswith("Cipher Suite:"):
            # Clean up the value
            # Remove "Cipher Suite: " prefix
            val = line.replace("Cipher Suite:", "").strip()
            
            if current_context == 'CLIENT':
                # Avoid duplicates often caused by multiple layers or re-parsing
                if val not in client_ciphers:
                    client_ciphers.append(val)
            elif current_context == 'SERVER':
                server_cipher = val
            
    # --- REPORTING ---
    
    # 1. Client Sent
    if client_ciphers:
        report_lines.append(f"\n[CLIENT] Sent {len(client_ciphers)} cipher suites:")
        for c in client_ciphers:
            report_lines.append(f"  - {c}")
    else:
        report_lines.append("\n[CLIENT] No ClientHello captured (or parsing failed).")

    # 2. Server Accepted
    if server_cipher:
        report_lines.append(f"\n[SERVER] Accepted Cipher Suite:")
        report_lines.append(f"  -> {server_cipher}")
    else:
        report_lines.append("\n[SERVER] No ServerHello captured.")
        
    report_lines.append("\n" + "="*40)
    
    # Join into single string
    final_report = "\n".join(report_lines)
    
    # Print to Console
    print(final_report)
    
    # Save to File
    try:
        with open("output.txt", "w") as f:
            f.write(final_report)
        print(f"\n[+] Report saved successfully to 'output.txt'")
    except Exception as e:
        print(f"\n[-] Failed to save report to file: {e}")

def main():
    print("--- TLS Capture Automator ---")
    
    # 1. Get Camera IP
    if len(sys.argv) > 1:
        target_ip = sys.argv[1]
    else:
        target_ip = input("Enter Camera IP Address (e.g., 192.168.1.100): ").strip()
        
    if not target_ip:
        print("[-] IP Address required.")
        return

    # 2. Find Interface
    interface_id = get_wifi_interface_id()
    if not interface_id:
        interface_id = input("[-] Input Interface Index manually (from tshark -D): ").strip()
    
    # 3. Capture
    output = capture_tls_handshake(target_ip, interface_id)
    
    # 4. Parse
    if output:
        parse_and_print_results(output)
    else:
        print("[-] No data captured.")

if __name__ == "__main__":
    main()
