import socket
import ssl
import re
import sys

# Mapping IANA (Wireshark) names to OpenSSL names for common suites
# This is heuristically built based on common patterns.
CIPHER_MAP = {
    # TLS 1.3 (OpenSSL 1.1.1+ handles these strictly, usually can't force disable easily in python < 3.7 without context options)
    "TLS_AES_256_GCM_SHA384": "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256": "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256": "TLS_CHACHA20_POLY1305_SHA256",
    
    # ECDHE-ECDSA
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": "ECDHE-ECDSA-AES256-GCM-SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": "ECDHE-ECDSA-AES128-GCM-SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384": "ECDHE-ECDSA-AES256-SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256": "ECDHE-ECDSA-AES128-SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA": "ECDHE-ECDSA-AES256-SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA": "ECDHE-ECDSA-AES128-SHA",
    
    # ECDHE-RSA
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384": "ECDHE-RSA-AES256-GCM-SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": "ECDHE-RSA-AES128-GCM-SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384": "ECDHE-RSA-AES256-SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256": "ECDHE-RSA-AES128-SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA": "ECDHE-RSA-AES256-SHA",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA": "ECDHE-RSA-AES128-SHA",
    
    # RSA
    "TLS_RSA_WITH_AES_256_GCM_SHA384": "AES256-GCM-SHA384",
    "TLS_RSA_WITH_AES_128_GCM_SHA256": "AES128-GCM-SHA256",
    "TLS_RSA_WITH_AES_256_CBC_SHA256": "AES256-SHA256",
    "TLS_RSA_WITH_AES_128_CBC_SHA256": "AES128-SHA256",
    "TLS_RSA_WITH_AES_256_CBC_SHA": "AES256-SHA",
    "TLS_RSA_WITH_AES_128_CBC_SHA": "AES128-SHA",
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA": "DES-CBC3-SHA",
}

def parse_ciphers_from_file(filepath):
    """
    Extracts cipher names from output.txt
    Lines look like: "  - TLS_AES_256_GCM_SHA384 (0x1302)"
    """
    ciphers = []
    try:
        with open(filepath, 'r') as f:
            lines = f.readlines()
            
        capture_mode = False
        for line in lines:
            if "[CLIENT]" in line:
                capture_mode = True
                continue
            if "[SERVER]" in line:
                capture_mode = False
                continue
                
            trimmed_line = line.strip()
            if capture_mode and trimmed_line:
                # Check for list item format
                if trimmed_line.startswith("- "):
                    # Extract name part.
                    # Old format: "- NAME (HEX)"
                    # New format: "- NAME"
                    
                    # Try simple split first
                    parts = trimmed_line.split()
                    if len(parts) >= 2:
                        name = parts[1] # "TLS_AES_..."
                        if name not in ciphers:
                            ciphers.append(name)
                            
            # ALSO: Grab the "Selected Cipher" from the bottom if present
            # Format: "    -> AES256-GCM-SHA384"
            if "The camera selected:" in line:
                capture_mode = True # Use this flag contextually or just peek next lines
            if "->" in line and not "[SERVER]" in line:
                 parts = line.split("->")
                 if len(parts) > 1:
                     candidate = parts[1].strip()
                     # Basic filter to avoid junk
                     if candidate and " " not in candidate and candidate not in ciphers:
                         ciphers.append(candidate)
    except FileNotFoundError:
        print(f"[-] Error: '{filepath}' not found.")
        sys.exit(1)
    return ciphers

def check_cipher(ip, port, cipher_name):
    """
    Tries to handshake with a specific cipher.
    """
    openssl_name = CIPHER_MAP.get(cipher_name)
    if not openssl_name:
        # Fallback: The name might already be an OpenSSL name (from native_tls_test.py)
        openssl_name = cipher_name

    # Create SSL Context
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    
    # Try setting as TLS 1.3 suite first
    is_tls13 = False
    try:
        # Check if python supports set_ciphersuites (3.7+)
        if hasattr(context, 'set_ciphersuites'):
            context.set_ciphersuites(openssl_name)
            is_tls13 = True
            # If successful, it's a TLS 1.3 cipher. Force only TLS 1.3.
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.maximum_version = ssl.TLSVersion.TLSv1_3
    except (ssl.SSLError, ValueError):
        # Not a valid TLS 1.3 suite
        pass

    if not is_tls13:
        # It's not a TLS 1.3 suite (or failed to set as one). 
        # Treat as TLS 1.2 or lower.
        try:
            # Force MAX version to TLS 1.2 so we don't accidentally negotiate TLS 1.3
            context.maximum_version = ssl.TLSVersion.TLSv1_2
        except (AttributeError, ValueError):
            pass # Older python/ssl might not support version flags

        try:
            context.set_ciphers(f"{openssl_name}:@SECLEVEL=0")
        except ssl.SSLError:
            try:
                 context.set_ciphers(openssl_name)
            except ssl.SSLError as e:
                 return f"SKIP (Local OpenSSL rejected: {e})"
    
    try:
        with socket.create_connection((ip, port), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=ip) as ssock:
                return "ACCEPTED"
    except ssl.SSLError as e:
        # Handshake failure / Alert usually means rejected
        return "REJECTED"
    except socket.timeout:
        return "TIMEOUT"
    except ConnectionRefusedError:
        return "CONN_REFUSED"
    except Exception as e:
        # Some other error (e.g. abrupt close might mean accepted but then closed? or rejected? usually handshake failure comes first)
        return f"ERROR: {e}"

    print("="*50)
    print(f"[*] Total Supported by Server: {accepted_count}")

    # Prepare report content
    report_lines = []
    report_lines.append(f"[*] Reading ciphers from output.txt...")
    report_lines.append(f"[*] Found {len(ciphers)} client ciphers to test against {target_ip}.")
    report_lines.append("\n" + "="*50)
    report_lines.append("       CIPHER SUITE ACCEPTANCE TEST")
    report_lines.append("="*50)
    
    # Re-run logic or better: store results during the loop. 
    # Let's refactor slightly to store log lines.
    pass

def log(msg, file_obj=None):
    print(msg)
    if file_obj:
        file_obj.write(msg + "\n")

def main():
    target_ip = ""
    # Try to grab IP from args or ask
    if len(sys.argv) > 1:
        target_ip = sys.argv[1]
    else:
        target_ip = input("Target IP: ").strip()
        
    log_file_path = "test.txt"
    with open(log_file_path, "w") as f:
        log(f"[*] Reading ciphers from output.txt...", f)
        ciphers = parse_ciphers_from_file("output.txt")
        log(f"[*] Found {len(ciphers)} client ciphers to test against {target_ip}.", f)
        
        log("\n" + "="*50, f)
        log("       CIPHER SUITE ACCEPTANCE TEST", f)
        log("="*50, f)
        
        accepted_count = 0
        
        for cipher in ciphers:
            result = check_cipher(target_ip, 443, cipher)
            
            # Formatting output
            line_out = ""
            if result == "ACCEPTED":
                line_out = f"[+] {cipher:<45} : ACCEPTED"
                accepted_count += 1
            elif "SKIP" in result:
                line_out = f"[?] {cipher:<45} : {result}"
            elif "REJECTED" in result:
                 line_out = f"[-] {cipher:<45} : REJECTED"
            else:
                 line_out = f"[!] {cipher:<45} : {result}"
            
            log(line_out, f)

        log("="*50, f)
        log(f"[*] Total Supported by Server: {accepted_count}", f)
        
    print(f"\n[+] Results saved to '{log_file_path}'")

if __name__ == "__main__":
    main()
