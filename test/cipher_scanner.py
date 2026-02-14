import ssl
import socket
import sys

def get_all_local_ciphers():
    """
    Retrieves a list of all cipher suites supported by the local OpenSSL library.
    We explicitly ask for 'ALL' to get every supported cipher, not just the secure defaults.
    """
    # Use raw TLS context, avoiding 'create_default_context' which has opinionated defaults
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    
    # 'ALL' includes secure, insecure, and legacy ciphers (e.g., ADH, 3DES, RC4 if avail)
    # 'COMPLEMENTOFDEFAULT' adds ciphers that are usually hidden.
    try:
        context.set_ciphers('ALL:COMPLEMENTOFDEFAULT')
    except ssl.SSLError:
        # Fallback
        context.set_ciphers('ALL')
    
    ciphers = context.get_ciphers()
    # return just the names
    return [c['name'] for c in ciphers]

def test_cipher(ip, port, cipher_name):
    """
    Attempts to perform a TLS handshake with a specific cipher suite.
    Returns True if successful, False otherwise.
    """
    # Create a fresh context for each attempt to ensure clean state
    # PROTOCOL_TLS_CLIENT is auto-negotiating (TLS 1.2, 1.3 etc)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    
    # We don't verify the certificate for this scanning purpose
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    
    try:
        context.set_ciphers(cipher_name)
    except ssl.SSLError:
        # Local OpenSSL rejected this specific cipher string (rare if we got it from get_ciphers)
        return False, "Skipped (Local Error)"

    try:
        # Create a raw socket first
        with socket.create_connection((ip, port), timeout=2.0) as sock:
            with context.wrap_socket(sock, server_hostname=ip) as ssock:
                # If we get here, the handshake was successful
                return True, ssock.cipher()
    except ssl.SSLError as e:
        # Handshake failed - likely cipher mismatch
        return False, str(e)
    except socket.timeout:
        return False, "Timeout"
    except ConnectionRefusedError:
        return False, "Connection Refused"
    except Exception as e:
        return False, str(e)

def main():
    print("=== TLS Cipher Suite Scanner ===")
    
    if len(sys.argv) > 1:
        target_ip = sys.argv[1]
    else:
        target_ip = input("Enter Client/Device IP Address: ").strip()
    
    if not target_ip:
        print("Error: IP address is required.")
        sys.exit(1)
        
    target_port = 443
    # Allow port override via input like 192.168.1.10:8443
    if ":" in target_ip:
        target_ip, port_str = target_ip.split(":")
        target_port = int(port_str)
    
    print(f"\nScanning Target: {target_ip}:{target_port}")
    print("Fetching local ciphers...")
    local_ciphers = get_all_local_ciphers()
    print(f"Loaded {len(local_ciphers)} ciphers from local OpenSSL library.")
    print("\nStarting scan... (This may take a moment)")
    
    supported_ciphers = []
    
    # Use a set to avoid duplicates if any
    unique_ciphers = sorted(list(set(local_ciphers)))
    
    for cipher in unique_ciphers:
        success, info = test_cipher(target_ip, target_port, cipher)
        
        if success:
            print(f"[+] SUPPORTED: {cipher}")
            supported_ciphers.append(cipher)
        else:
            # Uncomment the line below to see failed attempts (verbose mode)
            # print(f"[-] Failed: {cipher} ({info})")
            pass
            
    print("\n=== Scan Complete ===")
    if supported_ciphers:
        print(f"Found {len(supported_ciphers)} supported cipher suites:")
        for c in supported_ciphers:
            print(f"  - {c}")
    else:
        print("No supported ciphers found (or connection failed).")
        print("Check if the device is reachable and listening on the specified port.")

if __name__ == "__main__":
    main()
