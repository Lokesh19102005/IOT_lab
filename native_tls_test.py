import ssl
import socket
import sys

def main():
    # Helper to capture all output to file + console
    class Logger(object):
        def __init__(self):
            self.terminal = sys.stdout
            self.log = open("output.txt", "w")
        def write(self, message):
            self.terminal.write(message)
            self.log.write(message)
        def flush(self):
            self.terminal.flush()
            self.log.flush()
    sys.stdout = Logger()

    print("--- Native TLS Cipher Inspector (Approach 2) ---")

    # Get IP from args or default
    if len(sys.argv) > 1:
        host = sys.argv[1]
    else:
        host = input("Enter Camera IP: ").strip()

    port = 443
    
    print(f"[*] Target: {host}:{port}")

    # Create Context
    # We use default context but disable verification to match 'curl -k' behavior 
    # (IP cameras usually have self-signed certs)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    # 1. Cipher suites that CLIENT can send
    # MOVED: We now print this INSIDE try_handshake to be accurate for each attempt.

    print("\n" + "="*40)
    print(" [SERVER] Connecting for Handshake...")
    print("="*40)

    def try_handshake(cipher_string_desc, cipher_string=None):
        print(f"\n[*] Attempting handshake with {cipher_string_desc} ciphers...")
        try:
            # Re-create context for this attempt to ensure clean state
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            
            # Only set specific ciphers if provided, otherwise use defaults
            if cipher_string:
                try:
                    ctx.set_ciphers(cipher_string)
                except:
                    print("    [!] Warning: customized cipher string failed, using defaults.")
            
            # CRITICAL: Print exactly what we are about to send
            # This confirms to the user what is "in the packet"
            ciphers_to_send = ctx.get_ciphers()
            print("-" * 20)
            print(f" [CLIENT] Supported Cipher Suites (Attempt: {cipher_string_desc})")
            for c in ciphers_to_send:
                print(f"   - {c['name']}")
            print("-" * 20)
            
            print(f" [SERVER] Connecting to socket {host}:{port}...")
            # Timeout 10s
            with socket.create_connection((host, port), timeout=10) as sock:
                print("    -> socket connected. Starting SSL Handshake...")
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    selected = ssock.cipher()
                    print("\n[+] Handshake Successful!")
                    print("    The camera selected:")
                    print(f"    -> {selected[0]}")
                    print(f"       ({selected[1]}, {selected[2]} bits)")
                    return True
        except socket.timeout:
            print("    [-] Timed out.")
        except ssl.SSLError as e:
            print(f"    [-] SSL Error: {e}")
        except Exception as e:
            print(f"    [-] Error: {e}")
        return False

    # Attempt 1: Default Context (Modern/Secure Ciphers only)
    if not try_handshake("Default (Secure)"):
        print("\n" + "!"*50)
        print("[!] Default (Secure) Handshake failed.")
        print("[*] Retrying with Legacy/Fallback ciphers (SECLEVEL=0) just in case...")
        print("!"*50)
        
        # Attempt 2: Try legacy if default fails
        if not try_handshake("ALL (Legacy Enabled)", 'ALL:@SECLEVEL=0'):
        
            # GENERAL FALLBACK STRATEGY
            # In real life, we don't know what the camera supports.
            # So we try a standard list of "Legacy/IoT" ciphers that are common on old devices.
            # This includes RSA Key Exchange + CBC/GCM modes.
            legacy_candidates = [
                # -- RSA Key Exchange (Common on old IoT) --
                "AES128-SHA",              # TLS_RSA_WITH_AES_128_CBC_SHA  (Very common)
                "AES256-SHA",              # TLS_RSA_WITH_AES_256_CBC_SHA
                "AES128-SHA256",           # TLS_RSA_WITH_AES_128_CBC_SHA256
                "AES256-SHA256",           # TLS_RSA_WITH_AES_256_CBC_SHA256
                "AES128-GCM-SHA256",       # TLS_RSA_WITH_AES_128_GCM_SHA256
                "AES256-GCM-SHA384",       # TLS_RSA_WITH_AES_256_GCM_SHA384
                "DES-CBC3-SHA",            # TLS_RSA_WITH_3DES_EDE_CBC_SHA (Ancient)
                
                # -- DHE/ECDHE (If RSA fails but it's still old) --
                "ECDHE-RSA-AES128-SHA",    
                "ECDHE-RSA-AES256-SHA",
            ]
            
            success = False
            for cipher in legacy_candidates:
                # Append SECLEVEL=0 just in case
                cipher_str = f"{cipher}:@SECLEVEL=0"
                if try_handshake(f"Single Probe ({cipher})", cipher_str):
                    success = True
                    break
            
            if not success:
                print("\n[-] All connection attempts failed. Please check IP/Network.")

    print("\n[=] Done.")

if __name__ == "__main__":
    main()
